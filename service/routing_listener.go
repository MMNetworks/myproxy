package service

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"

	httpproxy "myproxy/http-proxy"
	"myproxy/logging"
	"myproxy/protocol"
	"myproxy/readconfig"
)

const maxTLSRecordSize = 1<<16 - 1

type listenerResult struct {
	conn net.Conn
	err  error
}

type routingListener struct {
	net.Listener
	results   chan listenerResult
	done      chan struct{}
	closeOnce sync.Once
	sessionNo int64
}

// routingTLSListener configures TLS and starts accepting routed connections.
func routingTLSListener(listener net.Listener, prx *httpproxy.Proxy) (*routingListener, error) {
	logging.Printf("TRACE", "%s: SessionID:%d called\n", logging.GetFunctionName(), prx.SessionNo)
	listenConfig := &readconfig.Config.Listen
	certFile := listenConfig.TLSConfig.ServerCertfile
	keyFile := listenConfig.TLSConfig.ServerKeyfile
	if listenConfig.TLS && ((certFile == "") != (keyFile == "")) {
		return nil, fmt.Errorf("both listener certificate and key files must be configured")
	}

	if listenConfig.TLSConf == nil {
		listenConfig.TLSConf = &tls.Config{MinVersion: tls.VersionTLS12}
	} else {
		listenConfig.TLSConf = listenConfig.TLSConf.Clone()
	}
	if certFile != "" && keyFile != "" {
		cert, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return nil, fmt.Errorf("load listener certificate: %w", err)
		}
		listenConfig.TLSConf.Certificates = append(listenConfig.TLSConf.Certificates, cert)
	}

	routed := &routingListener{
		Listener:  listener,
		results:   make(chan listenerResult),
		done:      make(chan struct{}),
		sessionNo: prx.SessionNo,
	}
	go routed.acceptLoop(prx)
	return routed, nil
}

// acceptLoop assigns session IDs, routes accepted connections, and queues them for Accept.
func (l *routingListener) acceptLoop(prx *httpproxy.Proxy) {
	logging.Printf("TRACE", "%s: SessionID:%d called\n", logging.GetFunctionName(), l.sessionNo)
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			select {
			case l.results <- listenerResult{err: err}:
			case <-l.done:
			}
			return
		}

		l.sessionNo = atomic.AddInt64(&prx.SessionNo, 1)

		go func(conn net.Conn, sessionNo int64) {
			routed, err := l.route(conn, sessionNo)
			if err != nil {
				logging.Printf("INFO", "routingListener.acceptLoop: SessionID:%d Reject connection from %s: %v\n", sessionNo, conn.RemoteAddr(), err)
				_ = conn.Close()
				return
			}
			select {
			case l.results <- listenerResult{conn: routed}:
			case <-l.done:
				_ = routed.Close()
			}
		}(conn, l.sessionNo)
	}
}

// Accept returns the next routed connection or an accept error.
func (l *routingListener) Accept() (net.Conn, error) {
	logging.Printf("TRACE", "%s: SessionID:%d called\n", logging.GetFunctionName(), l.sessionNo)
	select {
	case result := <-l.results:
		return result.conn, result.err
	case <-l.done:
		return nil, net.ErrClosed
	}
}

// Close stops the accept loop and closes the underlying listener.
func (l *routingListener) Close() error {
	var err error
	l.closeOnce.Do(func() {
		close(l.done)
		err = l.Listener.Close()
	})
	return err
}

// route inspects the initial bytes and selects plaintext, local TLS, or CONNECT forwarding.
func (l *routingListener) route(conn net.Conn, sessionNo int64) (net.Conn, error) {
	logging.Printf("TRACE", "%s: SessionID:%d called\n", logging.GetFunctionName(), sessionNo)
	reader := bufio.NewReader(conn)
	clientHello, serverName, err := readClientHello(sessionNo, reader)

	// Pipe the connection to allow routing without consuming bytes.
	bridgeConn, serverConn := net.Pipe()
	serverConn = &routedPipeConn{
		Conn:       serverConn,
		localAddr:  conn.LocalAddr(),
		remoteAddr: conn.RemoteAddr(),
	}

	if err != nil || !validRoutingSNI(sessionNo, serverName) {
		if readconfig.Config.Listen.TLS {
			if err != nil {
				logging.Printf("ERROR", "routingListerner.route: SessionID:%d TLS is required. error: %v\n", sessionNo, err)
			} else {
				if serverName == "" {
					logging.Printf("DEBUG", "routingListerner.route: SessionID:%d TLS is required. No SNI found\n", sessionNo)
				} else {
					logging.Printf("DEBUG", "routingListerner.route: SessionID:%d TLS is required. Invalid SNI: %s\n", sessionNo, serverName)
				}
			}
			logging.Printf("INFO", "routingListerner.route: SessionID:%d TLS is required but the connection did not contain a valid ClientHello\n", sessionNo)
			tcpState := &httpproxy.Context{
				SessionNo: sessionNo,
				TCPState:  &protocol.TCPStruct{},
			}
			err = protocol.WriteWireshark(tcpState, true, sessionNo, conn.RemoteAddr().String(), conn.LocalAddr().String(), clientHello)
			if err != nil {
				logging.Printf("ERROR", "routingListerner.route: SessionID:%d Could not write to Wireshark %v\n", sessionNo, err)
			}
			return nil, fmt.Errorf("TLS is required but the connection did not contain a valid ClientHello")
		}
		go l.bridgeConnect(bridgeConn, serverConn, conn, nil, clientHello, reader)
		return serverConn, nil
	}

	logging.Printf("INFO", "routingListerner.route: SessionID:%d TLS connection received for SNI: %s\n", sessionNo, serverName)
	if matchesServerName(sessionNo, serverName, readconfig.Config.Listen.TLSConfig.ServerNames) {
		logging.Printf("INFO", "routingListerner.route: SessionID:%d Treat as proxy connection for SNI: %s\n", sessionNo, serverName)
		return tls.Server(&routedPipeConn{
			Conn:       conn,
			localAddr:  conn.LocalAddr(),
			remoteAddr: conn.RemoteAddr(),
			reader:     io.MultiReader(bytes.NewReader(clientHello), reader),
		}, readconfig.Config.Listen.TLSConf), nil
	}

	remoteAddr := conn.RemoteAddr().String()
	matchRemote := false
	port := "443"
	if remoteAddr == "" {
		logging.Printf("ERROR", "routingListerner.route: SessionID:%d Empty remote address\n", sessionNo)
	} else {
		readconfig.Config.Passthrough.Mu.Lock()
		if len(readconfig.Config.Passthrough.Rules) == 0 {
			// Empty Include/Exclude list => TLS break all
			port = "443"
		}
		reCidr := regexp.MustCompile(`^[ ]*$`)
		for _, rule := range readconfig.Config.Passthrough.Rules {
			logging.Printf("DEBUG", "routingListerner.route: SessionID:%d Check against rule entry: %s,%s,%s,%d\n", sessionNo, rule.IP, rule.Client, rule.Regex, rule.Port)
			// Skip empty or whitespace-only rules
			if strings.TrimSpace(rule.IP) == "" {
				continue
			}
			cidrStr := rule.IP
			// IncExc string format (!)subnet
			logging.Printf("DEBUG", "routingListerner.route: SessionID:%d Check against IncExc Subnet %s\n", sessionNo, cidrStr)
			isEmpty := reCidr.MatchString(cidrStr)
			if isEmpty {
				continue
			}
			isNeg := strings.Index(cidrStr, "!") == 0
			hasSlash := strings.Contains(cidrStr, "/")
			if isNeg {
				cidrStr = cidrStr[1:]
			}
			if !hasSlash {
				ipAddr := net.ParseIP(cidrStr)
				if ipAddr == nil {
					logging.Printf("ERROR", "routingListerner.route: SessionID:%d Source address %s is not an IP\n", sessionNo, cidrStr)
					continue
				}
				if ipAddr.To4() != nil {
					cidrStr = cidrStr + "/32"
				} else {
					cidrStr = cidrStr + "/128"
				}
			}
			_, cidr, err := net.ParseCIDR(cidrStr)
			if err != nil {
				logging.Printf("ERROR", "routingListerner.route: SessionID:%d Could not parse cidr: %s\n", sessionNo, cidrStr)
				continue
			}
			rAddr, _, err := net.SplitHostPort(remoteAddr)
			if err != nil {
				if strings.Contains(err.Error(), "missing port in address") {
					rAddr = remoteAddr
				} else {
					logging.Printf("ERROR", "routingListerner.route: SessionID:%d Could not convert forwarded ip %s: %v\n", sessionNo, remoteAddr, err)
				}
			}
			remoteAddr = rAddr
			remoteIP := net.ParseIP(remoteAddr)
			matchRemote = cidr.Contains(remoteIP)
			if matchRemote {
				logging.Printf("DEBUG", "routingListerner.route: SessionID:%d Remote address %s matched %s\n", sessionNo, remoteAddr, cidrStr)
				if rule.Regex == "" {
					continue
				}
				re, err := regexp.Compile(rule.Regex)
				if err != nil {
					logging.Printf("ERROR", "routingListerner.route: SessionID:%d Could not compile regex %s: %v\n", sessionNo, rule.Regex, err)
					continue
				}
				if re.MatchString(serverName) {
					logging.Printf("DEBUG", "routingListerner.route: SessionID:%d Server name %s matched regex %s. Use port %d\n", sessionNo, serverName, rule.Regex, rule.Port)
					port = fmt.Sprintf("%d", rule.Port)
					break
				}
				break
			}
			logging.Printf("DEBUG", "routingListerner.route: SessionID:%d Remote address %s did not match %s\n", sessionNo, remoteAddr, cidrStr)
		}
		readconfig.Config.Passthrough.Mu.Unlock()
	}
	logging.Printf("INFO", "routingListerner.route: SessionID:%d Treat as passthrough connection to %s\n", sessionNo, serverName)

	connectRequest := []byte(fmt.Sprintf("CONNECT %s:%s HTTP/1.1\r\nHost: %s:%s\r\nUser-Agent: myproxy/%s\r\nProxy-Connection: Keep-Alive\r\n\r\n", serverName, port, serverName, port, Version))
	logging.Printf("INFO", "routingListerner.route: SessionID:%d Send CONNECT %s:%s\n", sessionNo, serverName, port)

	go l.bridgeConnect(bridgeConn, serverConn, conn, connectRequest, clientHello, reader)
	return serverConn, nil
}

// bridgeConnect feeds the synthetic CONNECT request to the proxy server and relays the TLS stream.
func (l *routingListener) bridgeConnect(bridgeConn, serverConn, conn net.Conn, connectRequest, clientHello []byte, clientReader io.Reader) {
	logging.Printf("TRACE", "%s: SessionID:%d called\n", logging.GetFunctionName(), l.sessionNo)
	defer func() {
		_ = bridgeConn.Close()
		_ = serverConn.Close()
		_ = conn.Close()
	}()

	relayDone := make(chan error, 2)

	if connectRequest != nil {
		if _, err := io.Copy(bridgeConn, bytes.NewReader(connectRequest)); err != nil {
			logging.Printf("ERROR", "routingListener.bridgeConnect: SessionID:%d Could not send CONNECT request: %v\n", l.sessionNo, err)
			return
		}

		responseReader := bufio.NewReader(bridgeConn)
		response, err := http.ReadResponse(responseReader, &http.Request{Method: http.MethodConnect})
		if err != nil {
			logging.Printf("ERROR", "routingListener.bridgeConnect: SessionID:%d Could not read CONNECT response: %v\n", l.sessionNo, err)
			return
		}
		if response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
			logging.Printf("ERROR", "routingListener.bridgeConnect: SessionID:%d CONNECT failed: %s\n", l.sessionNo, response.Status)
			return
		}
		go func() {
			_, err := io.Copy(conn, responseReader)
			relayDone <- err
		}()
	} else {
		go func() {
			_, err := io.Copy(conn, bridgeConn)
			relayDone <- err
		}()
	}

	go func() {
		_, err := io.Copy(bridgeConn, io.MultiReader(bytes.NewReader(clientHello), clientReader))
		relayDone <- err
	}()

	logRelayError := func(err error) {
		if err != nil && !errors.Is(err, io.EOF) &&
			!errors.Is(err, net.ErrClosed) && !errors.Is(err, io.ErrClosedPipe) {
			logging.Printf("ERROR", "routingListener.bridgeConnect: SessionID:%d Relay stopped: %v\n", l.sessionNo, err)
		}
	}
	logRelayError(<-relayDone)
	_ = bridgeConn.Close()
	_ = serverConn.Close()
	_ = conn.Close()
	logRelayError(<-relayDone)
}

// matchesServerName checks exact and single-label wildcard certificate names.
// exclude * for MITM interception, but allow *.example.com to match example.com and subdomains.
func matchesServerName(sessionNo int64, serverName string, configuredNames []string) bool {
	logging.Printf("TRACE", "%s: SessionID:%d called\n", logging.GetFunctionName(), sessionNo)
	for _, configuredName := range configuredNames {
		if strings.EqualFold(serverName, configuredName) {
			logging.Printf("DEBUG", "matchesServerName: SessionID:%d matched %s\n", sessionNo, serverName)
			return true
		}
		if !strings.HasPrefix(configuredName, "*.") {
			continue
		}

		suffix := configuredName[1:]
		if len(serverName) <= len(suffix) ||
			!strings.EqualFold(serverName[len(serverName)-len(suffix):], suffix) {
			continue
		}
		if prefix := serverName[:len(serverName)-len(suffix)]; prefix != "" && !strings.Contains(prefix, ".") {
			logging.Printf("DEBUG", "matchesServerName: SessionID:%d matched %s\n", sessionNo, serverName)
			return true
		}
	}
	logging.Printf("DEBUG", "matchesServerName: SessionID:%d server name %s did not match list %s\n", sessionNo, serverName, strings.Join(configuredNames, ", "))
	return false
}

// readClientHello reads one TLS record and extracts its SNI, preserving the record bytes.
func readClientHello(sessionNo int64, reader *bufio.Reader) ([]byte, string, error) {
	logging.Printf("TRACE", "%s: SessionID:%d called\n", logging.GetFunctionName(), sessionNo)
	firstByte, err := reader.Peek(1)
	if err != nil || len(firstByte) == 0 || firstByte[0] != 22 {
		if err != nil {
			logging.Printf("ERROR", "readClientHello: SessionID:%d Could not peek first byte. error: %v\n", sessionNo, err)
		} else {
			logging.Printf("DEBUG", "readClientHello: SessionID:%d First byte is not 0x16\n", sessionNo)
		}
		buffered := make([]byte, reader.Buffered())
		n, readErr := io.ReadFull(reader, buffered)
		if err == nil {
			err = readErr
		}
		return buffered[:n], "", err
	}

	var header [5]byte
	n, err := io.ReadFull(reader, header[:])
	if err != nil {
		logging.Printf("ERROR", "readClientHello: SessionID:%d Could not read TLS record header. error: %v\n", sessionNo, err)
		return header[:n], "", err
	}

	recordLength := int(header[3])<<8 | int(header[4])
	if recordLength == 0 || recordLength > maxTLSRecordSize {
		logging.Printf("ERROR", "readClientHello: SessionID:%d Could not read TLS record header. error: Invalid TLS record length %d\n", sessionNo, recordLength)
		return header[:], "", fmt.Errorf("invalid TLS record length %d", recordLength)
	}

	record := make([]byte, len(header)+recordLength)
	copy(record, header[:])
	n, err = io.ReadFull(reader, record[len(header):])
	if err != nil {
		logging.Printf("ERROR", "readClientHello: SessionID:%d Could not read TLS record. error: %v\n", sessionNo, err)
		return record[:len(header)+n], "", err
	}
	logging.Printf("DEBUG", "readClientHello: SessionID:%d Check for SNI\n", sessionNo)
	serverName, err := protocol.GetSNI(sessionNo, record)
	logging.Printf("DEBUG", "readClientHello: SessionID:%d SNI: %s\n", sessionNo, serverName)
	return record, serverName, err
}

// routedPipeConn preserves the original TCP addresses while routing through net.Pipe.
// It can optionally replay bytes consumed during routing before reading from the connection.
type routedPipeConn struct {
	net.Conn
	localAddr  net.Addr
	remoteAddr net.Addr
	reader     io.Reader
}

func (c *routedPipeConn) LocalAddr() net.Addr {
	return c.localAddr
}

func (c *routedPipeConn) RemoteAddr() net.Addr {
	return c.remoteAddr
}

func (c *routedPipeConn) Read(p []byte) (int, error) {
	if c.reader != nil {
		return c.reader.Read(p)
	}
	return c.Conn.Read(p)
}

// validRoutingSNI rejects empty or malformed names before routing by SNI.
func validRoutingSNI(sessionNo int64, sni string) bool {
	logging.Printf("TRACE", "%s: SessionID:%d called\n", logging.GetFunctionName(), sessionNo)
	if sni == "" || strings.ContainsAny(sni, " :/\\?#[]@") {
		if sni == "" {
			logging.Printf("DEBUG", "validRoutingSNI: SessionID:%d No SNI found\n", sessionNo)
		} else {
			logging.Printf("DEBUG", "validRoutingSNI: SessionID:%d Invalid SNI: %s\n", sessionNo, sni)
		}
		return false
	}
	for i := 0; i < len(sni); i++ {
		if sni[i] < 0x21 || sni[i] > 0x7e {
			logging.Printf("DEBUG", "validRoutingSNI: SessionID:%d Invalid SNI character: %c\n", sessionNo, sni[i])
			return false
		}
	}
	logging.Printf("DEBUG", "validRoutingSNI: SessionID:%d Valid SNI: %s\n", sessionNo, sni)
	return true
}

var _ net.Listener = (*routingListener)(nil)
