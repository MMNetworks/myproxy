// Package httpproxy provides a customizable HTTP proxy and supporting helpers.
package httpproxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"myproxy/logging"
	"myproxy/protocol"
	"myproxy/readconfig"
	"myproxy/viruscheck"
	"net"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	dns "codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnshttp"
	"codeberg.org/miekg/dns/rdata"
)

// Proxy defines parameters for running an HTTP Proxy. It implements
// http.Handler interface for ListenAndServe function. If you need, you must
// set Proxy struct before handling requests.
type Proxy struct {
	// Session number of last proxy request.
	SessionNo int64

	// RoundTripper interface to obtain remote response.
	// By default, it uses &http.Transport{}.
	Rt http.RoundTripper

	// RoundTripper interface to obtain remote response.
	// By default, it uses &http.Transport{}.
	Dial func(ctx *Context, network string, address string) (net.Conn, error)

	// Certificate key pair.
	Ca tls.Certificate

	// User data to use free.
	UserData interface{}

	// Error callback.
	OnError func(ctx *Context, where string, err *Error, opErr error)

	// Accept callback. It greets proxy request like ServeHTTP function of
	// http.Handler.
	// If it returns true, stops processing proxy request.
	OnAccept func(ctx *Context, w http.ResponseWriter, r *http.Request) bool

	// Auth callback. If you need authentication, set this callback.
	// If it returns true, authentication succeeded.
	OnAuth func(ctx *Context, authType string, user string, pass string) bool

	// Connect callback. It sets connect action and new host.
	// If len(newhost) > 0, host changes.
	OnConnect func(ctx *Context, host string) (ConnectAction ConnectAction,
		newHost string)

	// Request callback. It greets remote request.
	// If it returns non-nil response, stops processing remote request.
	OnRequest func(ctx *Context, req *http.Request) (resp *http.Response)

	// Response callback. It greets remote response.
	// Remote response sends after this callback.
	OnResponse func(ctx *Context, req *http.Request, resp *http.Response)

	// If ConnectAction is ConnectMitm, it sets chunked to Transfer-Encoding.
	// By default, true.
	MitmChunked bool

	// HTTP Authentication type. If it's not specified (""), uses "Basic".
	// By default, "".
	AuthType string

	// clamd Client
	ClamdStruct *viruscheck.ClamdStruct

	// DoH Settings
	DoHProxyList map[string]string
	DoHRt        map[string]http.RoundTripper

	signer *CaSigner
}

// Define Dialer for Proxy with Resolvers
type proxyDialer struct {
	resolvers  []string
	timeout    time.Duration
	dnsTimeout time.Duration
	ipv4       bool
	ipv6       bool
	//	LocalAddr     Addr
	fallbackDelay time.Duration
	keepAlive     time.Duration
}

// NewProxy returns a new Proxy has default CA certificate and key.
func NewProxy() (*Proxy, error) {
	logging.Printf("TRACE", "%s: called\n", logging.GetFunctionName())
	return NewProxyCert(nil, nil)
}

// NewProxyCert returns a new Proxy given CA certificate and key.
func NewProxyCert(caCert, caKey []byte) (*Proxy, error) {
	logging.Printf("TRACE", "%s: called\n", logging.GetFunctionName())

	prx := &Proxy{
		Rt:          http.DefaultTransport,
		MitmChunked: true,
		signer:      NewCaSignerCache(1024),
	}

	prx.Dial = NetDial

	prx.signer.Ca = &prx.Ca
	if caCert == nil {
		caCert = DefaultCaCert
	}
	if caKey == nil {
		caKey = DefaultCaKey
	}
	var err error
	prx.Ca, err = tls.X509KeyPair(caCert, caKey)
	if err != nil {
		return nil, err
	}
	return prx, nil
}

// NetDial returns a connection
func NetDial(ctx *Context, _, address string) (net.Conn, error) {
	logging.Printf("TRACE", "%s: SessionID:%d called\n", logging.GetFunctionName(), ctx.SessionNo)

	dnsTimeOut := time.Duration(readconfig.Config.Connection.DNSTimeout)
	timeOut := time.Duration(readconfig.Config.Connection.Timeout)
	keepAlive := time.Duration(readconfig.Config.Connection.Keepalive)
	fallbackTime := time.Duration(*readconfig.Config.Connection.FallbackTime)

	start := time.Now()
	var conn net.Conn
	var err error
	hostsOnly := *readconfig.Config.Connection.HostsOnly

	logging.Printf("DEBUG", "NetDial: SessionID:%d Connecting to address: %s\n", ctx.SessionNo, address)

	// Exclude Session 0 as this would create a DoH via proxy loop
	if (len(readconfig.Config.Connection.DNSServers) > 0 || hostsOnly) && ctx.SessionNo != 0 {
		// Custom dialer with resolver that forces the use of configured DNS servers
		pDialer := proxyDialer{
			resolvers:     readconfig.Config.Connection.DNSServers,
			timeout:       timeOut * time.Second,
			fallbackDelay: fallbackTime * time.Millisecond,
			keepAlive:     keepAlive * time.Second,
			dnsTimeout:    dnsTimeOut * time.Second,
			ipv4:          *readconfig.Config.Connection.IPv4,
			ipv6:          *readconfig.Config.Connection.IPv6,
		}
		conn, err = pDialer.Dial(ctx, "tcp", address)
	} else {
		// System Dialer * DNS resolvers
		newDial := net.Dialer{
			Timeout:   timeOut * time.Second, // Set the timeout duration
			KeepAlive: keepAlive * time.Second,
		}
		conn, err = newDial.DialContext(ctx.SessionContext, "tcp", address)
	}
	elapsed := time.Since(start)
	if err != nil {
		logging.Printf("ERROR", "NetDial: SessionID:%d Error connecting to address: %s elapsed time: %v error: %v\n", ctx.SessionNo, address, elapsed, err)
		return nil, err
	}
	logging.Printf("DEBUG", "NetDial: SessionID:%d Connected to ip: %s elapsed time: %v\n", ctx.SessionNo, conn.RemoteAddr().String(), elapsed)

	ctx.AccessLog.DestinationIP = conn.RemoteAddr().String()
	return conn, err
}

func (pd *proxyDialer) queryResolvers(ctx *Context, name string) ([]string, string, error) {
	logging.Printf("TRACE", "%s: SessionID:%d called\n", logging.GetFunctionName(), ctx.SessionNo)
	if len(pd.resolvers) == 0 {
		logging.Printf("ERROR", "queryResolvers: SessionID:%d No resolvers configured\n", ctx.SessionNo)
		return nil, "", errors.New("no resolvers configured")
	}

	type res struct {
		ips    []string
		server string
		err    error
	}
	ch := make(chan res, len(pd.resolvers))

	ctxResolvers, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Resolve against all configured resolvers in parallel
	// Fastest AAAA & A responding resolver wins
	for _, r := range pd.resolvers {
		resolver := r
		go func() {
			ips, err := pd.queryResolver(ctxResolvers, ctx, resolver, name)
			select {
			case ch <- res{ips, resolver, err}:
			case <-ctxResolvers.Done():
			}
		}()
	}

	var firstErr error
	for i := 0; i < len(pd.resolvers); i++ {
		select {
		case r := <-ch:
			if r.err == nil && len(r.ips) > 0 {
				cancel()
				return r.ips, r.server, nil
			}
			if firstErr == nil {
				firstErr = r.err
			}
		case <-ctxResolvers.Done():
			return nil, "", ctxResolvers.Err()
		}
	}

	if firstErr == nil {
		firstErr = errors.New("all resolvers returned empty answers")
		logging.Printf("ERROR", "resolveRace: SessionID:%d All resolvers returned empty answers\n", ctx.SessionNo)
	}
	return nil, "all", firstErr
}

func (pd *proxyDialer) queryResolver(ctxResolvers context.Context, ctx *Context, resolver, name string) ([]string, error) {
	logging.Printf("TRACE", "%s: SessionID:%d called\n", logging.GetFunctionName(), ctx.SessionNo)
	var ips []string

	// Resolve AAAA and A records
	ipsv6, err1 := pd.queryRecord(ctxResolvers, ctx, resolver, name, dns.TypeAAAA)
	ipsv4, err2 := pd.queryRecord(ctxResolvers, ctx, resolver, name, dns.TypeA)

	if err1 != nil && errors.Is(err1, context.Canceled) && errors.Is(err1, context.DeadlineExceeded) {
		logging.Printf("ERROR", "queryResolver: SessionID:%d No AAAA answers from %s error: %v\n", ctx.SessionNo, resolver, err1)
	}
	if err2 != nil && errors.Is(err2, context.Canceled) && errors.Is(err2, context.DeadlineExceeded) {
		logging.Printf("ERROR", "queryResolver: SessionID:%d No A answers from %s error: %v\n", ctx.SessionNo, resolver, err2)
	}
	if err1 != nil && err2 != nil {
		if errors.Is(err1, context.Canceled) && errors.Is(err1, context.DeadlineExceeded) && errors.Is(err2, context.Canceled) && errors.Is(err2, context.DeadlineExceeded) {
			logging.Printf("ERROR", "queryResolver: SessionID:%d No A/AAAA answers from %s\n", ctx.SessionNo, resolver)
			return nil, errors.New("no A/AAAA answer")
		}
		logging.Printf("DEBUG", "queryResolver: SessionID:%d No AAAA answers from %s error: context was canceled\n", ctx.SessionNo, resolver)
		return nil, context.Canceled
	}
	if len(ipsv6) == 0 && len(ipsv4) == 0 {
		logging.Printf("ERROR", "queryResolver: SessionID:%d No A/AAAA answers from %s error: empty answers\n", ctx.SessionNo, resolver)
		return nil, errors.New("no A/AAAA answer")

	}
	// return ipv6 & ipv4 IPs
	ips = append(ips, ipsv6...)
	ips = append(ips, ipsv4...)
	return ips, nil
}

func (pd *proxyDialer) queryRecord(ctxResolvers context.Context, ctx *Context, resolver, name string, qtype uint16) ([]string, error) {
	logging.Printf("TRACE", "%s: SessionID:%d called\n", logging.GetFunctionName(), ctx.SessionNo)
	var network string
	var address string
	var client *dns.Client
	var httpClient *http.Client
	m := dns.NewMsg(ensureDot(name), qtype)
	m.ID = dns.ID()
	m.RecursionDesired = true

	var cancel context.CancelFunc
	if pd.dnsTimeout > 0 {
		ctxResolvers, cancel = context.WithTimeout(ctxResolvers, pd.dnsTimeout)
		defer cancel()
	}

	var r *dns.Msg
	var err error

	if strings.HasPrefix(resolver, "https://") {
		// DoH queries
		// Can be via proxy, Netdial avoids loop when proxy name needs resolving too
		//
		u, err := url.Parse(resolver)
		if err != nil {
			logging.Printf("ERROR", "queryRecord: SessionID:%d Could not parse resolver %s: %v\n", ctx.SessionNo, resolver, err)
			return nil, err
		}
		u.Path = ""
		tlsConfig := readconfig.Config.Connection.TLSConf.Clone()
		host := u.Hostname()
		if net.ParseIP(host) == nil {
			tlsConfig.ServerName = host
		}
		tlsConfig.NextProtos = []string{"h2", "http/1.1"}

		// Check if DoH request goes via upstream proxy
		proxyURL := ctx.Prx.DoHProxyList[resolver]
		if proxyURL == "" {
			var transport = &http.Transport{
				TLSClientConfig:       tlsConfig,
				ForceAttemptHTTP2:     true,
				MaxIdleConns:          100,
				ResponseHeaderTimeout: 3 * time.Second,
				IdleConnTimeout:       90 * time.Second,
				TLSHandshakeTimeout:   10 * time.Second,
				ExpectContinueTimeout: 1 * time.Second,
			}

			httpClient = &http.Client{
				Transport: transport,
				Timeout:   pd.timeout,
			}
		} else {
			// use proxy RoundTrip function
			httpClient = &http.Client{
				Transport: ctx.Prx.DoHRt[resolver],
				Timeout:   pd.timeout,
			}
		}
		// Use POST based DoH query
		req, err := dnshttp.NewRequest("POST", resolver, m)
		if err != nil {
			logging.Printf("ERROR", "queryRecord: SessionID:%d Could not build DoH request: %v\n", ctx.SessionNo, err)
			return nil, err
		}
		req = req.WithContext(ctxResolvers)
		req.Header.Set("Content-Type", dnshttp.MimeType)
		req.Header.Set("Accept", dnshttp.MimeType)

		logging.Printf("DEBUG", "queryRecord: SessionID:%d Use DOH resolver %s\n", ctx.SessionNo, resolver)

		start := time.Now()
		// #nosec G704 -- resolver URL comes from trusted, access controlled configuration; not user-controlled input
		resp, err2 := httpClient.Do(req)
		elapsed := time.Since(start)

		if err2 != nil {
			logging.Printf("ERROR", "queryRecord: SessionID:%d Could not read DoH response elapsed time: %v error: %v\n", ctx.SessionNo, elapsed, err2)
			return nil, err2
		}
		defer func() { _ = resp.Body.Close() }()

		r, err = dnshttp.Response(resp)
		if err != nil {
			logging.Printf("ERROR", "queryRecord: SessionID:%d Could not unpack DoH response elapsed time: %v error: %v\n", ctx.SessionNo, elapsed, err)
			return nil, err
		}
		logging.Printf("DEBUG", "queryRecord: SessionID:%d Successful response from %s for %s elapsed time: %v\n", ctx.SessionNo, resolver, dns.TypeToString[qtype], elapsed)
	} else {
		if strings.HasPrefix(resolver, "tls://") {
			// TLS encrypted DNS queries
			network = "tcp"
			address = strings.TrimPrefix(resolver, "tls://")
			if !strings.Contains(address, ":") {
				address += ":853" // default DoT port
			}
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				logging.Printf("DEBUG", "queryRecord: SessionID:%d Invalid DOT resolver %s\n", ctx.SessionNo, resolver)
				return nil, errors.New("invalid dns over tcp  resolver")
			}

			tlsConfig := readconfig.Config.Connection.TLSConf.Clone()
			if net.ParseIP(host) == nil {
				tlsConfig.ServerName = host
			}
			tlsConfig.NextProtos = []string{"dot"}
			transport := dns.NewTransport()
			transport.TLSConfig = tlsConfig
			transport.ReadTimeout = pd.dnsTimeout
			transport.WriteTimeout = pd.dnsTimeout
			client = dns.NewClient()
			client.Transport = transport
			logging.Printf("DEBUG", "queryRecord: SessionID:%d Use DOT resolver %s\n", ctx.SessionNo, resolver)
		} else {
			// Default: UDP with TCP fallback
			transport := dns.NewTransport()
			transport.ReadTimeout = pd.dnsTimeout
			transport.WriteTimeout = pd.dnsTimeout
			client = dns.NewClient()
			client.Transport = transport
			network = "udp"
			address = resolver
			if !strings.Contains(address, ":") {
				address += ":53"
			}
			logging.Printf("DEBUG", "queryRecord: SessionID:%d Use UDP/TCP resolver %s\n", ctx.SessionNo, resolver)
		}

		start := time.Now()
		r, _, err = client.Exchange(ctxResolvers, m, network, address)
		if err != nil {
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				logging.Printf("DEBUG", "queryRecord: SessionID:%d Resolver %s error: context was canceled for %s record\n", ctx.SessionNo, resolver, dns.TypeToString[qtype])
				return nil, ctxResolvers.Err()
			}
			if r == nil {
				logging.Printf("ERROR", "queryRecord: SessionID:%d exchange failed from %s for %s error: %v\n", ctx.SessionNo, resolver, dns.TypeToString[qtype], err)
				return nil, errors.New("exchange failed")
			}
			if !r.Truncated {
				logging.Printf("ERROR", "queryRecord: SessionID:%d exchange failed from %s for %s error: %v\n", ctx.SessionNo, resolver, dns.TypeToString[qtype], err)
				return nil, errors.New("exchange failed")
			}
		}
		elapsed := time.Since(start)

		if network == "udp" && r.Truncated {
			// Only Fallback for UDP based queries
			logging.Printf("DEBUG", "queryRecord: SessionID:%d udp response truncated from %s for %s; falling back to tcp elapsed time: %v\n", ctx.SessionNo, resolver, dns.TypeToString[qtype], elapsed)
			start := time.Now()
			r, _, err = client.Exchange(ctxResolvers, m, "tcp", resolver)
			elapsed := time.Since(start)
			if err != nil {
				if err == context.Canceled || err == context.DeadlineExceeded {
					logging.Printf("DEBUG", "queryRecord: SessionID:%d Resolver %s error: tcp context was canceled for %s record\n", ctx.SessionNo, resolver, dns.TypeToString[qtype])
					return nil, ctxResolvers.Err()
				}
				logging.Printf("ERROR", "queryRecord: SessionID:%d tcp exchange failed after truncation from %s for %s elapsed time: %v  error: %v\n", ctx.SessionNo, resolver, dns.TypeToString[qtype], elapsed, err)
				return nil, errors.New("tcp exchange failed after truncation")
			}
		}
		logging.Printf("DEBUG", "queryRecord: SessionID:%d Successful response from %s for %s elapsed time: %v\n", ctx.SessionNo, resolver, dns.TypeToString[qtype], elapsed)

	}
	if r.Rcode != dns.RcodeSuccess {
		logging.Printf("ERROR", "queryRecord: SessionID:%d Resolver rcode: %s from: %s for %s\n", ctx.SessionNo, dns.RcodeToString[r.Rcode], resolver, dns.TypeToString[qtype])
		return nil, errors.New("rcode!=success")
	}

	var out []string
	for _, rr := range r.Answer {
		switch x := rr.(type) {
		case *dns.A:
			if ad, ok := x.Data().(rdata.A); ok {
				out = append(out, ad.Addr.String())
			}
		case *dns.AAAA:
			if ad, ok := x.Data().(rdata.AAAA); ok {
				out = append(out, ad.Addr.String())
			}
		}
	}
	return out, nil
}

func ensureDot(name string) string {
	if strings.HasSuffix(name, ".") {
		return name
	}
	return name + "."
}

func hostsFilePath() string {
	if runtime.GOOS == "windows" {
		return `C:\Windows\System32\drivers\etc\hosts`
	}
	return "/etc/hosts"
}

func resolveFromHosts(ctx *Context, hostsfile string, host string) ([]string, string, error) {
	logging.Printf("TRACE", "%s: SessionID:%d called\n", logging.GetFunctionName(), ctx.SessionNo)
	var file = hostsfile
	if file == "" {
		file = hostsFilePath()
	}

	// #nosec G304 -- path comes from trusted, access controlled configuration; not user-controlled input
	f, err := os.OpenFile(file, os.O_RDONLY, 0600)
	if err != nil {
		logging.Printf("ERROR", "resolveFromHosts: SessionID:%d Error open hosts file %s: %v\n", ctx.SessionNo, file, err)
		return nil, file, nil
	}
	defer func() { _ = f.Close() }()

	var results []string

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()

		// Strip comments
		if idx := strings.Index(line, "#"); idx != -1 {
			line = line[:idx]
		}

		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}

		ip := fields[0]
		for _, h := range fields[1:] {
			if strings.EqualFold(h, host) {
				results = append(results, ip)
			}
		}
	}

	if err := scanner.Err(); err != nil {
		logging.Printf("ERROR", "resolveFromHosts: SessionID:%d Error scanning hosts file %s: %v\n", ctx.SessionNo, file, err)
		return nil, file, nil
	}

	if len(results) == 0 {
		return nil, file, nil
	}

	return results, file, nil
}

// Dial implements Dialer with provided resolvers
func (pd *proxyDialer) Dial(ctx *Context, network, address string) (net.Conn, error) {
	logging.Printf("TRACE", "%s: SessionID:%d called\n", logging.GetFunctionName(), ctx.SessionNo)
	var mu sync.Mutex
	var ips []string
	var dnsServer string
	hostsFirst := *readconfig.Config.Connection.HostsFirst
	hostsOnly := *readconfig.Config.Connection.HostsOnly
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		logging.Printf("ERROR", "Dial: SessionID:%d Error connecting to address: %s error: %v\n", ctx.SessionNo, address, err)
		return nil, errors.New("invalid address")
	}
	if ip := net.ParseIP(host); ip != nil {
		logging.Printf("DEBUG", "Dial: SessionID:%d Host %s is already an IP address\n", ctx.SessionNo, ip.String())
		newDial := net.Dialer{
			Timeout:   pd.timeout,
			KeepAlive: pd.keepAlive,
		}
		return newDial.DialContext(ctx.SessionContext, network, address)
	}

	start := time.Now()
	if hostsFirst || hostsOnly {
		ips, dnsServer, err = resolveFromHosts(ctx, readconfig.Config.Connection.HostsFile, host)
		if err != nil || len(ips) <= 0 {
			if err != nil {
				logging.Printf("DEBUG", "Dial: SessionID:%d Ignore hosts resolver for host %s error: %v\n", ctx.SessionNo, host, err)
			} else {
				logging.Printf("DEBUG", "Dial: SessionID:%d Ignore hosts resolver for host %s error: no ip\n", ctx.SessionNo, host)
			}
			if !hostsOnly {
				ips, dnsServer, err = pd.queryResolvers(ctx, host)
				if err != nil {
					elapsed := time.Since(start)
					logging.Printf("ERROR", "Dial: SessionID:%d Failed to resolve host: %s resolver: %s elapsed time: %v error: %v\n", ctx.SessionNo, host, dnsServer, elapsed, err)
					return nil, errors.New("resolve failed")
				}
			}
		}
	} else {
		ips, dnsServer, err = pd.queryResolvers(ctx, host)
		if err != nil || len(ips) <= 0 {
			elapsed := time.Since(start)
			logging.Printf("ERROR", "Dial: SessionID:%d Failed to resolve host: %s resolver: %s elapsed time: %v error: %v\n", ctx.SessionNo, host, dnsServer, elapsed, err)
			ips, dnsServer, err = resolveFromHosts(ctx, readconfig.Config.Connection.HostsFile, host)
			if err != nil {
				logging.Printf("DEBUG", "Dial: SessionID:%d Ignore hosts resolver for host %s error: %v\n", ctx.SessionNo, host, err)
				return nil, errors.New("resolve failed")
			}
		}
	}
	elapsed := time.Since(start)
	if len(ips) <= 0 {
		logging.Printf("DEBUG", "Dial: SessionID:%d Resolver %s resolved host %s to no ip in %v\n", ctx.SessionNo, dnsServer, host, elapsed)
		return nil, errors.New("resolved to no IPs")
	}
	logging.Printf("DEBUG", "Dial: SessionID:%d Resolver %s resolved host %s to ips: %v elapsed time: %v\n", ctx.SessionNo, dnsServer, host, ips, elapsed)

	lctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var lastErr error
	var wg sync.WaitGroup
	result := make(chan net.Conn, 1)

	var haveIPv6IP = false
	for _, ipStr := range ips {
		ip := net.ParseIP(ipStr)
		if ip == nil {
			continue
		}
		if ip.To4() == nil {
			haveIPv6IP = true
		}
	}
	start = time.Now()
	for _, ipStr := range ips {
		ip := net.ParseIP(ipStr)
		if ip == nil {
			logging.Printf("DEBUG", "Dial: SessionID:%d Skipping invalid ip %s\n", ctx.SessionNo, ipStr)
			continue
		}
		if ip.To4() != nil {
			if !pd.ipv4 {
				logging.Printf("DEBUG", "Dial: SessionID:%d Skipping IPv4 ip %s\n", ctx.SessionNo, ipStr)
				continue
			}
			if pd.ipv6 && haveIPv6IP {
				logging.Printf("DEBUG", "Dial: SessionID:%d Trying IPv4 ip %s after delay of %v\n", ctx.SessionNo, ipStr, pd.fallbackDelay)
			} else {
				logging.Printf("DEBUG", "Dial: SessionID:%d Trying IPv4 ip %s\n", ctx.SessionNo, ipStr)
			}
		} else {
			if !pd.ipv6 {
				logging.Printf("DEBUG", "Dial: SessionID:%d Skipping IPv6 ip %s\n", ctx.SessionNo, ipStr)
				continue
			}
			logging.Printf("DEBUG", "Dial: SessionID:%d Trying IPv6 ip %s\n", ctx.SessionNo, ipStr)
		}

		wg.Add(1)
		go func(ip net.IP) {
			defer wg.Done()

			address := net.JoinHostPort(ip.String(), port)
			dialer := &net.Dialer{
				Timeout:   pd.timeout,
				KeepAlive: pd.keepAlive,
			}

			if ip.To4() != nil {
				if pd.fallbackDelay > 0 && pd.ipv6 && haveIPv6IP {
					time.Sleep(pd.fallbackDelay)
				}
			}
			conn, err := dialer.DialContext(lctx, "tcp", address)
			if err == nil {
				select {
				case result <- conn:
					cancel()
				default:
					_ = conn.Close()
				}
			} else {
				if lctx.Err() == context.Canceled || lctx.Err() == context.DeadlineExceeded {
					logging.Printf("DEBUG", "Dial: SessionID:%d Connecting to address %s context was canceled\n", ctx.SessionNo, address)
				} else {
					logging.Printf("ERROR", "Dial: SessionID:%d Error connecting to address %s error: %v\n", ctx.SessionNo, address, err)
				}
				mu.Lock()
				lastErr = err
				mu.Unlock()
			}
		}(ip)
	}

	go func() {
		wg.Wait()
		close(result)
	}()

	connLocal, ok := <-result
	if ok {
		if connLocal != nil {
			elapsed := time.Since(start)
			logging.Printf("DEBUG", "Dial: SessionID:%d Dialed host: %s ip: %s elapsed time: %v\n", ctx.SessionNo, host, connLocal.RemoteAddr().String(), elapsed)
			return connLocal, nil
		}
	}
	elapsed = time.Since(start)
	mu.Lock()
	logging.Printf("ERROR", "Dial: SessionID:%d Connect failed to host: %s ips: %v elapsed time: %v error: %v\n", ctx.SessionNo, host, ips, elapsed, lastErr)
	mu.Unlock()
	return nil, errors.New("connect failed to all resolved IPs")

}

// CleanUntrustedString removes non printable characters
func CleanUntrustedString(ctx *Context, key string, s string) string {
	logging.Printf("TRACE", "%s: SessionID:%d called\n", logging.GetFunctionName(), ctx.SessionNo)
	var b strings.Builder
	var logged bool
	for _, r := range s {
		if r >= 32 && r < 127 { // printable ASCII
			b.WriteRune(r)
		} else {
			if !logged {
				logging.Printf("WARNING", "CleanUntrustedString: SessionID:%d Found invalid character in %s: Removed it !\n", ctx.SessionNo, key)
				logged = true
			}
		}
	}
	return b.String()
}

func clientIP(ctx *Context, r *http.Request) string {
	logging.Printf("TRACE", "%s: SessionID:%d called\n", logging.GetFunctionName(), ctx.SessionNo)
	// 1. Try Forwarded (RFC 7239)
	if ip := fromForwarded(ctx, r); ip != "" {
		return ip
	}

	// 2. Try X-Forwarded-For
	if ip := fromXFF(ctx, r); ip != "" {
		return ip
	}

	return ""
}

func fromForwarded(ctx *Context, r *http.Request) string {
	logging.Printf("TRACE", "%s: SessionID:%d called\n", logging.GetFunctionName(), ctx.SessionNo)
	values := r.Header.Values("Forwarded")
	if len(values) == 0 {
		return ""
	}

	combined := CleanUntrustedString(ctx, "Forwarded header", strings.Join(values, ","))
	entries := strings.Split(combined, ",")

	for _, entry := range entries {
		parts := strings.Split(entry, ";")
		for _, p := range parts {
			p = strings.TrimSpace(p)
			if strings.HasPrefix(strings.ToLower(p), "for=") {
				v := strings.TrimPrefix(p, "for=")
				v = strings.Trim(v, "\"") // remove quotes
				v = strings.Trim(v, "[]") // remove IPv6 brackets

				if net.ParseIP(v) != nil {
					logging.Printf("DEBUG", "fromForwarded: SessionID:%d Forwarded IP: %s\n", ctx.SessionNo, v)
					return v
				}
			}
		}
	}
	logging.Printf("ERROR", "fromForwarded: SessionID:%d Invalid Forwarded IP: %s\n", ctx.SessionNo, combined)
	return ""
}

func fromXFF(ctx *Context, r *http.Request) string {
	logging.Printf("TRACE", "%s: SessionID:%d called\n", logging.GetFunctionName(), ctx.SessionNo)
	xff := CleanUntrustedString(ctx, "X-Forwarded-For header", r.Header.Get("X-Forwarded-For"))
	if xff == "" {
		return ""
	}

	parts := strings.Split(xff, ",")
	for _, p := range parts {
		ip := strings.TrimSpace(p)
		if net.ParseIP(ip) != nil {
			logging.Printf("DEBUG", "fromXFF: SessionID:%d X-Forwarded-For IP: %s\n", ctx.SessionNo, ip)
			return ip
		}
	}
	logging.Printf("ERROR", "fromXFF: SessionID:%d Invalid X-Forwarded-For IP: %s\n", ctx.SessionNo, xff)
	return ""
}

// ServeHTTP implements http.Handler.
func (prx *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	logging.Printf("TRACE", "%s: SessionID:%d called\n", logging.GetFunctionName(), prx.SessionNo)
	ctx := &Context{Prx: prx,
		SessionNo:      atomic.LoadInt64(&prx.SessionNo),
		TCPState:       &protocol.TCPStruct{},
		WebsocketState: &protocol.WSStruct{},
		Rt:             prx.Rt,
		SessionContext: r.Context(),
		Dial:           prx.Dial}

	defer func() {
		rec := recover()
		if rec != nil {
			if err, ok := rec.(error); ok && prx.OnError != nil {
				prx.OnError(ctx, "ServeHTTP", ErrPanic, err)
			}
			panic(rec)
		}
	}()
	// Set default with NetDial
	ctx.Rt = &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
		DialContext: func(context context.Context, network, addr string) (net.Conn, error) {
			ctx.SessionContext = context
			return NetDial(ctx, network, addr)
		},
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		ResponseHeaderTimeout: 3 * time.Second,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
	// Initialise access log values
	ctx.AccessLog.Proxy, _ = os.Hostname()
	ctx.AccessLog.SessionID = ctx.SessionNo
	ctx.AccessLog.SourceIP = CleanUntrustedString(ctx, "RemoteAddr", r.RemoteAddr)
	ctx.AccessLog.DestinationIP = ""
	ctx.AccessLog.UserAgent = CleanUntrustedString(ctx, "User-Agent", r.Header.Get("User-Agent"))
	ctx.AccessLog.ForwardedIP = clientIP(ctx, r)
	ctx.AccessLog.UpstreamProxyIP = ""
	ctx.AccessLog.Method = CleanUntrustedString(ctx, "Method", r.Method)
	ctx.AccessLog.Scheme = CleanUntrustedString(ctx, "Scheme", r.URL.Scheme)
	ctx.AccessLog.URL = CleanUntrustedString(ctx, "URL", r.URL.Redacted())
	ctx.AccessLog.Version = CleanUntrustedString(ctx, "Protocol", r.Proto)
	ctx.AccessLog.Status = ""
	ctx.AccessLog.BytesIN = 0
	ctx.AccessLog.BytesOUT = 0
	ctx.AccessLog.Protocol = ""
	ctx.AccessLog.Starttime = time.Now()
	ctx.AccessLog.Endtime = time.Now()
	ctx.AccessLog.Duration = time.Duration(0)
	addr, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
	if !ok {
		prx.OnError(ctx, "ServeHTTP", ErrPanic, errors.New("can't get local address"))
		return
	}

	// Get the local address from the connection
	localAddr, ok := addr.(*net.TCPAddr)
	if !ok {
		prx.OnError(ctx, "ServeHTTP", ErrPanic, errors.New("can't get local address"))
		return
	}
	ctx.AccessLog.ProxyIP = localAddr.String()

	logging.AccesslogWriteStart(ctx.AccessLog)

	if ctx.doAccept(w, r) {
		return
	}

	if ctx.doAuth(w, r) {
		return
	}
	r.Header.Del("Proxy-Connection")
	r.Header.Del("Proxy-Authenticate")
	r.Header.Del("Proxy-Authorization")

	if b := ctx.doConnect(w, r); b {
		// logging.Printf("DEBUG", "ServeHTTP: SessionID:%d doConnect %t\n", ctx.SessionNo,b)
		return
	}
	logging.Printf("DEBUG", "ServeHTTP: SessionID:%d doConnect %t\n", ctx.SessionNo, false)

	for {
		var w2 = w
		var r2 = r
		var cyclic = false

		// logging.Printf("DEBUG", "ServeHTTP: SessionID:%d ConnectAction: %v\n", ctx.SessionNo,ctx.ConnectAction)
		switch ctx.ConnectAction {
		case ConnectMitm:
			if prx.MitmChunked {
				cyclic = true
			}
			// logging.Printf("DEBUG", "ServeHTTP: SessionID:%d Call doMitm\n", ctx.SessionNo)
			w2, r2 = ctx.doMitm()
		}
		if w2 == nil || r2 == nil {
			break
		}
		//r.Header.Del("Accept-Encoding")
		//r.Header.Del("Connection")
		ctx.SubSessionNo.Add(1)
		b, err := ctx.doRequest(w2, r2)
		if err != nil {
			// logging.Printf("DEBUG", "ServeHTTP: SessionID:%d doRequest: %t Error: %v\n", ctx.SessionNo,b,err)
			break
		}
		// logging.Printf("DEBUG", "ServeHTTP: SessionID:%d doRequest: %t\n", ctx.SessionNo,b)
		if b {
			if !cyclic {
				break
			}
			continue
		}
		if err := ctx.doResponse(w2, r2); err != nil || !cyclic {
			// logging.Printf("DEBUG", "ServeHTTP: SessionID:%d doResponse Error: %v\n", ctx.SessionNo,err)
			break
		}
	}

	if ctx.hijTLSConn != nil {
		_ = ctx.hijTLSConn.Close()
	}
}
