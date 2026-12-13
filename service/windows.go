// Copyright 2012 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build windows

// Package service provides Windows-specific service integration for myproxy.
//
// It implements the Windows service entry point and helpers for installing,
// starting, and controlling the proxy as a Windows service.
package service

import (
	"bufio"
	"flag"
	"fmt"
	"log"
	"myproxy/logging"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
	"golang.org/x/term"
)

var svcName = "myproxy"

// Service is the main entry point split by OS
func Service(args []string) {
	var err error
	var action string
	var configFilename string
	var cF string
	var fS os.FileInfo
	var state svc.State

	if len(args) == 0 {
		log.Printf("ERROR: Service: missing argument list\n")
		return
	}
	CommandLine := flag.NewFlagSet("Service", flag.ExitOnError)

	CommandLine.StringVar(&action, "a", "none", "Windows service action to run. Options are install, start, stop, pause, continue, status and remove")
	CommandLine.StringVar(&configFilename, "c", "myproxy.yaml", "Specify configuration filename.")

	err = CommandLine.Parse(args[1:])
	if err != nil {
		log.Printf("ERROR: runProxy: error parsing arguments: %v\n", err)
		return
	}

	cF, err = filepath.Abs(configFilename)
	if err != nil {
		log.Printf("ERROR: Service: cannot determine absolute file path of configuration file: %s\n", configFilename)
		return
	}
	fS, err = os.Stat(cF)
	if err == nil {
		if fS.Mode().IsDir() {
			log.Printf("ERROR: Service: configuration file %s is a directory\n", configFilename)
			return
		}
	}
	configFilename = cF

	inService, err := svc.IsWindowsService()
	if err != nil {
		log.Printf("ERROR: Service: failed to determine if we are running in service: %v\n", err)
	} else {
		log.Printf("DEBUG: Service: inService: %t\n", inService)
	}
	if inService {
		runService(svcName)
		return
	}

	cmd := strings.ToLower(action)

	log.Printf("INFO: Service: run command %s\n", cmd)
	switch cmd {
	case "autostart":
		err = updateService(svcName, cmd)
	case "manualstart":
		err = updateService(svcName, cmd)
	case "install":
		var bytePassword []byte
		fmt.Printf("Enter User for service %s (This user will be the user to authenticate to upstream proxies if necessary): ", svcName)
		scanner := bufio.NewScanner(os.Stdin)
		scanner.Scan()
		err = scanner.Err()
		if err != nil {
			logging.Printf("ERROR", "Service: Service user password read error: %v\n", err)
			fmt.Printf("ERROR: Service: Service user password read error: %v\n", err)
			return
		}
		fmt.Printf("\n")
		serviceUser := scanner.Text()
		fmt.Printf("Enter Password for %s: ", serviceUser)
		// #nosec G115 (CWE-190) -- save
		fd := int(os.Stdin.Fd())
		bytePassword, err = term.ReadPassword(fd)
		if err != nil {
			logging.Printf("ERROR", "Service: Service user password read error: %v\n", err)
			fmt.Printf("ERROR: Service: Service user password read error: %v\n", err)
			return
		}
		fmt.Printf("\n")
		err = installService(svcName, "myproxy Service", serviceUser, string(bytePassword), configFilename)
	case "remove":
		err = removeService(svcName)
	case "start":
		err = startService(svcName, configFilename)
	case "stop":
		state, err = controlService(svcName, svc.Stop, svc.Stopped)
	case "pause":
		state, err = controlService(svcName, svc.Pause, svc.Paused)
	case "continue":
		state, err = controlService(svcName, svc.Continue, svc.Running)
	case "status":
		state, err = controlService(svcName, svc.Interrogate, 0)
	default:
		log.Printf("INFO: Service: run interactive\n")
		runProxy(args[:])
		time.Sleep(2 * time.Second)
	}
	if err != nil {
		log.Printf("ERROR: Service: failed to %s %s: %v\n", cmd, svcName, err)
	} else {
		log.Printf("INFO: Service: status %s\n", stateName(state))
	}
}

func exePath() (string, error) {
	logging.Printf("TRACE", "%s: called\n", logging.GetFunctionName())
	prog := filepath.Clean(os.Args[0])
	p, err := filepath.Abs(prog)
	if err != nil {
		return "", err
	}
	pe := p
	if filepath.Ext(pe) == "" {
		pe += ".exe"
		// #nosec G703 -- operator-supplied path; trusted in this deployment
		fi, err := os.Stat(pe)
		if err == nil {
			if !fi.Mode().IsDir() {
				return pe, nil
			}
			err = fmt.Errorf("%s is directory", pe)
		}
		return "", err
	}
	// #nosec G703 -- operator-supplied path; trusted in this deployment
	fi, err := os.Stat(p)
	if err == nil {
		if !fi.Mode().IsDir() {
			return p, nil
		}
		err = fmt.Errorf("%s is directory", p)
	}
	return "", err
}

func installService(name, desc string, username string, password string, configFile string) error {
	logging.Printf("TRACE", "%s: called\n", logging.GetFunctionName())
	var serviceConfig mgr.Config
	exepath, err := exePath()
	if err != nil {
		return err
	}
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer func() { _ = m.Disconnect() }()
	s, err := m.OpenService(name)
	if err == nil {
		_ = s.Close()
		return fmt.Errorf("service %s already exists", name)
	}
	serviceConfig.DisplayName = desc
	serviceConfig.Description = "Runs a local web proxy Service"
	serviceConfig.ServiceStartName = username
	serviceConfig.Password = password
	s, err = m.CreateService(name, exepath, serviceConfig, "-c", configFile)
	if err != nil {
		return err
	}
	defer func() { _ = s.Close() }()
	return nil
}

func updateService(name, config string) error {
	logging.Printf("TRACE", "%s: called\n", logging.GetFunctionName())
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer func() { _ = m.Disconnect() }()
	s, err := m.OpenService(name)
	if err != nil {
		return fmt.Errorf("service %s is not installed", name)
	}
	serviceConfig, err := s.Config()
	if err != nil {
		return err
	}
	switch {
	case config == "autostart":
		serviceConfig.StartType = mgr.StartAutomatic
	case config == "manualstart":
		serviceConfig.StartType = mgr.StartManual
	}
	err = s.UpdateConfig(serviceConfig)
	if err != nil {
		return err
	}
	defer func() { _ = s.Close() }()
	return nil
}

func removeService(name string) error {
	logging.Printf("TRACE", "%s: called\n", logging.GetFunctionName())
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer func() { _ = m.Disconnect() }()
	s, err := m.OpenService(name)
	if err != nil {
		return fmt.Errorf("service %s is not installed", name)
	}
	defer func() { _ = s.Close() }()
	err = s.Delete()
	if err != nil {
		return err
	}
	return nil
}

func startService(name string, configFile string) error {
	logging.Printf("TRACE", "%s: called\n", logging.GetFunctionName())
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer func() { _ = m.Disconnect() }()
	s, err := m.OpenService(name)
	if err != nil {
		return fmt.Errorf("could not access service: %v", err)
	}
	defer func() { _ = s.Close() }()
	logging.Printf("INFO", "startService: Starting service %s with configuration file: %s\n", name, configFile)
	err = s.Start("-c", configFile)
	if err != nil {
		return fmt.Errorf("could not start service: %v", err)
	}
	logging.Printf("INFO", "startService: Started service %s\n", name)
	return nil
}

func controlService(name string, c svc.Cmd, to svc.State) (svc.State, error) {
	logging.Printf("TRACE", "%s: called\n", logging.GetFunctionName())
	m, err := mgr.Connect()
	if err != nil {
		return 0, err
	}
	defer func() { _ = m.Disconnect() }()
	s, err := m.OpenService(name)
	if err != nil {
		return 0, fmt.Errorf("could not access service: %v", err)
	}
	defer func() { _ = s.Close() }()
	status, err := s.Control(c)
	if err != nil {
		return 0, fmt.Errorf("could not send control=%d: %v", c, err)
	}
	timeout := time.Now().Add(10 * time.Second)
	for c != svc.Interrogate && status.State != to {
		if timeout.Before(time.Now()) {
			return 0, fmt.Errorf("timeout waiting for service to go to state=%d", to)
		}
		time.Sleep(300 * time.Millisecond)
		status, err = s.Query()
		if err != nil {
			return 0, fmt.Errorf("could not retrieve service status: %v", err)
		}
	}
	return status.State, err
}

func runService(name string) {
	logging.Printf("TRACE", "%s: called\n", logging.GetFunctionName())
	var err error

	logging.Printf("INFO", "runService: Starting service %s\n", name)
	run := svc.Run
	err = run(name, &myproxyService{})
	if err != nil {
		logging.Printf("ERROR", "runService: Service %s failed: %v\n", name, err)
		return
	}
	logging.Printf("INFO", "runService: Service %s stopped\n", name)
}

type myproxyService struct{}

func (m *myproxyService) Execute(args []string, r <-chan svc.ChangeRequest, changes chan<- svc.Status) (ssec bool, errno uint32) {
	logging.Printf("TRACE", "%s: called\n", logging.GetFunctionName())
	const cmdsAccepted = svc.AcceptStop | svc.AcceptShutdown | svc.AcceptPauseAndContinue
	changes <- svc.Status{State: svc.StartPending}

	if len(args) > 0 {
		logging.Printf("DEBUG", "Execute: Service args: %s\n", strings.Join(args[:], ","))
		go runProxy(args[:])
		logging.Printf("DEBUG", "Execute: Run proxy\n")
	} else {
		logging.Printf("DEBUG", "Execute: No service args\n")
		var largs = []string{"myproxy"}
		go runProxy(largs)
		logging.Printf("DEBUG", "Execute: Run proxy\n")
	}
	changes <- svc.Status{State: svc.Running, Accepts: cmdsAccepted}
loop:
	for c := range r {
		switch c.Cmd {
		case svc.Interrogate:
			changes <- c.CurrentStatus
		case svc.Stop, svc.Shutdown:
			break loop
		case svc.Pause:
			changes <- svc.Status{State: svc.Paused, Accepts: cmdsAccepted}
		case svc.Continue:
			changes <- svc.Status{State: svc.Running, Accepts: cmdsAccepted}
		default:
			logging.Printf("ERROR", "Execute: Unexpected control request #%d", c)
		}
	}
	changes <- svc.Status{State: svc.StopPending}
	return false, 0
}

func stateName(state svc.State) string {
	logging.Printf("TRACE", "%s: called\n", logging.GetFunctionName())
	switch {
	case state == svc.Stopped:
		return "Stopped"
	case state == svc.StartPending:
		return "StartPending"
	case state == svc.StopPending:
		return "StopPending"
	case state == svc.Running:
		return "Running"
	case state == svc.ContinuePending:
		return "ContinuePending"
	case state == svc.PausePending:
		return "PausePending"
	case state == svc.Paused:
		return "Paused"
	default:
		return "Default"
	}

}
