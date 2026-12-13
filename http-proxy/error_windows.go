//go:build windows

// Package httpproxy provides a customizable HTTP proxy and supporting helpers.
package httpproxy

import (
	"errors"
	"io"
	"myproxy/logging"
	"net"
	"syscall"
)

// Library specific errors.
var (
	ErrPanic                       = NewError("panic")
	ErrResponseWrite               = NewError("response write")
	ErrRequestRead                 = NewError("request read")
	ErrRemoteConnect               = NewError("remote connect")
	ErrNotSupportHijacking         = NewError("hijacking not supported")
	ErrTLSSignHost                 = NewError("TLS sign host")
	ErrTLSHandshake                = NewError("TLS handshake")
	ErrAbsURLAfterCONNECT          = NewError("absolute URL after CONNECT")
	ErrRoundTrip                   = NewError("round trip")
	ErrUnsupportedTransferEncoding = NewError("unsupported transfer encoding")
	ErrNotSupportHTTPVer           = NewError("http version not supported")
)

// Error struct is base of library specific errors.
type Error struct {
	ErrString string
}

// NewError returns a new Error.
func NewError(errString string) *Error {
	return &Error{errString}
}

// Error implements error interface.
func (e *Error) Error() string {
	logging.Printf("TRACE", "%s: called\n", logging.GetFunctionName())
	return e.ErrString
}

func IsConnectionClosed(err error) bool {
	logging.Printf("TRACE", "%s: called\n", logging.GetFunctionName())
	if err == nil {
		return false
	}
	if err == io.EOF {
		return true
	}

	switch {
	case
		errors.Is(err, net.ErrClosed),
		errors.Is(err, io.EOF),
		errors.Is(err, syscall.ECONNRESET),
		errors.Is(err, syscall.EPROTOTYPE),
		errors.Is(err, syscall.EPIPE),
		errors.Is(err, syscall.ERROR_BROKEN_PIPE),
		errors.Is(err, io.ErrClosedPipe),
		errors.Is(err, syscall.WSAECONNABORTED):
		return true
	default:
		return false
	}

	// Do not understand the below - maybe syscall error handling changed.
	// e.g. splice: broken pipe error is not seen as EPIPE
	// Dump shows
	// &net.OpError {
	//   ....
	//   Err: &os.SyscallError {#4
	//      Syscall: "splice",
	//      Err: 0x20,
	//   },
	// }
	// Use above instead.
	//i := 0
	//var newerr = &err
	//for opError, ok := (*newerr).(*net.OpError); ok && i < 10; {
	//	i++
	//	newerr = &opError.Err
	//	if syscallError, ok := (*newerr).(*os.SyscallError); ok {
	//		if syscallError.Err == syscall.EPIPE || syscallError.Err == syscall.ECONNRESET || syscallError.Err == syscall.EPROTOTYPE {
	//			return true
	//		}
	//	}
	//}
	return false
}
