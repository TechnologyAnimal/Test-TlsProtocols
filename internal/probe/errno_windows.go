//go:build windows

package probe

import "syscall"

// Winsock error codes. Package syscall exports only some of them, and its
// ECONNREFUSED etc. are invented values that Winsock never returns.
const (
	wsaENETUNREACH  syscall.Errno = 10051
	wsaECONNABORTED syscall.Errno = 10053 // reported when the peer's reset discards pending data
	wsaECONNRESET   syscall.Errno = 10054
	wsaECONNREFUSED syscall.Errno = 10061
	wsaEHOSTUNREACH syscall.Errno = 10065
)

var (
	refusedErrnos     = []syscall.Errno{wsaECONNREFUSED, syscall.ECONNREFUSED}
	resetErrnos       = []syscall.Errno{wsaECONNRESET, wsaECONNABORTED, syscall.ECONNRESET, syscall.ECONNABORTED}
	unreachableErrnos = []syscall.Errno{wsaENETUNREACH, wsaEHOSTUNREACH, syscall.ENETUNREACH, syscall.EHOSTUNREACH}
)
