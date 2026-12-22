// Package listen creates TCP or Unix-socket listeners and owns the Unix
// socket file lifecycle.
package listen

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"
)

const maxUnixSocketPathLen = 107

const unixProbeTimeout = 250 * time.Millisecond

// IsUnix reports whether rawAddr is a unix:/path listen address.
func IsUnix(rawAddr string) bool {
	return strings.HasPrefix(rawAddr, "unix:")
}

// New returns a listener for rawAddr: a unix:/absolute/path address gets the
// full Unix socket lifecycle, while any other address is bound as TCP.
func New(rawAddr string, mode os.FileMode) (net.Listener, error) {
	if !IsUnix(rawAddr) {
		return net.Listen("tcp", rawAddr)
	}
	path, _ := strings.CutPrefix(rawAddr, "unix:")
	if err := ValidateUnixPath(path); err != nil {
		return nil, fmt.Errorf("invalid listen address %q: %w", rawAddr, err)
	}
	return newUnix(path, mode)
}

// ValidateUnixPath validates a Unix socket path (without the unix: prefix).
func ValidateUnixPath(path string) error {
	if path == "" {
		return fmt.Errorf("unix socket path must not be empty")
	}
	if strings.ContainsAny(path, " \t\r\n") {
		return fmt.Errorf("unix socket path must not contain whitespace")
	}
	if strings.ContainsRune(path, 0) {
		return fmt.Errorf("unix socket path must not contain NUL")
	}
	if !strings.HasPrefix(path, "/") {
		return fmt.Errorf("unix socket path %q must be an absolute path", path)
	}
	if len(path) > maxUnixSocketPathLen {
		return fmt.Errorf("unix socket path must be at most %d bytes, got %d", maxUnixSocketPathLen, len(path))
	}
	return nil
}

func newUnix(path string, mode os.FileMode) (net.Listener, error) {
	if err := removeStaleSocket(path); err != nil {
		return nil, err
	}
	netLn, err := net.Listen("unix", path)
	if err != nil {
		return nil, fmt.Errorf("listen on unix socket %q: %w", path, err)
	}
	if unixLn, ok := netLn.(*net.UnixListener); ok {
		unixLn.SetUnlinkOnClose(false)
	}
	if err := os.Chmod(path, mode); err != nil {
		_ = netLn.Close()
		_ = os.Remove(path)
		return nil, fmt.Errorf("chmod unix socket %q to %04o: %w", path, mode, err)
	}
	info, err := os.Stat(path)
	if err != nil {
		_ = netLn.Close()
		_ = os.Remove(path)
		return nil, fmt.Errorf("stat unix socket %q: %w", path, err)
	}
	return &unixListener{
		Listener: netLn,
		path:     path,
		info:     info,
	}, nil
}

func removeStaleSocket(path string) error {
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return fmt.Errorf("inspect existing path %q: %w", path, err)
	}
	conn, err := net.DialTimeout("unix", path, unixProbeTimeout)
	if err == nil {
		_ = conn.Close()
		return fmt.Errorf("live listener already bound at unix socket %q; refusing to start", path)
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return fmt.Errorf("timed out probing existing unix socket %q; treating it as live (remove it manually if stale)", path)
	}
	if errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, os.ErrNotExist) {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove stale unix socket %q: %w", path, err)
		}
		return nil
	}
	return fmt.Errorf("probe existing unix socket %q: %w (refusing to replace it)", path, err)
}

type unixListener struct {
	net.Listener
	path     string
	info     os.FileInfo
	once     sync.Once
	closeErr error
}

func (l *unixListener) Close() error {
	l.once.Do(func() {
		l.closeErr = l.Listener.Close()
		if fi, err := os.Stat(l.path); err == nil && os.SameFile(l.info, fi) {
			if err := os.Remove(l.path); err != nil && !errors.Is(err, os.ErrNotExist) && l.closeErr == nil {
				l.closeErr = err
			}
		}
	})
	return l.closeErr
}
