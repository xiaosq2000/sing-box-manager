package maintenance

import (
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/xiaosq2000/sing-box-manager/internal/i18n"
	"github.com/xiaosq2000/sing-box-manager/internal/paths"
)

type busyError struct{}

func (busyError) Error() string {
	return i18n.T("another sbc maintenance or configuration operation is running. Try again after it finishes")
}

// ErrBusy reports that another mutating sbc command holds the operation lock.
var ErrBusy error = busyError{}

// Lock acquires a non-blocking exclusive operation lock beside layout.Config.
// Placing the lock outside layout.Config lets uninstall remove the directory
// on Windows while still serializing concurrent operations.
func Lock(l paths.Layout) (func(), error) {
	return LockPath(l.Config + ".operation.lock")
}

// HoldEngineLock acquires an exclusive engine lock beside layout.Config with a
// brief bounded retry to avoid racing a legacy sbc EngineBusy readiness probe.
// On Unix, FD_CLOEXEC is cleared so syscall.Exec inherits the lock into
// sing-box for the engine's lifetime.
func HoldEngineLock(l paths.Layout) (func(), error) {
	return holdEngineLock(l, time.Second)
}

func holdEngineLock(l paths.Layout, timeout time.Duration) (func(), error) {
	path := l.Config + ".engine.lock"
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	deadline := time.Now().Add(timeout)
	for {
		release, err := lockFileInheritable(path)
		if !errors.Is(err, ErrBusy) || time.Now().After(deadline) {
			return release, err
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// LockPath acquires a non-blocking exclusive lock at path.
func LockPath(path string) (func(), error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	return lockFile(path)
}
