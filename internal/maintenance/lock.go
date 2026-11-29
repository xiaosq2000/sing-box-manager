package maintenance

import (
	"os"
	"path/filepath"

	"github.com/xiaosq2000/sing-box-manager/internal/i18n"
	"github.com/xiaosq2000/sing-box-manager/internal/paths"
)

type busyError struct{}

func (busyError) Error() string {
	return i18n.T("another sbc maintenance or configuration operation is running. Try again after it finishes")
}

// ErrBusy reports that another mutating sbc command holds the operation lock.
var ErrBusy error = busyError{}

// Lock acquires a non-blocking exclusive lock inside layout.Config.
// The OS releases it automatically if the process exits.
func Lock(l paths.Layout) (func(), error) {
	return LockPath(filepath.Join(l.Config, ".lock"))
}

// LockPath acquires a non-blocking exclusive lock at path.
func LockPath(path string) (func(), error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	return lockFile(path)
}
