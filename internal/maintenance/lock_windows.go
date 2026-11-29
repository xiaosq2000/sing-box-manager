package maintenance

import (
	"os"
	"sync"
	"syscall"
	"unsafe"
)

var (
	kernel = syscall.NewLazyDLL("kernel32.dll")
	lock   = kernel.NewProc("LockFileEx")
	unlock = kernel.NewProc("UnlockFileEx")
)

func lockFileInheritable(path string) (func(), error) {
	return lockFile(path)
}

func lockFile(path string) (func(), error) {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	const flags = uintptr(3) // LOCKFILE_FAIL_IMMEDIATELY | LOCKFILE_EXCLUSIVE_LOCK
	overlapped := new(syscall.Overlapped)
	ok, _, callErr := lock.Call(file.Fd(), flags, 0, 1, 0, uintptr(unsafe.Pointer(overlapped)))
	if ok == 0 {
		file.Close()
		if callErr == syscall.Errno(33) {
			return nil, ErrBusy
		}
		return nil, callErr
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			_, _, _ = unlock.Call(file.Fd(), 0, 1, 0, uintptr(unsafe.Pointer(overlapped)))
			_ = file.Close()
		})
	}, nil
}
