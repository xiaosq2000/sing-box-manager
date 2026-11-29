//go:build !windows

package maintenance

import (
	"errors"
	"os"
	"runtime"
	"sync"
	"syscall"
)

func lockFile(path string) (func(), error) {
	return lockFileMode(path, false)
}

func lockFileInheritable(path string) (func(), error) {
	return lockFileMode(path, true)
}

func lockFileMode(path string, inherit bool) (func(), error) {
	fd, err := syscall.Open(path, syscall.O_CREAT|syscall.O_RDWR|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), path)
	if err = syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		file.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, ErrBusy
		}
		return nil, err
	}
	if inherit {
		_, _, errno := syscall.Syscall(syscall.SYS_FCNTL, file.Fd(), syscall.F_SETFD, 0)
		runtime.KeepAlive(file)
		if errno != 0 {
			_ = syscall.Flock(fd, syscall.LOCK_UN)
			_ = file.Close()
			return nil, errno
		}
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			_ = syscall.Flock(fd, syscall.LOCK_UN)
			_ = file.Close()
			runtime.KeepAlive(file)
		})
	}, nil
}
