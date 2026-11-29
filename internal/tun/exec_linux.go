//go:build linux

package tun

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/xiaosq2000/sing-box-manager/internal/i18n"
)

func runSingBoxCheck(runner Runner, uid, gid int, binaryDir, binary, stateDir, checkPath string) error {
	if _, isReal := runner.(ExecRunner); isReal && uid > 0 && gid > 0 {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		command := exec.CommandContext(ctx, binary, "check", "-D", stateDir, "-c", checkPath)
		command.Env = []string{"LD_LIBRARY_PATH=" + binaryDir}
		command.Stdout = io.Discard
		command.Stderr = io.Discard
		command.SysProcAttr = &syscall.SysProcAttr{
			Credential: &syscall.Credential{
				Uid:    uint32(uid),
				Gid:    uint32(gid),
				Groups: []uint32{uint32(gid)},
			},
		}
		return command.Run()
	}
	return runner.Run(
		"env", "LD_LIBRARY_PATH="+binaryDir,
		binary, "check", "-D", stateDir, "-c", checkPath,
	)
}

func wrapRegularFD(fd int, displayPath string) (*os.File, fs.FileMode, error) {
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		_ = syscall.Close(fd)
		return nil, 0, err
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		_ = syscall.Close(fd)
		return nil, 0, i18n.New("staged TUN file must be a regular file")
	}
	_ = syscall.SetNonblock(fd, false)
	return os.NewFile(uintptr(fd), displayPath), fs.FileMode(st.Mode & 0o777), nil
}

func openRegularNoFollow(path string) (*os.File, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, i18n.New("staged TUN file must be a regular file")
		}
		return nil, err
	}
	file, _, err := wrapRegularFD(fd, path)
	return file, err
}

func openRegularInDir(dirPath, name string) (*os.File, error) {
	if name == "" || name == "." || name == ".." || filepath.Base(name) != name {
		return nil, i18n.New("staged TUN file must be a regular file")
	}
	dirFD, err := syscall.Open(dirPath, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENOTDIR) {
			return nil, i18n.New("staged TUN file must be a regular file")
		}
		return nil, err
	}
	fd, err := syscall.Openat(dirFD, name, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	_ = syscall.Close(dirFD)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, i18n.New("staged TUN file must be a regular file")
		}
		return nil, err
	}
	file, _, err := wrapRegularFD(fd, filepath.Join(dirPath, name))
	return file, err
}

type stagedDir struct {
	path string
	file *os.File
}

func openStagedDir(dirPath string) (*stagedDir, error) {
	fd, err := syscall.Open(dirPath, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENOTDIR) {
			return nil, i18n.New("staged TUN file must be a regular file")
		}
		return nil, err
	}
	return &stagedDir{path: dirPath, file: os.NewFile(uintptr(fd), dirPath)}, nil
}

func (d *stagedDir) Close() error {
	return d.file.Close()
}

func (d *stagedDir) Walk(allowSubdirs bool, visit func(name string, mode os.FileMode, r io.Reader) error) error {
	entries, err := d.file.ReadDir(-1)
	if err != nil {
		return err
	}
	slices.SortFunc(entries, func(a, b os.DirEntry) int {
		return strings.Compare(a.Name(), b.Name())
	})
	dirFD := int(d.file.Fd())
	defer runtime.KeepAlive(d.file)
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() {
			if allowSubdirs {
				continue
			}
			return i18n.New("a TUN rule snapshot must be a file")
		}
		if typ := entry.Type(); typ != 0 && !typ.IsRegular() {
			return i18n.New("staged TUN file must be a regular file")
		}
		fd, err := syscall.Openat(dirFD, name, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
		if err != nil {
			if errors.Is(err, syscall.EISDIR) {
				if allowSubdirs {
					continue
				}
				return i18n.New("a TUN rule snapshot must be a file")
			}
			if errors.Is(err, syscall.ELOOP) {
				return i18n.New("staged TUN file must be a regular file")
			}
			return err
		}
		var st syscall.Stat_t
		if err := syscall.Fstat(fd, &st); err != nil {
			_ = syscall.Close(fd)
			return err
		}
		if st.Mode&syscall.S_IFMT == syscall.S_IFDIR {
			_ = syscall.Close(fd)
			if allowSubdirs {
				continue
			}
			return i18n.New("a TUN rule snapshot must be a file")
		}
		if st.Mode&syscall.S_IFMT != syscall.S_IFREG {
			_ = syscall.Close(fd)
			return i18n.New("staged TUN file must be a regular file")
		}
		_ = syscall.SetNonblock(fd, false)
		file := os.NewFile(uintptr(fd), filepath.Join(d.path, name))
		visitErr := visit(name, fs.FileMode(st.Mode&0o777), file)
		_ = file.Close()
		if visitErr != nil {
			return visitErr
		}
	}
	return nil
}
