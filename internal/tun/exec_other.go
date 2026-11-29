//go:build !linux

package tun

import (
	"io"
	"os"
	"path/filepath"

	"github.com/xiaosq2000/sing-box-manager/internal/i18n"
)

func runSingBoxCheck(runner Runner, _, _ int, binaryDir, binary, stateDir, checkPath string) error {
	return runner.Run(
		"env", "LD_LIBRARY_PATH="+binaryDir,
		binary, "check", "-D", stateDir, "-c", checkPath,
	)
}

func openRegularNoFollow(path string) (*os.File, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, i18n.New("staged TUN file must be a regular file")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	finfo, err := file.Stat()
	if err != nil {
		file.Close()
		return nil, err
	}
	if !finfo.Mode().IsRegular() {
		file.Close()
		return nil, i18n.New("staged TUN file must be a regular file")
	}
	return file, nil
}

func openRegularInDir(dirPath, name string) (*os.File, error) {
	info, err := os.Lstat(dirPath)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, i18n.New("staged TUN file must be a regular file")
	}
	return openRegularNoFollow(filepath.Join(dirPath, name))
}

type stagedDir struct {
	path string
}

func openStagedDir(dirPath string) (*stagedDir, error) {
	info, err := os.Lstat(dirPath)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, i18n.New("staged TUN file must be a regular file")
	}
	return &stagedDir{path: dirPath}, nil
}

func (*stagedDir) Close() error { return nil }

func (d *stagedDir) Walk(allowSubdirs bool, visit func(name string, mode os.FileMode, r io.Reader) error) error {
	entries, err := os.ReadDir(d.path)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.IsDir() {
			if allowSubdirs {
				continue
			}
			return i18n.New("a TUN rule snapshot must be a file")
		}
		if !entry.Type().IsRegular() {
			return i18n.New("staged TUN file must be a regular file")
		}
		file, err := openRegularNoFollow(filepath.Join(d.path, entry.Name()))
		if err != nil {
			return err
		}
		info, statErr := file.Stat()
		if statErr != nil {
			_ = file.Close()
			return statErr
		}
		visitErr := visit(entry.Name(), info.Mode(), file)
		_ = file.Close()
		if visitErr != nil {
			return visitErr
		}
	}
	return nil
}
