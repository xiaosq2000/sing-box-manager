//go:build linux

package tun

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestApplyRejectsFIFOInStagedInputsWithoutBlocking(t *testing.T) {
	runWithTimeout := func(t *testing.T, fn func() error) error {
		t.Helper()
		done := make(chan error, 1)
		go func() {
			done <- fn()
		}()
		select {
		case err := <-done:
			return err
		case <-time.After(2 * time.Second):
			t.Fatal("Apply blocked opening a FIFO")
			return nil
		}
	}

	t.Run("config fifo", func(t *testing.T) {
		opts, _, _ := fixtureOptions(t)
		fifo := filepath.Join(t.TempDir(), "config.json")
		if err := syscall.Mkfifo(fifo, 0o600); err != nil {
			t.Fatal(err)
		}
		opts.Config = fifo
		err := runWithTimeout(t, func() error { return Apply(opts) })
		if err == nil || !strings.Contains(err.Error(), "regular file") {
			t.Fatalf("expected regular file rejection for config FIFO, got %v", err)
		}
	})

	t.Run("bin dir fifo", func(t *testing.T) {
		opts, _, _ := fixtureOptions(t)
		fifo := filepath.Join(opts.BinDir, "poison.fifo")
		if err := syscall.Mkfifo(fifo, 0o600); err != nil {
			t.Fatal(err)
		}
		defer os.Remove(fifo)
		err := runWithTimeout(t, func() error { return Apply(opts) })
		if err == nil || !strings.Contains(err.Error(), "regular file") {
			t.Fatalf("expected regular file rejection for binary dir FIFO, got %v", err)
		}
	})
}
