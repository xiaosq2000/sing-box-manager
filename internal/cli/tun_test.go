package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xiaosq2000/sing-box-manager/internal/paths"
	"github.com/xiaosq2000/sing-box-manager/internal/tun"
)

func TestTunOnRefusesARemoteShellBeforeSudo(t *testing.T) {
	host := tun.SystemHost()
	host.GOOS = "linux"
	host.Euid = 1000
	host.Getenv = func(name string) string {
		if name == "SSH_CONNECTION" {
			return "198.51.100.7 12345 203.0.113.9 22"
		}
		return ""
	}
	var sudoCalled bool
	var stdout, stderr bytes.Buffer
	env := Env{
		OS:      "linux",
		Stdout:  &stdout,
		Stderr:  &stderr,
		TunHost: func() tun.Host { return host },
		Sudo: func(string, []string) error {
			sudoCalled = true
			return nil
		},
	}
	if code := runTunOn(env); code != 1 {
		t.Fatalf("runTunOn code = %d", code)
	}
	if sudoCalled {
		t.Fatal("sudo ran before the environment check refused")
	}
	if !strings.Contains(stderr.String(), "SSH") {
		t.Fatalf("stderr = %q", stderr.String())
	}
}

func TestTunOffStopsRootAndClearsLocalState(t *testing.T) {
	layout := paths.Layout{Config: filepath.Join(t.TempDir(), "config"), Data: filepath.Join(t.TempDir(), "data")}
	if err := tun.WriteState(layout, tun.State{APIPort: 63001, APISecret: "secret", Interface: tun.InterfaceName}); err != nil {
		t.Fatal(err)
	}
	var self string
	var args []string
	var stdout, stderr bytes.Buffer
	env := Env{
		OS:     "linux",
		Stdout: &stdout,
		Stderr: &stderr,
		Layout: func() (paths.Layout, error) { return layout, nil },
		Self:   func() (string, error) { return "/tmp/sbc", nil },
		Sudo: func(path string, arguments []string) error {
			self, args = path, arguments
			return nil
		},
	}
	if code := runTunOff(env); code != 0 {
		t.Fatalf("runTunOff code = %d: %s", code, stderr.String())
	}
	if self != "/tmp/sbc" || len(args) != 1 || args[0] != "_tun-off" {
		t.Fatalf("sudo = %q %v", self, args)
	}
	if _, err := os.Stat(tun.StatePath(layout)); !os.IsNotExist(err) {
		t.Fatalf("state survived tun off: %v", err)
	}
}

func TestHiddenTunTransitionCommandsAcceptTransactionFlag(t *testing.T) {
	root := t.TempDir()
	var stdout, stderr bytes.Buffer
	env := Env{
		OS:     "linux",
		Stdout: &stdout,
		Stderr: &stderr,
	}
	// Verify Cobra command/flag parsing without invoking the root Apply handler
	// (which could call useradd if tests run as root).
	cases := [][]string{
		{
			"_tun-apply", "--transaction", "legacy-tx-1",
			"--config", filepath.Join(root, "missing-config"),
			"--bin-dir", filepath.Join(root, "missing-bin"),
			"--rules", filepath.Join(root, "missing-rules"),
			"--owner-uid", "1000", "--owner-user", "alice",
		},
		{"_tun-commit", "--transaction", "legacy-tx-1"},
	}
	for _, args := range cases {
		var exit int
		cmd := newCommand(env, &exit)
		sub, rest, err := cmd.Find(args)
		if err != nil {
			t.Fatalf("Find(%v): %v", args, err)
		}
		if err := sub.ParseFlags(rest); err != nil {
			t.Fatalf("%s ParseFlags(%v): %v", sub.Name(), rest, err)
		}
		if err := sub.ValidateRequiredFlags(); err != nil {
			t.Fatalf("%s ValidateRequiredFlags: %v", sub.Name(), err)
		}
		if sub.Args != nil {
			if err := sub.Args(sub, sub.Flags().Args()); err != nil {
				t.Fatalf("%s Args: %v", sub.Name(), err)
			}
		}
	}
}
