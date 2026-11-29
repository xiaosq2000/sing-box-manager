package install

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/xiaosq2000/sing-box-manager/internal/paths"
)

func TestUpgradeFailureKeepsTheWorkingInstallation(t *testing.T) {
	for _, phase := range []string{"download", "validation", "restart", "readiness"} {
		t.Run(phase, func(t *testing.T) {
			p, i, l := installed(t)
			if err := paths.WriteFile(l.SBC(), []byte("previous sbc"), 0o755); err != nil {
				t.Fatal(err)
			}
			os.WriteFile(l.SBCVersion(), []byte("previous\n"), 0o600)
			os.WriteFile(l.SingBoxVersion(), []byte("1.14.1\n"), 0o600)
			os.WriteFile(l.SingBox(), []byte("previous engine"), 0o755)
			os.WriteFile(filepath.Join(l.Bin(), "libcronet.so"), []byte("previous library"), 0o755)
			before := map[string][]byte{}
			for _, path := range []string{l.SBC(), l.SBCVersion(), l.SingBox(), l.SingBoxVersion(), l.ConfigFile(), filepath.Join(l.Bin(), "libcronet.so")} {
				data, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				before[path] = data
			}
			if phase == "download" {
				p.tamper = "sbc/linux-amd64/sbc"
			}
			if phase == "validation" {
				p.config = strings.ReplaceAll(p.config, "china", "reject")
			}
			restarts, checks := 0, 0
			restart := func() error {
				restarts++
				if phase == "restart" && restarts == 1 {
					return errors.New("cannot restart candidate")
				}
				return nil
			}
			ready := func() error {
				checks++
				if phase == "readiness" && checks == 1 {
					return errors.New("not ready")
				}
				return nil
			}
			if _, err := i.Upgrade(link(t, p), "previous", restart, ready); err == nil {
				t.Fatal("accepted a failed upgrade")
			}
			for path, want := range before {
				got, _ := os.ReadFile(path)
				if !bytes.Equal(got, want) {
					t.Errorf("changed %s: %q", filepath.Base(path), got)
				}
			}
			if phase == "download" || phase == "validation" {
				if restarts != 0 {
					t.Fatalf("restarted before validation: %d", restarts)
				}
			} else if restarts != 2 {
				t.Fatalf("restart and rollback count: %d", restarts)
			}
			stages, _ := filepath.Glob(filepath.Join(l.Data, ".upgrade-*"))
			if len(stages) != 0 {
				t.Fatalf("temporary stages remain: %v", stages)
			}
		})
	}
}

func TestUpgradeWriteFailureRollsBackWithoutRestarting(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("requires unprivileged POSIX file permissions")
	}
	p, i, l := installed(t)
	if err := paths.WriteFile(l.SBC(), []byte("previous client"), 0o755); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(l.ConfigFile())
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Chmod(l.Config, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(l.Config, 0o700) })
	if _, err := i.Upgrade(link(t, p), "previous", func() error { t.Error("restarted after an incomplete write"); return nil }, nil); err == nil {
		t.Fatal("accepted a failed live write")
	}
	if after, err := os.ReadFile(l.ConfigFile()); err != nil || !bytes.Equal(before, after) {
		t.Fatal("failed write changed the config")
	}
	if after, _ := os.ReadFile(l.SBC()); string(after) != "previous client" {
		t.Fatal("failed write changed the client")
	}
}

func TestUpgradeRejectsAnUnusableSignedClient(t *testing.T) {
	for _, binary := range []string{"not an executable", "#!/bin/sh\nprintf 'sbc wrong-build\\n'\n"} {
		t.Run(binary[:3], func(t *testing.T) {
			p, i, l := installed(t)
			if err := paths.WriteFile(l.SBC(), []byte("previous client"), 0o755); err != nil {
				t.Fatal(err)
			}
			p.files["sbc/linux-amd64/sbc"] = []byte(binary)
			if _, err := i.Upgrade(link(t, p), "previous", nil, nil); err == nil || !strings.Contains(err.Error(), "version check") {
				t.Fatalf("unusable candidate: %v", err)
			}
			if data, _ := os.ReadFile(l.SBC()); string(data) != "previous client" {
				t.Fatal("unusable candidate replaced the client")
			}
		})
	}
}

func TestClientOnlyUpgradeChecksStagedConfigWithInstalledEngine(t *testing.T) {
	p, i, l := installed(t)
	retired := filepath.Join(l.Bin(), "sing-box.old-fixture")
	if err := os.Mkdir(retired, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(retired, 0o700) })
	checker := "#!/bin/sh\n[ \"$0\" = '" + l.SingBox() + "' ] && [ \"$1\" = check ] && [ -f \"$5\" ] && [ -d \"$3/rules\" ] && [ ! -e \"$3/bin\" ]\n"
	if err := paths.WriteFile(l.SingBox(), []byte(checker), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := i.Upgrade(link(t, p), "previous", nil, nil); err != nil {
		t.Fatal(err)
	}
	if data, _ := os.ReadFile(l.SingBox()); string(data) != checker {
		t.Fatal("replaced the unchanged engine")
	}
}

func TestUpgradeRecordsInstalledBuildAndDoesNotRestartForSbcOnly(t *testing.T) {
	p, i, l := installed(t)
	os.WriteFile(l.SBCVersion(), []byte("previous\n"), 0o600)
	p.usage = "upload=11; download=22"
	upgraded, err := i.Upgrade(link(t, p), "previous", func() error { t.Error("unnecessary restart"); return nil }, func() error { t.Error("unnecessary readiness check"); return nil })
	if err != nil || upgraded.SBC != "abc123" {
		t.Fatalf("upgrade: %+v %v", upgraded, err)
	}
	data, _ := os.ReadFile(l.SBCVersion())
	if string(data) != "abc123\n" {
		t.Fatalf("installed build %q", data)
	}
	if available, _, err := i.CheckUpgrade(link(t, p), strings.TrimSpace(string(data))); err != nil || available.Any() {
		t.Fatalf("still reports an upgrade: %+v %v", available, err)
	}
	if usage, _, ok := ReadUsage(l); !ok || usage.Upload != 11 || usage.Download != 22 {
		t.Fatalf("traffic: %+v %v", usage, ok)
	}
}
