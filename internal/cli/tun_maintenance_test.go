package cli

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xiaosq2000/sing-box-manager/internal/install"
	"github.com/xiaosq2000/sing-box-manager/internal/maintenance"
	"github.com/xiaosq2000/sing-box-manager/internal/paths"
	"github.com/xiaosq2000/sing-box-manager/internal/singbox"
	"github.com/xiaosq2000/sing-box-manager/internal/tun"
)

func TestTunActiveUsesTheInjectedHook(t *testing.T) {
	for _, want := range []bool{false, true} {
		calls := 0
		env := Env{TunActive: func() bool {
			calls++
			return want
		}}
		if got := tunActive(env); got != want || calls != 1 {
			t.Fatalf("tunActive=%v, calls=%d", got, calls)
		}
	}
}

type tunMaintenanceFixture struct {
	h         *harness
	active    bool
	config    []byte
	mixed     []byte
	key       ed25519.PrivateKey
	build     string
	applyErr  error
	sudoCalls []string
	before    map[string][]byte
}

func newTunMaintenanceFixture(t *testing.T) *tunMaintenanceFixture {
	t.Helper()
	h := newHarness(t)
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f := &tunMaintenanceFixture{
		h:      h,
		key:    key,
		build:  "new-build",
		active: true,
		config: []byte(`{"inbounds":[{"type":"tun","tag":"tun"}],"outbounds":[{"type":"selector","tag":"proxy","outbounds":["trojan","naive"],"default":"naive"}],"route":{"rules":[{"clash_mode":"china-direct"},{"clash_mode":"direct"},{"clash_mode":"global"}]},"experimental":{"clash_api":{"default_mode":"global"},"cache_file":{"enabled":true,"cache_id":"stale-namespace"}}}`),
	}
	f.mixed, err = os.ReadFile(h.layout.ConfigFile())
	if err != nil {
		t.Fatal(err)
	}
	local, err := singbox.ReadLocal(f.mixed)
	if err != nil {
		t.Fatal(err)
	}
	fingerprint, err := tun.SourceFingerprint(f.config, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = tun.WriteState(h.layout, tun.State{APIPort: local.APIPort, APISecret: local.APISecret, Interface: tun.InterfaceName, SourceHash: fingerprint}); err != nil {
		t.Fatal(err)
	}
	for path, value := range map[string]string{h.layout.SBC(): "#!/bin/sh\nprintf 'sbc old-build\\n'\n", h.layout.SBCVersion(): "old-build\n", h.layout.SingBoxVersion(): "1.14.2\n"} {
		if err = paths.WriteFile(path, []byte(value), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	settings := maintenance.Defaults()
	settings.Scheduled = true
	if err = settings.Save(h.layout); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(server.Close)
	if err = paths.WriteFile(h.layout.Link(), []byte(server.URL+"/sub/abcdefghijklmnopqrstuv\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	h.env.Installer = func(l paths.Layout, log io.Writer) *install.Installer {
		return &install.Installer{Layout: l, Client: server.Client(), Keys: []string{base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey))}, OS: "linux", Arch: "amd64", Log: log}
	}
	h.env.OS = "linux"
	h.env.Self = func() (string, error) { return h.layout.SBC(), nil }
	info, err := os.Stat(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	h.env.TunHost = func() tun.Host {
		return tun.Host{GOOS: "linux", Euid: 1000, Getenv: func(string) string { return "" },
			ReadFile: func(string) ([]byte, error) { return nil, os.ErrNotExist },
			LookPath: func(name string) (string, error) { return "/fixture/bin/" + name, nil },
			Stat: func(path string) (os.FileInfo, error) {
				if path == "/.dockerenv" {
					return nil, os.ErrNotExist
				}
				return info, nil
			}, Shared: func() bool { return false }}
	}
	h.env.TunActive = func() bool { return f.active }
	h.env.Sudo = func(_ string, args []string) error { return f.sudo(t, args) }
	h.svc.active = false
	f.before = f.snapshot(t)
	return f
}

func (f *tunMaintenanceFixture) serve(w http.ResponseWriter, r *http.Request) {
	client := []byte("#!/bin/sh\nprintf 'sbc " + f.build + "\\n'\n")
	sum := sha256.Sum256(client)
	manifest, _ := json.Marshal(map[string]any{"version": 1, "sbc": f.build, "sing_box": "1.14.2", "files": []map[string]any{{"path": "sbc/linux-amd64/sbc", "size": len(client), "sha256": hex.EncodeToString(sum[:])}}})
	switch {
	case strings.HasSuffix(r.URL.Path, "/manifest.json.sig"):
		io.WriteString(w, base64.StdEncoding.EncodeToString(ed25519.Sign(f.key, manifest)))
	case strings.HasSuffix(r.URL.Path, "/manifest.json"):
		w.Write(manifest)
	case strings.HasSuffix(r.URL.Path, "/sbc"):
		w.Write(client)
	default:
		json.NewEncoder(w).Encode(map[string]any{"version": 1, "config": json.RawMessage(f.mixed), "config_tun": json.RawMessage(f.config)})
	}
}

func (f *tunMaintenanceFixture) snapshot(t *testing.T) map[string][]byte {
	t.Helper()
	result := map[string][]byte{}
	for _, path := range []string{f.h.layout.ConfigFile(), f.h.layout.SBC(), f.h.layout.SBCVersion(), f.h.layout.SingBoxVersion(), f.h.layout.TunState()} {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		result[path] = data
	}
	return result
}

func (f *tunMaintenanceFixture) assertSnapshot(t *testing.T, want map[string][]byte) {
	t.Helper()
	for path, data := range want {
		got, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(data, got) {
			t.Fatalf("unexpected live write: %s: %v", filepath.Base(path), err)
		}
	}
}

func (f *tunMaintenanceFixture) sudo(t *testing.T, args []string) error {
	t.Helper()
	f.sudoCalls = append(f.sudoCalls, args[0])
	if args[0] != "_tun-apply" {
		t.Fatalf("unexpected root action: %s", args[0])
	}
	argument := func(name string) string {
		for index, value := range args {
			if value == name && index+1 < len(args) {
				return args[index+1]
			}
		}
		return ""
	}
	f.assertSnapshot(t, f.before)
	data, err := os.ReadFile(argument("--config"))
	if err != nil {
		t.Fatal(err)
	}
	var config struct {
		Experimental struct {
			Clash struct {
				Mode string `json:"default_mode"`
			} `json:"clash_api"`
			Cache struct {
				ID string `json:"cache_id"`
			} `json:"cache_file"`
		} `json:"experimental"`
		Outbounds []struct{ Tag, Default string } `json:"outbounds"`
	}
	if json.Unmarshal(data, &config) != nil || config.Experimental.Clash.Mode != "china-direct" || !strings.HasPrefix(config.Experimental.Cache.ID, "sbc-tun-") || config.Outbounds[0].Default != "trojan" {
		t.Fatal("candidate did not preserve the current policy before startup")
	}
	if argument("--route") != "china-direct" || argument("--protocol") != "trojan" {
		t.Fatal("root did not receive the current selection")
	}
	return f.applyErr
}

func TestTunMaintenanceCommitsWithoutMixedRestart(t *testing.T) {
	for _, action := range []string{"refresh", "upgrade"} {
		t.Run(action, func(t *testing.T) {
			f := newTunMaintenanceFixture(t)
			if code := Run(f.h.env, []string{action}); code != 0 {
				t.Fatalf("%d: %s", code, f.h.errOut)
			}
			if strings.Join(f.sudoCalls, ",") != "_tun-apply" {
				t.Fatalf("unexpected sudo calls: %v", f.sudoCalls)
			}
			if len(f.h.svc.calls) != 0 {
				t.Fatalf("maintenance used mixed hooks: %v", f.h.svc.calls)
			}
			data, _ := os.ReadFile(f.h.layout.SBCVersion())
			want := "old-build\n"
			if action == "upgrade" {
				want = "new-build\n"
			}
			if string(data) != want {
				t.Fatalf("wrong installed build receipt: %q", data)
			}
			state, err := tun.ReadState(f.h.layout)
			if err != nil || state.InboundTag != "tun" || state.SourceHash == "" {
				t.Fatalf("unexpected TUN state: %+v %v", state, err)
			}
		})
	}
}

func TestTunMaintenanceFailureLeavesInstalledFilesIntact(t *testing.T) {
	f := newTunMaintenanceFixture(t)
	f.applyErr = errors.New("fixture apply failed")
	if code := Run(f.h.env, []string{"upgrade"}); code != 1 {
		t.Fatalf("failure returned %d", code)
	}
	if len(f.h.svc.calls) != 0 || strings.Join(f.sudoCalls, ",") != "_tun-apply" {
		t.Fatalf("unexpected side effects: svc=%v sudo=%v", f.h.svc.calls, f.sudoCalls)
	}
	f.assertSnapshot(t, f.before)
}

func TestTunAutomaticMaintenanceOnlyChecksAndHints(t *testing.T) {
	for _, action := range []string{"refresh", "upgrade"} {
		t.Run(action, func(t *testing.T) {
			f := newTunMaintenanceFixture(t)
			f.build = "old-build"
			for _, changed := range []bool{false, true, false} {
				if changed {
					f.config = bytes.Replace(f.config, []byte("stale-namespace"), []byte("changed-namespace"), 1)
				} else {
					f.config = bytes.Replace(f.config, []byte("changed-namespace"), []byte("stale-namespace"), 1)
				}
				if code := Run(f.h.env, []string{"_maintenance", action}); code != 0 {
					t.Fatal(f.h.errOut)
				}
				_, err := os.Stat(f.h.layout.TunUpdateHint())
				if changed != (err == nil) {
					t.Fatal("update hint does not match the checked source")
				}
				f.assertSnapshot(t, f.before)
			}
			if len(f.sudoCalls) != 0 || len(f.h.svc.calls) != 0 {
				t.Fatal("automatic check changed a service")
			}
			f.build = "new-build"
			if code := Run(f.h.env, []string{"_maintenance", action}); code != 0 {
				t.Fatal(f.h.errOut)
			}
			if code := Run(f.h.env, []string{"status"}); code != 0 || !strings.Contains(f.h.out.String(), "TUN updates are available") {
				t.Fatal("status lost the manual update instruction")
			}
		})
	}
}

func TestPolicyChangesWaitForMaintenanceLock(t *testing.T) {
	h := newHarness(t)
	unlock, err := maintenance.Lock(h.layout)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	for _, args := range [][]string{{"route", "global"}, {"protocol", "naive"}} {
		if code := Run(h.env, args); code != 1 {
			t.Fatal("policy changed during maintenance")
		}
	}
}
