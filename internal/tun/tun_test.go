package tun

import (
	"encoding/json"
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xiaosq2000/sing-box-manager/internal/paths"
	"github.com/xiaosq2000/sing-box-manager/internal/singbox"
)

func TestCheckRefusesUnsafeHosts(t *testing.T) {
	base := func() Host {
		return Host{
			GOOS:   "linux",
			Euid:   1000,
			Getenv: func(string) string { return "" },
			Stat: func(name string) (os.FileInfo, error) {
				switch name {
				case "/run/systemd/system", "/dev/net/tun":
					return nil, nil
				}
				return nil, os.ErrNotExist
			},
			ReadFile: func(name string) ([]byte, error) {
				switch name {
				case "/proc/sys/kernel/osrelease":
					return []byte("6.8.0-generic"), nil
				case "/proc/version":
					return []byte("Linux version 6.8.0"), nil
				case "/proc/1/cgroup":
					return []byte("0::/init.scope"), nil
				}
				return nil, os.ErrNotExist
			},
			LookPath: func(name string) (string, error) { return "/usr/bin/" + name, nil },
			Shared:   func() bool { return false },
		}
	}
	if err := Check(base()); err != nil {
		t.Fatalf("base host was refused: %v", err)
	}

	cases := []struct {
		name   string
		mutate func(*Host)
		match  string
	}{
		{"not linux", func(h *Host) { h.GOOS = "darwin" }, "native Linux"},
		{"root user", func(h *Host) { h.Euid = 0 }, "as your user"},
		{"ssh", func(h *Host) { h.Getenv = func(string) string { return "1.2.3.4" } }, "SSH"},
		{"wsl", func(h *Host) {
			h.ReadFile = func(name string) ([]byte, error) {
				if name == "/proc/sys/kernel/osrelease" {
					return []byte("5.15.153.1-microsoft-standard-WSL2"), nil
				}
				return base().ReadFile(name)
			}
		}, "WSL2"},
		{"container", func(h *Host) {
			h.Stat = func(name string) (os.FileInfo, error) {
				if name == "/run/systemd/container" {
					return nil, nil
				}
				return base().Stat(name)
			}
			h.ReadFile = func(name string) ([]byte, error) {
				if name == "/run/systemd/container" {
					return []byte("docker\n"), nil
				}
				return base().ReadFile(name)
			}
		}, "container"},
		{"no systemd", func(h *Host) {
			h.Stat = func(name string) (os.FileInfo, error) {
				if name == "/run/systemd/system" {
					return nil, os.ErrNotExist
				}
				return base().Stat(name)
			}
		}, "systemd"},
		{"no tun", func(h *Host) {
			h.Stat = func(name string) (os.FileInfo, error) {
				if name == "/dev/net/tun" {
					return nil, os.ErrNotExist
				}
				return base().Stat(name)
			}
		}, "/dev/net/tun"},
		{"missing tool", func(h *Host) {
			h.LookPath = func(name string) (string, error) {
				if name == "ip" {
					return "", os.ErrNotExist
				}
				return "/usr/bin/" + name, nil
			}
		}, "ip"},
		{"shared host", func(h *Host) { h.Shared = func() bool { return true } }, "single-user"},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			host := base()
			test.mutate(&host)
			err := Check(host)
			if err == nil || !strings.Contains(err.Error(), test.match) {
				t.Fatalf("Check error = %v, want substring %q", err, test.match)
			}
		})
	}
}

func TestPatchAddsLocalAPIAndRulePaths(t *testing.T) {
	config := []byte(`{
		"experimental": {"clash_api": {"default_mode": "china-direct"}, "cache_file": {"enabled": true}},
		"route": {"rule_set": [
			{"tag": "a", "type": "remote", "format": "binary", "initial_path": "rules/a.srs", "url": "https://unlisted.invalid/a.srs", "http_client": "rule-downloads", "update_interval": "24h"},
			{"tag": "b", "type": "remote", "initial_path": "rules/b.srs"},
			{"tag": "c", "type": "remote", "initial_path": "rules/a.srs"}
		]}
	}`)
	patched, files, err := Patch(config, Local{
		APIPort:   63001,
		APISecret: "fixture-secret",
		CachePath: "/var/lib/sbc-tun/cache.db",
		RulesDir:  "/etc/sbc/tun/rules",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 2 || files[0] != "a.srs" || files[1] != "b.srs" {
		t.Fatalf("files = %v", files)
	}
	var root map[string]any
	if err := json.Unmarshal(patched, &root); err != nil {
		t.Fatal(err)
	}
	experimental := root["experimental"].(map[string]any)
	api := experimental["clash_api"].(map[string]any)
	if api["external_controller"] != "127.0.0.1:63001" || api["secret"] != "fixture-secret" {
		t.Fatalf("API = %#v", api)
	}
	if experimental["cache_file"].(map[string]any)["path"] != "/var/lib/sbc-tun/cache.db" {
		t.Fatalf("cache = %#v", experimental["cache_file"])
	}
	sets := root["route"].(map[string]any)["rule_set"].([]any)
	first := sets[0].(map[string]any)
	if first["type"] != "local" || first["path"] != "/etc/sbc/tun/rules/a.srs" || first["format"] != "binary" {
		t.Fatalf("local rule set = %v", first)
	}
	for _, key := range []string{"initial_path", "url", "http_client", "update_interval"} {
		if _, present := first[key]; present {
			t.Fatalf("remote field retained: %s", key)
		}
	}

	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, patched, 0o600); err != nil {
		t.Fatal(err)
	}
	port, secret, err := ReadAPI(path)
	if err != nil || port != 63001 || secret != "fixture-secret" {
		t.Fatalf("ReadAPI = %d %q %v", port, secret, err)
	}
}

func TestPatchRefusesRemoteRulesWithoutSnapshots(t *testing.T) {
	_, _, err := Patch([]byte(`{"experimental":{},"route":{"rule_set":[{"type":"remote","tag":"missing","url":"https://unlisted.invalid/rules.srs"}]}}`), Local{})
	if err == nil || !strings.Contains(err.Error(), "no installed snapshot") {
		t.Fatalf("error=%v", err)
	}
}

func TestPatchRefusesAConfigWithoutExperimental(t *testing.T) {
	if _, _, err := Patch([]byte(`{"inbounds": []}`), Local{}); err == nil {
		t.Fatal("expected an error")
	}
}

func TestReadTunTag(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	config := `{"inbounds":[{"type":"mixed","tag":"mixed"},{"type":"tun","tag":"tun-in","interface_name":"sbc-tun0"}]}`
	if err := os.WriteFile(path, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	tag, err := ReadTunTag(path)
	if err != nil || tag != "tun-in" {
		t.Fatalf("ReadTunTag = %q, %v", tag, err)
	}
	if err := os.WriteFile(path, []byte(`{"inbounds":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadTunTag(path); err == nil {
		t.Fatal("expected an error")
	}
}

func TestUnitCarriesTheHardeningAndTheMarker(t *testing.T) {
	paths := DefaultPaths()
	unit := Unit(paths)
	for _, want := range []string{
		"User=sbc-tun",
		"AmbientCapabilities=CAP_NET_ADMIN",
		"CapabilityBoundingSet=CAP_NET_ADMIN",
		"DeviceAllow=/dev/net/tun rw",
		"ConditionPathExists=/dev/net/tun",
		"ExecStartPre=+/bin/touch \"" + paths.Active + "\"",
		"ExecStopPost=+/bin/rm -f \"" + paths.Active + "\"",
		"WorkingDirectory=" + paths.StateDir,
		"RuntimeDirectory=sbc-tun",
		"RuntimeDirectoryMode=0755",
		"StateDirectory=sbc-tun",
		"LD_LIBRARY_PATH=" + paths.BinaryDir,
	} {
		if !strings.Contains(unit, want) {
			t.Errorf("unit lacks %q:\n%s", want, unit)
		}
	}
	if strings.Contains(unit, "recover-sbc") || strings.Contains(unit, "_tun-check-start") {
		t.Errorf("unit kept obsolete ExecCondition:\n%s", unit)
	}
}

func TestStateAndOwnerRoundTrip(t *testing.T) {
	layout := paths.Layout{Config: t.TempDir(), Data: t.TempDir()}
	state := State{APIPort: 63001, APISecret: "fixture-secret", Interface: InterfaceName}
	if err := WriteState(layout, state); err != nil {
		t.Fatal(err)
	}
	got, err := ReadState(layout)
	if err != nil || got != state {
		t.Fatalf("ReadState = %#v %v", got, err)
	}
	info, err := os.Stat(StatePath(layout))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("state mode = %v %v", info, err)
	}
	if err := RemoveState(layout); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadState(layout); !os.IsNotExist(err) {
		t.Fatalf("state still exists: %v", err)
	}

	ownerPath := filepath.Join(t.TempDir(), "owner")
	if err := WriteOwner(ownerPath, Owner{UID: 1000, User: "alice"}); err != nil {
		t.Fatal(err)
	}
	owner, err := ReadOwner(ownerPath)
	if err != nil || owner.UID != 1000 || owner.User != "alice" {
		t.Fatalf("ReadOwner = %#v %v", owner, err)
	}
}

type fakeRunner struct {
	runCalls  []string
	loaded    bool
	active    bool
	enabled   bool
	failStart bool
	failStop  bool
	failShow  bool
}

func (f *fakeRunner) Run(name string, args ...string) error {
	f.runCalls = append(f.runCalls, strings.Join(append([]string{name}, args...), " "))
	if filepath.Base(name) == "systemctl" && len(args) > 0 {
		switch args[0] {
		case "is-active":
			if f.active {
				return nil
			}
			return errors.New("inactive")
		case "is-enabled":
			if f.enabled {
				return nil
			}
			return errors.New("disabled")
		case "enable":
			if f.failStart {
				return os.ErrPermission
			}
			f.loaded = true
			f.enabled = true
			if len(args) > 1 && args[1] == "--now" {
				f.active = true
			}
		case "start":
			if f.failStart {
				return os.ErrPermission
			}
			f.loaded = true
			f.active = true
		case "stop":
			if f.failStop {
				return os.ErrPermission
			}
			f.active = false
		case "disable":
			if f.failStop {
				return os.ErrPermission
			}
			f.enabled = false
			if len(args) > 1 && args[1] == "--now" {
				f.active = false
			}
		}
	}
	return nil
}

func (f *fakeRunner) Output(name string, args ...string) (string, error) {
	f.runCalls = append(f.runCalls, strings.Join(append([]string{name}, args...), " "))
	if filepath.Base(name) == "systemctl" && len(args) > 0 && args[0] == "show" {
		if f.failShow {
			return "", errors.New("systemd unavailable")
		}
		loadState := "not-found"
		if f.loaded {
			loadState = "loaded"
		}
		activeState := "inactive"
		if f.active {
			activeState = "active"
		}
		unitFileState := ""
		if f.loaded {
			unitFileState = "disabled"
		}
		if f.enabled {
			unitFileState = "enabled"
		}
		return loadState + "\n" + activeState + "\n" + unitFileState + "\n", nil
	}
	return "", nil
}

func (f *fakeRunner) joined() string { return strings.Join(f.runCalls, "\n") }

func fixtureOptions(t *testing.T) (Options, *fakeRunner, StopOptions) {
	t.Helper()
	root := t.TempDir()
	p := testPaths(root)
	staged := filepath.Join(root, "staged")
	stagedBin := filepath.Join(staged, "bin")
	stagedRules := filepath.Join(staged, "rules")
	for _, dir := range []string{stagedBin, stagedRules} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(stagedBin, "sing-box"), []byte("binary"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stagedBin, "libcronet.so"), []byte("library"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stagedRules, "a.srs"), []byte("rules"), 0o600); err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(staged, "config.json")
	if err := os.WriteFile(config, []byte(`{"experimental":{"clash_api":{"external_controller":"127.0.0.1:63001","secret":"fixture"}},"route":{"rule_set":[]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	runner := &fakeRunner{}
	look := func(name string) (string, error) { return "/usr/sbin/" + name, nil }
	opts := Options{
		Paths:     p,
		Config:    config,
		BinDir:    stagedBin,
		RulesDir:  stagedRules,
		OwnerUID:  1000,
		OwnerUser: "alice",
		Runner:    runner,
		Euid:      func() int { return 0 },
		LookPath:  look,
		LookupUser: func(string) (*user.User, error) {
			return &user.User{Uid: "61000", Gid: "61000", Username: ServiceUser}, nil
		},
		LookupGroup: func(string) (*user.Group, error) {
			return &user.Group{Gid: "61000", Name: ServiceGroup}, nil
		},
		Chown:  func(string, int, int) error { return nil },
		Verify: func(Paths, Runner, Tools, Selection) error { return nil },
	}
	stop := StopOptions{Paths: p, Runner: runner, Euid: opts.Euid, LookPath: look}
	return opts, runner, stop
}

func TestApplyStagesEnablesCleansBackupsAndRollsBackOnFailure(t *testing.T) {
	opts, runner, _ := fixtureOptions(t)
	if err := Apply(opts); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{opts.Paths.Binary, opts.Paths.Config, opts.Paths.Unit, opts.Paths.Owner, opts.Paths.Active} {
		if _, err := os.Stat(path); err != nil {
			t.Errorf("missing %s: %v", path, err)
		}
	}
	for _, leftover := range []string{opts.Paths.BinaryDir + ".backup", opts.Paths.ConfigDir + ".backup", opts.Paths.Unit + ".backup"} {
		if _, err := os.Stat(leftover); !os.IsNotExist(err) {
			t.Errorf("leftover backup remained: %s", leftover)
		}
	}
	joined := runner.joined()
	for _, want := range []string{"systemctl daemon-reload", "systemctl enable --now " + ServiceName, "sing-box check"} {
		if !strings.Contains(joined, want) {
			t.Errorf("commands lack %q:\n%s", want, joined)
		}
	}

	// Failed update while active restores the previous config and removes backups.
	oldConfig, _ := os.ReadFile(opts.Paths.Config)
	if err := os.WriteFile(opts.Config, []byte(`{"experimental":{"clash_api":{"external_controller":"127.0.0.1:63002","secret":"new"}},"route":{"rule_set":[]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	opts.Verify = func(Paths, Runner, Tools, Selection) error { return errors.New("boom") }
	if err := Apply(opts); err == nil {
		t.Fatal("expected failed verification")
	}
	restored, _ := os.ReadFile(opts.Paths.Config)
	if string(restored) != string(oldConfig) {
		t.Fatalf("previous config was not restored: %s", restored)
	}
	if !runner.active {
		t.Fatal("previous active service was not restarted on rollback")
	}
	for _, leftover := range []string{opts.Paths.BinaryDir + ".backup", opts.Paths.ConfigDir + ".backup"} {
		if _, err := os.Stat(leftover); !os.IsNotExist(err) {
			t.Errorf("leftover backup remained after rollback: %s", leftover)
		}
	}
}

func TestStopRemovesTheMarker(t *testing.T) {
	opts, runner, stop := fixtureOptions(t)
	if err := Apply(opts); err != nil {
		t.Fatal(err)
	}
	legacyOwner := filepath.Join(opts.Paths.StateDir, "owner")
	if err := os.WriteFile(legacyOwner, []byte(`{"uid":1000,"user":"alice"}`), 0o640); err != nil {
		t.Fatal(err)
	}
	controlDir := filepath.Dir(opts.Paths.Lock)
	for _, retired := range []string{"transaction.json", "recover-sbc", "blocked"} {
		if err := os.WriteFile(filepath.Join(controlDir, retired), []byte("old"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// If Stop cannot confirm disable/stop, active marker and owner must survive.
	runner.failStop = true
	if err := Stop(stop); err == nil || !strings.Contains(err.Error(), "unconfirmed") {
		t.Fatalf("expected unconfirmed stop error, got %v", err)
	}
	if _, err := os.Stat(opts.Paths.Active); err != nil {
		t.Fatalf("active marker removed on failed stop: %v", err)
	}
	if _, err := os.Stat(opts.Paths.Owner); err != nil {
		t.Fatalf("owner removed on failed stop: %v", err)
	}

	runner.failStop = false
	if err := Stop(stop); err != nil {
		t.Fatal(err)
	}
	for _, gone := range []string{
		opts.Paths.Active,
		opts.Paths.Owner,
		legacyOwner,
		filepath.Join(controlDir, "transaction.json"),
		filepath.Join(controlDir, "recover-sbc"),
		filepath.Join(controlDir, "blocked"),
	} {
		if _, err := os.Stat(gone); !os.IsNotExist(err) {
			t.Fatalf("%s survived stop: %v", gone, err)
		}
	}
	if !strings.Contains(runner.joined(), "systemctl disable --now "+ServiceName) {
		t.Fatalf("commands = %s", runner.joined())
	}
	// After Stop releases ownership, a different UID can enable TUN.
	opts.OwnerUID = 1001
	opts.OwnerUser = "bob"
	if err := Apply(opts); err != nil {
		t.Fatalf("different user after stop: %v", err)
	}
}

func TestApplyRollsBackStoppedPreviousInstallAndRejectsSymlinks(t *testing.T) {
	opts, runner, _ := fixtureOptions(t)
	if err := Apply(opts); err != nil {
		t.Fatal(err)
	}
	oldConfig, err := os.ReadFile(opts.Paths.Config)
	if err != nil {
		t.Fatal(err)
	}
	// Simulate an existing stopped & disabled install.
	runner.active = false
	runner.enabled = false
	if err := os.WriteFile(opts.Config, []byte(`{"experimental":{"clash_api":{"external_controller":"127.0.0.1:63002","secret":"bad"}},"route":{"rule_set":[]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	opts.Verify = func(Paths, Runner, Tools, Selection) error { return errors.New("verify failed") }
	if err := Apply(opts); err == nil {
		t.Fatal("expected verify failure")
	}
	restored, err := os.ReadFile(opts.Paths.Config)
	if err != nil || string(restored) != string(oldConfig) {
		t.Fatalf("stopped install config was not restored: %q %v", restored, err)
	}
	if runner.active || runner.enabled {
		t.Fatalf("stopped install was unexpectedly restarted: active=%v enabled=%v", runner.active, runner.enabled)
	}

	// Reject symlinked staged files before invoking sing-box check.
	opts.Verify = func(Paths, Runner, Tools, Selection) error { return nil }
	target := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(target, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	symlink := filepath.Join(t.TempDir(), "config.json")
	if err := os.Symlink(target, symlink); err != nil {
		t.Fatal(err)
	}
	opts.Config = symlink
	if err := Apply(opts); err == nil || !strings.Contains(err.Error(), "regular file") {
		t.Fatalf("expected symlink rejection, got %v", err)
	}
}

func TestCommitCleansRetiredControlFiles(t *testing.T) {
	opts, _, stop := fixtureOptions(t)
	controlDir := filepath.Dir(opts.Paths.Lock)
	if err := os.MkdirAll(controlDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"transaction.json", "recover-sbc", "blocked"} {
		if err := os.WriteFile(filepath.Join(controlDir, name), []byte("old"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := Commit(stop); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"transaction.json", "recover-sbc", "blocked"} {
		if _, err := os.Stat(filepath.Join(controlDir, name)); !os.IsNotExist(err) {
			t.Fatalf("%s survived commit", name)
		}
	}
}

func TestApplyRefusesUnresolvedBackupsAndRetainsStateOnUnconfirmedRollbackStop(t *testing.T) {
	opts, runner, _ := fixtureOptions(t)
	// First install fails verification AND rollback stop cannot be confirmed:
	// Active marker and newly created Owner must stay on disk.
	opts.Verify = func(Paths, Runner, Tools, Selection) error {
		runner.failStop = true
		return errors.New("verify boom")
	}
	if err := Apply(opts); err == nil || !strings.Contains(err.Error(), "unconfirmed") {
		t.Fatalf("expected unconfirmed rollback stop error, got %v", err)
	}
	if _, err := os.Stat(opts.Paths.Active); err != nil {
		t.Fatalf("active marker was cleared despite unconfirmed rollback stop: %v", err)
	}
	if _, err := os.Stat(opts.Paths.Owner); err != nil {
		t.Fatalf("owner was cleared despite unconfirmed rollback stop: %v", err)
	}

	// Pre-existing .backup directory must block a retry instead of being deleted.
	opts2, _, _ := fixtureOptions(t)
	if err := os.MkdirAll(opts2.Paths.ConfigDir+".backup", 0o750); err != nil {
		t.Fatal(err)
	}
	if err := Apply(opts2); err == nil || !strings.Contains(err.Error(), "unresolved TUN backup") {
		t.Fatalf("expected unresolved backup refusal, got %v", err)
	}
	if _, err := os.Stat(opts2.Paths.ConfigDir + ".backup"); err != nil {
		t.Fatalf("unresolved backup was deleted on retry: %v", err)
	}
}

func TestApplyPreservesUntouchedUnitWhenBackupCopyFails(t *testing.T) {
	opts, _, _ := fixtureOptions(t)
	if err := Apply(opts); err != nil {
		t.Fatal(err)
	}
	unitBefore, err := os.ReadFile(opts.Paths.Unit)
	if err != nil {
		t.Fatal(err)
	}
	// Make unit backup copy fail via Chown error on the temp file next to Unit.
	opts.Chown = func(path string, _, _ int) error {
		if strings.HasPrefix(filepath.Base(path), "."+filepath.Base(opts.Paths.Unit)+".backup.tmp-") {
			return os.ErrPermission
		}
		return nil
	}
	if err := Apply(opts); err == nil {
		t.Fatal("expected backup failure")
	}
	unitAfter, err := os.ReadFile(opts.Paths.Unit)
	if err != nil || string(unitAfter) != string(unitBefore) {
		t.Fatalf("untouched live unit was damaged when backup failed: %q %v", unitAfter, err)
	}
}

func TestWriteUnitFailurePreservesExistingUnitAtomically(t *testing.T) {
	opts, _, _ := fixtureOptions(t)
	if err := os.MkdirAll(filepath.Dir(opts.Paths.Unit), 0o755); err != nil {
		t.Fatal(err)
	}
	original := []byte("[Unit]\nDescription=existing working unit\n")
	if err := os.WriteFile(opts.Paths.Unit, original, 0o644); err != nil {
		t.Fatal(err)
	}
	opts.Chown = func(path string, _, _ int) error {
		if strings.HasPrefix(filepath.Base(path), "."+filepath.Base(opts.Paths.Unit)+".tmp-") {
			return os.ErrPermission
		}
		return nil
	}
	if err := writeUnit(opts); err == nil {
		t.Fatal("expected writeUnit to fail on Chown error")
	}
	after, err := os.ReadFile(opts.Paths.Unit)
	if err != nil || string(after) != string(original) {
		t.Fatalf("live unit was truncated or modified on failed writeUnit: %q %v", after, err)
	}
}

func testPaths(root string) Paths {
	state := filepath.Join(root, "var/lib/sbc-tun")
	config := filepath.Join(root, "etc/sbc/tun")
	control := filepath.Join(root, "etc/sbc/tun-control")
	binary := filepath.Join(root, "usr/local/lib/sbc-tun")
	return Paths{
		BinaryDir: binary,
		Binary:    filepath.Join(binary, "sing-box"),
		ConfigDir: config,
		Config:    filepath.Join(config, "config.json"),
		Cache:     filepath.Join(state, "cache.db"),
		RulesDir:  filepath.Join(config, "rules"),
		StateDir:  state,
		Owner:     filepath.Join(control, "owner"),
		Unit:      filepath.Join(root, "etc/systemd/system/sbc-tun.service"),
		Active:    filepath.Join(root, "run/sbc-tun/active"),
		Lock:      filepath.Join(control, "lock"),
	}
}

func TestPrepareCopiesTheBinaryAndRuleSnapshots(t *testing.T) {
	layout := paths.Layout{Config: t.TempDir(), Data: t.TempDir()}
	if err := os.MkdirAll(layout.Bin(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(layout.SingBox(), []byte("binary"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(layout.Bin(), "libcronet.so"), []byte("library"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(layout.Data, "rules"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(layout.Data, "rules", "a.srs"), []byte("rules"), 0o600); err != nil {
		t.Fatal(err)
	}
	config := []byte(`{"experimental": {"clash_api": {}, "cache_file": {}}, "route": {"rule_set": [{"initial_path": "rules/a.srs"}]}}`)
	staged, cleanup, err := Prepare(layout, config, Local{
		APIPort: 63001, APISecret: "secret",
		CachePath: "/var/lib/sbc-tun/cache.db", RulesDir: "/etc/sbc/tun/rules",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	for _, path := range []string{
		staged.Config,
		filepath.Join(staged.BinDir, "sing-box"),
		filepath.Join(staged.BinDir, "libcronet.so"),
		filepath.Join(staged.RulesDir, "a.srs"),
	} {
		if _, err := os.Stat(path); err != nil {
			t.Errorf("missing %s: %v", path, err)
		}
	}
	port, secret, err := ReadAPI(staged.Config)
	if err != nil || port != 63001 || secret != "secret" {
		t.Fatalf("ReadAPI = %d %q %v", port, secret, err)
	}
}

func TestPatchAppliesLocalHysteria2Bandwidth(t *testing.T) {
	config := []byte(`{"outbounds":[{"type":"hysteria2","tag":"hysteria2","server":"1.2.3.4","server_port":58080}],"experimental":{"clash_api":{},"cache_file":{}},"route":{"rule_set":[]}}`)
	want := singbox.Hysteria2Bandwidth{UpMbps: 15, DownMbps: 30}
	patched, _, err := Patch(config, Local{
		APIPort: 63001, APISecret: "secret",
		CachePath: "/var/lib/sbc-tun/cache.db", RulesDir: "/etc/sbc/tun/rules",
		Hysteria2: want,
	})
	if err != nil {
		t.Fatal(err)
	}
	got, found, err := singbox.ReadHysteria2Bandwidth(patched)
	if err != nil || !found || got != want {
		t.Fatalf("TUN hysteria2 bandwidth = %+v found=%v err=%v", got, found, err)
	}
}
