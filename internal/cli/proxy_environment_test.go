package cli

import (
	"bytes"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/xiaosq2000/sing-box-manager/internal/desktop"
	"github.com/xiaosq2000/sing-box-manager/internal/i18n"
	"github.com/xiaosq2000/sing-box-manager/internal/paths"
	"github.com/xiaosq2000/sing-box-manager/internal/service"
	"github.com/xiaosq2000/sing-box-manager/internal/shell"
	"github.com/xiaosq2000/sing-box-manager/internal/singbox"
)

func TestEnvRefusesActiveTUNBeforeConfigAccess(t *testing.T) {
	for _, args := range [][]string{nil, {"on"}} {
		var out, errOut bytes.Buffer
		env := Env{OS: "linux", Stdout: &out, Stderr: &errOut,
			TunActive: func() bool { return true },
			Layout: func() (paths.Layout, error) {
				t.Error("refused exports accessed configuration")
				return paths.Layout{}, errors.New("not allowed")
			},
		}
		if runEnv(env, args) != 1 || out.Len() != 0 || !strings.Contains(errOut.String(), "unavailable") {
			t.Fatalf("unsafe export guard: stdout=%q stderr=%q", out.String(), errOut.String())
		}
		out.Reset()
		if runEnv(env, []string{"off"}) != 0 || !strings.HasPrefix(out.String(), "unset ") {
			t.Fatal("explicit cleanup became unavailable")
		}
	}
}

type migrationService struct {
	service.Manager
	beforeStop func()
}

func (s migrationService) Stop() error {
	s.beforeStop()
	return s.Manager.Stop()
}

func TestMigrationWarnsBeforeStoppingMixedAndNeverPrintsValues(t *testing.T) {
	h := newHarness(t)
	h.writeLocal(t, func(local *singbox.Local) {
		local.Username, local.Password = "fixture-user", "fixture-private-password"
	})
	values := shell.Values(2080, "fixture-user", "fixture-private-password")
	values["ALL_PROXY"] = "socks5://foreign:foreign-private-password@other:9999"
	h.env.Getenv = func(name string) string { return values[name] }
	h.env.Service = func(string) (service.Manager, error) {
		return migrationService{h.svc, func() {
			if !strings.Contains(h.errOut.String(), "Running programs can retain") {
				t.Error("Mixed stopped before the migration warning")
			}
		}}, nil
	}
	if err := clearMixedProxy(h.env, h.layout); err != nil {
		t.Fatal(err)
	}
	text := h.errOut.String()
	for _, forbidden := range []string{"fixture-private-password", "foreign-private-password", "http://", "socks5://"} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("diagnostic exposed a value: forbidden token %q", forbidden)
		}
	}
	for _, expected := range []string{"http_proxy", "ALL_PROXY", "Other processes were not checked", "Automatic cleanup preserves"} {
		if !strings.Contains(text, expected) {
			t.Errorf("diagnostic lacks %q", expected)
		}
	}
	if h.svc.active || h.out.Len() != 0 {
		t.Fatal("migration did not stop Mixed or printed shell code")
	}
}

func TestStatusDiagnosesOnlyItsInheritedEnvironment(t *testing.T) {
	h := newHarness(t)
	h.env.TunActive = func() bool { return true }
	h.env.Getenv = func(name string) string {
		if name == "http_proxy" {
			return "http://127.0.0.1:2080"
		}
		if name == "HTTPS_PROXY" {
			return "http://private:synthetic-secret@external:3128"
		}
		return ""
	}
	if runStatus(h.env) != 1 || !strings.Contains(h.out.String(), "tun:      active") {
		t.Fatalf("environment warning changed active TUN status: %q", h.out.String())
	}
	if !strings.Contains(h.errOut.String(), "http_proxy") || !strings.Contains(h.errOut.String(), "HTTPS_PROXY") || strings.Contains(h.errOut.String(), "synthetic-secret") {
		t.Fatal("incorrect or unredacted environment warning")
	}
}

func TestCleanTunActivationNeedsNoMigrationWarning(t *testing.T) {
	h := newHarness(t)
	h.svc.active = false
	warnMixedMigration(h.env, h.layout)
	if h.errOut.Len() != 0 {
		t.Fatal("clean TUN operation should not prescribe application restarts")
	}
	if err := os.WriteFile(h.layout.EnvFile(), []byte("stale"), 0o600); err != nil {
		t.Fatal(err)
	}
	warnMixedMigration(h.env, h.layout)
	if !strings.Contains(h.errOut.String(), "Running programs can retain") {
		t.Fatal("stale settings file needs a migration warning")
	}
}

func TestMigrationWarningUsesChinese(t *testing.T) {
	h := newHarness(t)
	i18n.SetChinese(true)
	defer i18n.SetChinese(false)
	warnMixedMigration(h.env, h.layout)
	if !strings.Contains(h.errOut.String(), "启动环境") || strings.Contains(h.errOut.String(), "Pi") {
		t.Fatal("missing generic Chinese migration guidance")
	}
}

func TestClearMixedProxyTurnsOffOwnedDesktopWithoutOptInAndWarnsOnForeign(t *testing.T) {
	h := newHarness(t)
	desk := h.useDesktop()
	desk.state, desk.port = desktop.On, 2080
	var desktopOffBeforeStop bool
	h.env.Service = func(string) (service.Manager, error) {
		return migrationService{h.svc, func() {
			desktopOffBeforeStop = desk.state == desktop.Off
		}}, nil
	}
	if err := clearMixedProxy(h.env, h.layout); err != nil {
		t.Fatal(err)
	}
	if !desktopOffBeforeStop || strings.Join(desk.calls, ",") != "off" {
		t.Fatalf("owned desktop without opt-in: offBeforeStop=%v calls=%v", desktopOffBeforeStop, desk.calls)
	}
	if !strings.Contains(h.out.String(), "The desktop proxy (GNOME) is off.") || strings.Contains(h.errOut.String(), "bypass TUN") {
		t.Errorf("owned desktop output: stdout=%q stderr=%q", h.out, h.errOut)
	}

	h2 := newHarness(t)
	foreign := h2.useDesktop()
	foreign.state = desktop.Other
	if err := clearMixedProxy(h2.env, h2.layout); err != nil {
		t.Fatal(err)
	}
	if len(foreign.calls) != 0 || !strings.Contains(h2.errOut.String(), "bypass TUN") {
		t.Errorf("foreign desktop under TUN: calls=%v stderr=%q", foreign.calls, h2.errOut)
	}
}

func TestTunStatusWarnsWhenDesktopProxyIsEnabled(t *testing.T) {
	for _, state := range []desktop.State{desktop.On, desktop.Other} {
		h := newHarness(t)
		h.env.TunActive = func() bool { return true }
		desk := h.useDesktop()
		desk.state, desk.port = state, 2080
		runStatus(h.env)
		if !strings.Contains(h.out.String(), "tun:      active") || !strings.Contains(h.errOut.String(), "bypass TUN") {
			t.Errorf("state %v: stdout=%q stderr=%q", state, h.out, h.errOut)
		}
	}
}
