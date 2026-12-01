package cli

import (
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/xiaosq2000/sing-box-manager/internal/paths"
	"github.com/xiaosq2000/sing-box-manager/internal/singbox"
	"github.com/xiaosq2000/sing-box-manager/internal/tun"
)

func addHysteria2Outbound(t *testing.T, h *harness, extra string) {
	t.Helper()
	raw, err := os.ReadFile(h.layout.ConfigFile())
	if err != nil {
		t.Fatal(err)
	}
	local, err := singbox.ReadLocal(raw)
	if err != nil {
		t.Fatal(err)
	}
	if extra != "" {
		extra = "," + extra
	}
	patched, err := singbox.Patch([]byte(`{"inbounds":[{"type":"mixed","tag":"mixed"}],"outbounds":[{"type":"selector","tag":"proxy","outbounds":["trojan","hysteria2"]},{"type":"hysteria2","tag":"hysteria2","server":"1.2.3.4","server_port":58080`+extra+`}],"experimental":{"clash_api":{}}}`), local)
	if err != nil {
		t.Fatal(err)
	}
	if err := paths.WriteFile(h.layout.ConfigFile(), patched, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestBrutalShowSetStatusAndRestoreSubscription(t *testing.T) {
	h := newHarness(t)
	addHysteria2Outbound(t, h, `"down_mbps":200`)
	paths.WriteFile(h.layout.ETag(), []byte(`"etag-1"`+"\n"), 0o600)

	// Single-direction subscription bandwidth is reported accurately.
	if code := Run(h.env, []string{"brutal"}); code != 0 || !strings.Contains(h.out.String(), "200 Mbps down, from subscription") {
		t.Fatalf("subscription brutal: code=%d out=%q err=%q", code, h.out.String(), h.errOut.String())
	}

	// Clearing when no local override exists is a no-op and preserves subscription limits.
	h.out.Reset()
	if code := Run(h.env, []string{"brutal", "off"}); code != 0 || !strings.Contains(h.out.String(), "No local Hysteria2 Brutal override") {
		t.Fatalf("noop brutal off: code=%d out=%q err=%q", code, h.out.String(), h.errOut.String())
	}
	if len(h.svc.calls) != 0 {
		t.Fatalf("noop brutal off restarted service: %v", h.svc.calls)
	}
	data, _ := os.ReadFile(h.layout.ConfigFile())
	if bw, _, _ := singbox.ReadHysteria2Bandwidth(data); bw.DownMbps != 200 || bw.UpMbps != 0 {
		t.Fatalf("noop brutal off altered subscription limits: %+v", bw)
	}

	// Enabling local override sets both directions, restarts service, and saves subscription baseline.
	h.out.Reset()
	if code := Run(h.env, []string{"brutal", "--up", "20", "--down", "50"}); code != 0 {
		t.Fatalf("set brutal: code=%d err=%q", code, h.errOut.String())
	}
	if !strings.Contains(h.out.String(), "20 Mbps up, 50 Mbps down") || !strings.Contains(h.out.String(), "sbc protocol hysteria2") {
		t.Fatalf("set brutal output: %q", h.out.String())
	}
	if !slices.Contains(h.svc.calls, "restart") {
		t.Fatalf("expected service restart, got %v", h.svc.calls)
	}
	// Re-applying identical limits skips unnecessary service restart.
	restartsBefore := len(h.svc.calls)
	h.out.Reset()
	if code := Run(h.env, []string{"brutal", "--up", "20", "--down", "50"}); code != 0 {
		t.Fatalf("repeat brutal: code=%d err=%q", code, h.errOut.String())
	}
	if len(h.svc.calls) != restartsBefore {
		t.Fatalf("unchanged brutal restarted service: %v", h.svc.calls)
	}
	h.out.Reset()
	if code := Run(h.env, []string{"status"}); code != 0 || !strings.Contains(h.out.String(), "brutal:   20 Mbps up, 50 Mbps down (local)") {
		t.Fatalf("status with brutal: code=%d out=%q", code, h.out.String())
	}

	// Clearing local override restores the saved subscription baseline immediately.
	h.out.Reset()
	if code := Run(h.env, []string{"brutal", "off"}); code != 0 {
		t.Fatalf("brutal off: code=%d err=%q", code, h.errOut.String())
	}
	if _, err := os.Stat(h.layout.Hysteria2File()); !os.IsNotExist(err) {
		t.Fatalf("hysteria2 override file still exists: %v", err)
	}
	if _, err := os.Stat(h.layout.ETag()); !os.IsNotExist(err) {
		t.Fatalf("etag should be cleared on brutal off: %v", err)
	}
	data, _ = os.ReadFile(h.layout.ConfigFile())
	if bw, found, _ := singbox.ReadHysteria2Bandwidth(data); !found || bw.UpMbps != 0 || bw.DownMbps != 200 {
		t.Fatalf("brutal off did not restore subscription baseline: %+v found=%v", bw, found)
	}
}

func TestBrutalRollbackStoppedServiceAndRemovedOutbound(t *testing.T) {
	h := newHarness(t)
	addHysteria2Outbound(t, h, "")

	// When the service is stopped (e.g. foreground sbc run), prompt for restart.
	h.svc.active = false
	if code := Run(h.env, []string{"brutal", "--up", "15", "--down", "30"}); code != 0 || !strings.Contains(h.out.String(), "sbc run") {
		t.Fatalf("stopped set: code=%d out=%q err=%q", code, h.out.String(), h.errOut.String())
	}

	// Failed sing-box check rolls back both config.json and hysteria2.json.
	paths.WriteFile(h.layout.SingBox(), []byte("#!/bin/sh\nexit 1\n"), 0o755)
	h.errOut.Reset()
	if code := Run(h.env, []string{"brutal", "--up", "25", "--down", "60"}); code != 1 {
		t.Fatalf("expected failure when sing-box check fails, got %d", code)
	}
	if got, ok, err := singbox.LoadHysteria2Bandwidth(h.layout.Hysteria2File()); err != nil || !ok || got.UpMbps != 15 || got.DownMbps != 30 {
		t.Fatalf("override file was not rolled back: %+v ok=%v err=%v", got, ok, err)
	}

	// Removing hysteria2 from config.json still allows clearing the stale override file.
	paths.WriteFile(h.layout.SingBox(), []byte("#!/bin/sh\nexit 0\n"), 0o755)
	h.writeLocal(t, func(*singbox.Local) {})
	raw, _ := os.ReadFile(h.layout.ConfigFile())
	local, _ := singbox.ReadLocal(raw)
	noHy2, _ := singbox.Patch([]byte(`{"inbounds":[{"type":"mixed","tag":"mixed"}],"outbounds":[{"type":"direct","tag":"direct"}],"experimental":{"clash_api":{}}}`), local)
	paths.WriteFile(h.layout.ConfigFile(), noHy2, 0o600)
	h.out.Reset()
	if code := Run(h.env, []string{"status"}); code != 0 || strings.Contains(h.out.String(), "brutal:") {
		t.Fatalf("status reported brutal without hysteria2 outbound: code=%d out=%q", code, h.out.String())
	}
	h.out.Reset()
	h.errOut.Reset()
	if code := Run(h.env, []string{"brutal", "off"}); code != 0 {
		t.Fatalf("clear after outbound removal: code=%d err=%q", code, h.errOut.String())
	}
	if _, err := os.Stat(h.layout.Hysteria2File()); !os.IsNotExist(err) {
		t.Fatalf("stale override was not removed: %v", err)
	}
}

func TestBrutalValidationAndTunPendingState(t *testing.T) {
	h := newHarness(t)
	for _, args := range [][]string{
		{"brutal", "--up", "20"},
		{"brutal", "--down", "50"},
		{"brutal", "--up", "0", "--down", "50"},
		{"brutal", "off", "--up", "20", "--down", "50"},
		{"brutal", "invalid"},
	} {
		h.errOut.Reset()
		if code := Run(h.env, args); code != 2 {
			t.Errorf("%v: got code %d, want 2 (stderr=%q)", args, code, h.errOut.String())
		}
	}

	// Without a hysteria2 outbound, mixed mode refuses to enable Brutal.
	h.errOut.Reset()
	if code := Run(h.env, []string{"brutal", "--up", "20", "--down", "50"}); code != 1 || !strings.Contains(h.errOut.String(), "no hysteria2 outbound") {
		t.Fatalf("missing outbound: code=%d err=%q", code, h.errOut.String())
	}

	// Under active TUN, setting brutal updates mixed config, clears ETag, marks pending, and reports pending state.
	addHysteria2Outbound(t, h, "")
	paths.WriteFile(h.layout.ETag(), []byte(`"etag-tun"`+"\n"), 0o600)
	h.env.TunActive = func() bool { return true }
	if err := tun.WriteState(h.layout, tun.State{APIPort: 1, APISecret: "s3cret", Interface: tun.InterfaceName}); err != nil {
		t.Fatal(err)
	}
	h.out.Reset()
	if code := Run(h.env, []string{"brutal", "--up", "15", "--down", "30"}); code != 0 || !strings.Contains(h.out.String(), "sbc refresh") {
		t.Fatalf("tun brutal set: code=%d out=%q err=%q", code, h.out.String(), h.errOut.String())
	}
	if _, err := os.Stat(h.layout.ETag()); !os.IsNotExist(err) {
		t.Fatalf("expected ETag cleared under TUN: %v", err)
	}
	// Undoing a pending TUN override before refresh leaves no stale pending state.
	h.out.Reset()
	if code := Run(h.env, []string{"brutal", "off"}); code != 0 || strings.Contains(h.out.String(), "sbc refresh") {
		t.Fatalf("undo pending tun brutal: code=%d out=%q err=%q", code, h.out.String(), h.errOut.String())
	}
	h.out.Reset()
	if code := Run(h.env, []string{"brutal", "--up", "15", "--down", "30"}); code != 0 || !strings.Contains(h.out.String(), "sbc refresh") {
		t.Fatalf("re-set tun brutal: code=%d out=%q err=%q", code, h.out.String(), h.errOut.String())
	}
	mixed, _ := os.ReadFile(h.layout.ConfigFile())
	if bw, _, _ := singbox.ReadHysteria2Bandwidth(mixed); bw.UpMbps != 15 || bw.DownMbps != 30 {
		t.Fatalf("mixed config was not reconciled under TUN: %+v", bw)
	}
	h.out.Reset()
	if code := Run(h.env, []string{"brutal"}); code != 0 || !strings.Contains(h.out.String(), "pending 'sbc refresh'") {
		t.Fatalf("tun brutal show pending: code=%d out=%q", code, h.out.String())
	}
	if !tunBrutalPending(nil, singbox.Hysteria2Bandwidth{UpMbps: 15, DownMbps: 30}, true) {
		t.Fatal("expected pending=true when TUN state has no applied bandwidth")
	}

	// Once TUN state records the applied bandwidth, brutal show reports applied and off marks removal pending.
	applied := singbox.Hysteria2Bandwidth{UpMbps: 15, DownMbps: 30}
	if err := tun.WriteState(h.layout, tun.State{APIPort: 1, APISecret: "s3cret", Interface: tun.InterfaceName, Hysteria2: &applied}); err != nil {
		t.Fatal(err)
	}
	h.out.Reset()
	if code := Run(h.env, []string{"brutal"}); code != 0 || strings.Contains(h.out.String(), "pending") || !strings.Contains(h.out.String(), "local override") {
		t.Fatalf("tun brutal show applied: code=%d out=%q", code, h.out.String())
	}
	h.out.Reset()
	if code := Run(h.env, []string{"brutal", "off"}); code != 0 || !strings.Contains(h.out.String(), "sbc refresh") {
		t.Fatalf("tun brutal off: code=%d out=%q err=%q", code, h.out.String(), h.errOut.String())
	}
	h.out.Reset()
	if code := Run(h.env, []string{"brutal"}); code != 0 || !strings.Contains(h.out.String(), "removal pending") {
		t.Fatalf("tun brutal show removal pending: code=%d out=%q", code, h.out.String())
	}
	mixed, _ = os.ReadFile(h.layout.ConfigFile())
	if bw, _, _ := singbox.ReadHysteria2Bandwidth(mixed); bw.Any() {
		t.Fatalf("mixed config was not restored on TUN brutal off: %+v", bw)
	}
}
