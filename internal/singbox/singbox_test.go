package singbox

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

const portalConfig = `{"log":{"level":"info"},"inbounds":[{"type":"mixed","tag":"mixed","listen":"127.0.0.1","listen_port":1080}],"outbounds":[{"type":"direct","tag":"direct"}],"experimental":{"clash_api":{"default_mode":"china"}}}`

func TestPatchSetsThePortAndOpensTheAPIOnLoopback(t *testing.T) {
	local := Local{ListenPort: 2080, APIPort: 9091, APISecret: "s3cret"}
	patched, err := Patch([]byte(portalConfig), local)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := ReadLocal(patched); err != nil || got != local {
		t.Fatalf("%+v: %v", got, err)
	}
	var root map[string]any
	json.Unmarshal(patched, &root)
	api := root["experimental"].(map[string]any)["clash_api"].(map[string]any)
	if api["external_controller"] != "127.0.0.1:9091" || api["default_mode"] != "china" {
		t.Fatal(api)
	}
}

func TestPatchAddsAndRemovesTheProxyPassword(t *testing.T) {
	local := Local{ListenPort: 2080, APIPort: 9091, APISecret: "s3cret", Username: "sbc", Password: "pw"}
	patched, err := Patch([]byte(portalConfig), local)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := ReadLocal(patched); got != local {
		t.Fatal(got)
	}
	local.Username, local.Password = "", ""
	patched, err = Patch(patched, local)
	if err != nil || strings.Contains(string(patched), "users") {
		t.Fatal(err, string(patched))
	}
}

func TestPatchNeedsTheInboundAndTheAPISection(t *testing.T) {
	for _, config := range []string{`{"inbounds":[],"experimental":{"clash_api":{}}}`, `{"inbounds":[{"tag":"mixed"}]}`, `not json`} {
		if _, err := Patch([]byte(config), Local{}); err == nil {
			t.Fatal("patched invalid config")
		}
	}
}

func TestFreePortSkipsAPortInUse(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	busy := listener.Addr().(*net.TCPAddr).Port
	port, err := FreePort(busy)
	if err != nil || port == busy || port == 0 {
		t.Fatal(port, err)
	}
	udp, err := net.ListenPacket("udp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	other, err := FreePort(port)
	if err != nil || other == port {
		t.Fatal(other, err)
	}
}

func realSingBox(t *testing.T) string {
	t.Helper()
	binary := os.Getenv("SBM_TEST_SING_BOX")
	if binary == "" {
		binary = filepath.Join("..", "..", ".cache", "sing-box-manager", "bin", "sing-box")
	}
	binary, _ = filepath.Abs(binary)
	if _, err := os.Stat(binary); err != nil {
		t.Skip("sing-box not available")
	}
	return binary
}

func TestSingBoxAcceptsAPatchedConfigAndRejectsABrokenOne(t *testing.T) {
	binary := realSingBox(t)
	dir := t.TempDir()
	config := filepath.Join(dir, "config.json")
	data, err := Patch([]byte(portalConfig), Local{ListenPort: 2080, APIPort: 9091, APISecret: "s3cret"})
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(config, data, 0o600)
	if err := Check(binary, dir, config); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(config, []byte(`{"inbounds":[{"type":"not-a-protocol"}]}`), 0o600)
	if err := Check(binary, dir, config); err == nil {
		t.Fatal("accepted broken config")
	}
}

func TestHysteria2BandwidthRoundTripAndPatch(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hysteria2.json")
	if _, ok, err := LoadHysteria2Bandwidth(path); err != nil || ok {
		t.Fatalf("missing file: ok=%v err=%v", ok, err)
	}
	bw := Hysteria2Bandwidth{UpMbps: 20, DownMbps: 50}
	if err := SaveHysteria2Bandwidth(path, bw); err != nil {
		t.Fatal(err)
	}
	got, ok, err := LoadHysteria2Bandwidth(path)
	if err != nil || !ok || got != bw {
		t.Fatalf("load: got=%+v ok=%v err=%v", got, ok, err)
	}
	if err := (Hysteria2Bandwidth{UpMbps: 0, DownMbps: 50}).Validate(); err == nil {
		t.Fatal("accepted zero upload limit")
	}
	if err := (Hysteria2Bandwidth{UpMbps: 20, DownMbps: MaxBandwidthMbps + 1}).Validate(); err == nil {
		t.Fatal("accepted oversized download limit")
	}
	// Subscription baselines above the local CLI cap remain valid.
	if err := (Hysteria2Override{UpMbps: 20, DownMbps: 50, SubscriptionDownMbps: 20000}).Validate(); err != nil {
		t.Fatalf("rejected high subscription baseline: %v", err)
	}

	raw := []byte(`{"inbounds":[{"type":"mixed","tag":"mixed"}],"outbounds":[{"type":"hysteria2","tag":"hysteria2","server":"1.2.3.4","server_port":58080}],"experimental":{"clash_api":{"default_mode":"china"}}}`)
	patched, err := Patch(raw, Local{ListenPort: 1080, APIPort: 9091, APISecret: "s3cret", Hysteria2: bw})
	if err != nil {
		t.Fatal(err)
	}
	read, found, err := ReadHysteria2Bandwidth(patched)
	if err != nil || !found || read != bw {
		t.Fatalf("read after patch: %+v found=%v err=%v", read, found, err)
	}
	// Patch without local override preserves existing portal/config limits.
	reparsed, err := Patch(patched, Local{ListenPort: 1081, APIPort: 9091, APISecret: "s3cret"})
	if err != nil {
		t.Fatal(err)
	}
	read, found, err = ReadHysteria2Bandwidth(reparsed)
	if err != nil || !found || read != bw {
		t.Fatalf("inactive override cleared limits: %+v found=%v err=%v", read, found, err)
	}
	stripped, found, err := SetHysteria2Bandwidth(reparsed, Hysteria2Bandwidth{})
	if err != nil || !found {
		t.Fatalf("clear: found=%v err=%v", found, err)
	}
	read, found, err = ReadHysteria2Bandwidth(stripped)
	if err != nil || !found || read.Any() {
		t.Fatalf("clear left bandwidth set: %+v found=%v err=%v", read, found, err)
	}
	oneSide, found, err := SetHysteria2Bandwidth(stripped, Hysteria2Bandwidth{DownMbps: 150})
	if err != nil || !found {
		t.Fatalf("one-sided set: found=%v err=%v", found, err)
	}
	read, found, err = ReadHysteria2Bandwidth(oneSide)
	if err != nil || !found || read.UpMbps != 0 || read.DownMbps != 150 || !read.Any() || read.Active() {
		t.Fatalf("one-sided read: %+v found=%v err=%v", read, found, err)
	}
}
