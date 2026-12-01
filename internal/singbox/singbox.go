// Package singbox adapts the portal's config to this machine and runs sing-box.
package singbox

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"

	"github.com/xiaosq2000/sing-box-manager/internal/i18n"
	"github.com/xiaosq2000/sing-box-manager/internal/paths"
)

// MixedInboundTag names the local proxy inbound in the portal's config.
const MixedInboundTag = "mixed"

// MaxBandwidthMbps caps local Hysteria2 Brutal bandwidth overrides.
const MaxBandwidthMbps = 10000

// Hysteria2Bandwidth describes Hysteria2 Brutal bandwidth limits (Mbps).
// Local overrides require both directions; subscription configs may set either
// direction independently.
type Hysteria2Bandwidth struct {
	UpMbps   int `json:"up_mbps,omitempty"`
	DownMbps int `json:"down_mbps,omitempty"`
}

// Active reports whether both upload and download limits are set.
func (b Hysteria2Bandwidth) Active() bool {
	return b.UpMbps > 0 && b.DownMbps > 0
}

// Any reports whether at least one bandwidth direction is set.
func (b Hysteria2Bandwidth) Any() bool {
	return b.UpMbps > 0 || b.DownMbps > 0
}

// Validate checks that upload and download limits are positive integers within
// MaxBandwidthMbps.
func (b Hysteria2Bandwidth) Validate() error {
	if b.UpMbps < 1 || b.UpMbps > MaxBandwidthMbps || b.DownMbps < 1 || b.DownMbps > MaxBandwidthMbps {
		return i18n.Errorf("bandwidth limits must be integers between 1 and %d Mbps", MaxBandwidthMbps)
	}
	return nil
}

// Hysteria2Override persists a machine-local Brutal bandwidth override together
// with the subscription's original bandwidth values so clearing the override
// restores subscription settings immediately.
type Hysteria2Override struct {
	UpMbps               int `json:"up_mbps"`
	DownMbps             int `json:"down_mbps"`
	SubscriptionUpMbps   int `json:"subscription_up_mbps,omitempty"`
	SubscriptionDownMbps int `json:"subscription_down_mbps,omitempty"`
}

// Bandwidth returns the local override bandwidth limits.
func (o Hysteria2Override) Bandwidth() Hysteria2Bandwidth {
	return Hysteria2Bandwidth{UpMbps: o.UpMbps, DownMbps: o.DownMbps}
}

// Subscription returns the subscription's saved baseline bandwidth limits.
func (o Hysteria2Override) Subscription() Hysteria2Bandwidth {
	return Hysteria2Bandwidth{UpMbps: o.SubscriptionUpMbps, DownMbps: o.SubscriptionDownMbps}
}

// Validate checks override bounds and ensures saved subscription baselines are
// non-negative without imposing the local CLI cap on portal values.
func (o Hysteria2Override) Validate() error {
	if err := o.Bandwidth().Validate(); err != nil {
		return err
	}
	if o.SubscriptionUpMbps < 0 || o.SubscriptionDownMbps < 0 {
		return i18n.Errorf("bandwidth limits must be integers between 1 and %d Mbps", MaxBandwidthMbps)
	}
	return nil
}

// LoadHysteria2Override reads a saved local Brutal override. A missing file
// returns active=false without an error.
func LoadHysteria2Override(path string) (Hysteria2Override, bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Hysteria2Override{}, false, nil
		}
		return Hysteria2Override{}, false, err
	}
	var override Hysteria2Override
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&override); err != nil {
		return Hysteria2Override{}, false, i18n.Errorf("invalid hysteria2 bandwidth setting: %w", err)
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return Hysteria2Override{}, false, i18n.New("invalid hysteria2 bandwidth setting: trailing data")
	}
	if err := override.Validate(); err != nil {
		return Hysteria2Override{}, false, err
	}
	return override, true, nil
}

// SaveHysteria2Override validates and writes a local Brutal override atomically
// with mode 0600.
func SaveHysteria2Override(path string, override Hysteria2Override) error {
	if err := override.Validate(); err != nil {
		return err
	}
	data, err := json.MarshalIndent(override, "", "  ")
	if err != nil {
		return err
	}
	return paths.WriteFile(path, append(data, '\n'), 0o600)
}

// LoadHysteria2Bandwidth reads only the local override bandwidth values.
func LoadHysteria2Bandwidth(path string) (Hysteria2Bandwidth, bool, error) {
	override, ok, err := LoadHysteria2Override(path)
	if err != nil || !ok {
		return Hysteria2Bandwidth{}, ok, err
	}
	return override.Bandwidth(), true, nil
}

// SaveHysteria2Bandwidth saves a local override with an empty subscription baseline.
func SaveHysteria2Bandwidth(path string, bw Hysteria2Bandwidth) error {
	return SaveHysteria2Override(path, Hysteria2Override{UpMbps: bw.UpMbps, DownMbps: bw.DownMbps})
}

// targetHysteria2Outbound returns the managed hysteria2 outbound map (preferring
// tag "hysteria2", else the first outbound with type "hysteria2").
func targetHysteria2Outbound(outbounds []any) map[string]any {
	var first map[string]any
	for _, item := range outbounds {
		outbound, ok := item.(map[string]any)
		if !ok || outbound["type"] != "hysteria2" {
			continue
		}
		if outbound["tag"] == "hysteria2" {
			return outbound
		}
		if first == nil {
			first = outbound
		}
	}
	return first
}

// ApplyHysteria2Bandwidth sets up_mbps and down_mbps on the managed hysteria2
// outbound in root when bw is active, and reports whether one was found.
func ApplyHysteria2Bandwidth(root map[string]any, bw Hysteria2Bandwidth) bool {
	outbounds, _ := root["outbounds"].([]any)
	outbound := targetHysteria2Outbound(outbounds)
	if outbound == nil {
		return false
	}
	if bw.Active() {
		outbound["up_mbps"] = bw.UpMbps
		outbound["down_mbps"] = bw.DownMbps
	}
	return true
}

// SetHysteria2Bandwidth writes each positive direction in bw and removes each
// zero direction on the managed hysteria2 outbound in config.
func SetHysteria2Bandwidth(config []byte, bw Hysteria2Bandwidth) ([]byte, bool, error) {
	var root map[string]any
	if err := json.Unmarshal(config, &root); err != nil {
		return nil, false, i18n.Errorf("read the config: %w", err)
	}
	outbounds, _ := root["outbounds"].([]any)
	outbound := targetHysteria2Outbound(outbounds)
	if outbound == nil {
		out, err := json.MarshalIndent(root, "", "  ")
		return out, false, err
	}
	if bw.UpMbps > 0 {
		outbound["up_mbps"] = bw.UpMbps
	} else {
		delete(outbound, "up_mbps")
	}
	if bw.DownMbps > 0 {
		outbound["down_mbps"] = bw.DownMbps
	} else {
		delete(outbound, "down_mbps")
	}
	out, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return nil, false, err
	}
	return out, true, nil
}

// ReadHysteria2Bandwidth returns the effective up_mbps and down_mbps configured
// on the managed hysteria2 outbound in config, and reports whether one exists.
func ReadHysteria2Bandwidth(config []byte) (Hysteria2Bandwidth, bool, error) {
	var root struct {
		Outbounds []struct {
			Type     string `json:"type"`
			Tag      string `json:"tag"`
			UpMbps   int    `json:"up_mbps"`
			DownMbps int    `json:"down_mbps"`
		} `json:"outbounds"`
	}
	if err := json.Unmarshal(config, &root); err != nil {
		return Hysteria2Bandwidth{}, false, i18n.Errorf("read the config: %w", err)
	}
	var first *Hysteria2Bandwidth
	for _, outbound := range root.Outbounds {
		if outbound.Type != "hysteria2" {
			continue
		}
		bw := Hysteria2Bandwidth{UpMbps: outbound.UpMbps, DownMbps: outbound.DownMbps}
		if outbound.Tag == "hysteria2" {
			return bw, true, nil
		}
		if first == nil {
			first = &bw
		}
	}
	if first != nil {
		return *first, true, nil
	}
	return Hysteria2Bandwidth{}, false, nil
}

// Local is what this machine adds to the portal's config.
type Local struct {
	ListenPort int
	// APIPort and APISecret open sing-box's Clash API on loopback, which
	// switches route and protocol. The portal's config leaves it closed.
	APIPort   int
	APISecret string
	// Username and Password, when set, are what the local proxy asks for, so
	// other accounts on a shared machine cannot use it.
	Username string
	Password string
	// Hysteria2, when Active, overrides up_mbps and down_mbps on hysteria2
	// outbounds so this machine uses Hysteria Brutal without altering the
	// shared portal subscription.
	Hysteria2 Hysteria2Bandwidth
}

// Patch returns the portal's config with the local settings applied.
func Patch(config []byte, local Local) ([]byte, error) {
	var root map[string]any
	if err := json.Unmarshal(config, &root); err != nil {
		return nil, i18n.Errorf("read the config: %w", err)
	}
	inbounds, _ := root["inbounds"].([]any)
	patched := false
	for _, item := range inbounds {
		inbound, ok := item.(map[string]any)
		if ok && inbound["tag"] == MixedInboundTag {
			inbound["listen"] = "127.0.0.1"
			inbound["listen_port"] = local.ListenPort
			setUsers(inbound, local)
			patched = true
		}
	}
	if !patched {
		return nil, i18n.New("the config has no mixed inbound")
	}
	experimental, _ := root["experimental"].(map[string]any)
	if experimental == nil {
		return nil, i18n.New("the config has no experimental section")
	}
	api, _ := experimental["clash_api"].(map[string]any)
	if api == nil {
		return nil, i18n.New("the config has no Clash API section")
	}
	api["external_controller"] = net.JoinHostPort("127.0.0.1", strconv.Itoa(local.APIPort))
	api["secret"] = local.APISecret
	if local.Hysteria2.Active() {
		if err := local.Hysteria2.Validate(); err != nil {
			return nil, err
		}
		ApplyHysteria2Bandwidth(root, local.Hysteria2)
	}
	return json.MarshalIndent(root, "", "  ")
}

func setUsers(inbound map[string]any, local Local) {
	if local.Username != "" {
		inbound["users"] = []any{map[string]any{"username": local.Username, "password": local.Password}}
	} else {
		delete(inbound, "users")
	}
}

// ReadLocal returns the local settings a patched config holds.
func ReadLocal(config []byte) (Local, error) {
	var root struct {
		Inbounds []struct {
			Tag        string `json:"tag"`
			ListenPort int    `json:"listen_port"`
			Users      []struct {
				Username string `json:"username"`
				Password string `json:"password"`
			} `json:"users"`
		} `json:"inbounds"`
		Experimental struct {
			ClashAPI struct {
				Controller string `json:"external_controller"`
				Secret     string `json:"secret"`
			} `json:"clash_api"`
		} `json:"experimental"`
	}
	if err := json.Unmarshal(config, &root); err != nil {
		return Local{}, i18n.Errorf("read the config: %w", err)
	}
	var local Local
	for _, inbound := range root.Inbounds {
		switch inbound.Tag {
		case MixedInboundTag:
			local.ListenPort = inbound.ListenPort
			if len(inbound.Users) > 0 {
				local.Username, local.Password = inbound.Users[0].Username, inbound.Users[0].Password
			}
		}
	}
	_, port, err := net.SplitHostPort(root.Experimental.ClashAPI.Controller)
	if err != nil {
		return Local{}, i18n.New("the config has no local API address")
	}
	local.APIPort, _ = strconv.Atoi(port)
	local.APISecret = root.Experimental.ClashAPI.Secret
	return local, nil
}

// FreePort returns a loopback port free for both TCP and UDP, preferring
// preferred when it is free.
func FreePort(preferred int) (int, error) {
	if preferred > 0 && portFree(preferred) {
		return preferred, nil
	}
	for range 100 {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return 0, err
		}
		port := listener.Addr().(*net.TCPAddr).Port
		listener.Close()
		if portFree(port) {
			return port, nil
		}
	}
	return 0, i18n.New("no free loopback port")
}

func portFree(port int) bool {
	address := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	tcp, err := net.Listen("tcp", address)
	if err != nil {
		return false
	}
	defer tcp.Close()
	udp, err := net.ListenPacket("udp", address)
	if err != nil {
		return false
	}
	udp.Close()
	return true
}

// Check runs `sing-box check` on a config with the working directory sing-box
// will run in.
func Check(binary, workDir, configPath string) error {
	var stderr bytes.Buffer
	command := exec.Command(binary, "check", "-D", workDir, "-c", configPath)
	command.Stderr = &stderr
	if err := command.Run(); err != nil {
		detail := strings.TrimSpace(stderr.String())
		if detail == "" {
			detail = err.Error()
		}
		return i18n.Errorf("sing-box rejected the config: %s", detail)
	}
	return nil
}
