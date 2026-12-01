// Package tun manages the root-owned Linux TUN service and the files it
// needs. The user command checks the host, stages a config and asks root to
// apply it; this package does the root-side work and the local state.
package tun

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/xiaosq2000/sing-box-manager/internal/i18n"
	"github.com/xiaosq2000/sing-box-manager/internal/install"
	"github.com/xiaosq2000/sing-box-manager/internal/paths"
	"github.com/xiaosq2000/sing-box-manager/internal/singbox"
)

const (
	// InterfaceName is the TUN interface sing-box creates.
	InterfaceName = "sbc-tun0"
	// ServiceName is the root systemd unit.
	ServiceName = "sbc-tun.service"
	// ServiceUser is the unprivileged account that runs sing-box.
	ServiceUser = "sbc-tun"
	// ServiceGroup is the group that reads the root config and rule files.
	ServiceGroup = "sbc-tun"
	// ActivePath exists while the TUN service owns packet capture.
	ActivePath = "/run/sbc-tun/active"
)

// Paths names the root-owned files the service uses. Tests replace them with a
// temporary tree.
type Paths struct {
	BinaryDir string
	Binary    string
	ConfigDir string
	Config    string
	Cache     string
	RulesDir  string
	StateDir  string
	Owner     string
	Unit      string
	Active    string
	Lock      string
}

// DefaultPaths returns the paths for the root-owned Linux TUN service.
func DefaultPaths() Paths {
	state := "/var/lib/sbc-tun"
	config := "/etc/sbc/tun"
	control := "/etc/sbc/tun-control"
	binary := "/usr/local/lib/sbc-tun"
	return Paths{
		BinaryDir: binary,
		Binary:    filepath.Join(binary, "sing-box"),
		ConfigDir: config,
		Config:    filepath.Join(config, "config.json"),
		Cache:     filepath.Join(state, "cache.db"),
		RulesDir:  filepath.Join(config, "rules"),
		StateDir:  state,
		Owner:     filepath.Join(control, "owner"),
		Unit:      filepath.Join("/etc/systemd/system", ServiceName),
		Active:    ActivePath,
		Lock:      filepath.Join(control, "lock"),
	}
}

// Host is the part of the machine the environment check reads. Tests replace
// it so refusal cases do not depend on the test host.
type Host struct {
	GOOS     string
	Euid     int
	Getenv   func(string) string
	Stat     func(string) (os.FileInfo, error)
	ReadFile func(string) ([]byte, error)
	LookPath func(string) (string, error)
	Shared   func() bool
}

// SystemHost reads the real machine.
func SystemHost() Host {
	return Host{
		GOOS:     runtime.GOOS,
		Euid:     os.Geteuid(),
		Getenv:   os.Getenv,
		Stat:     os.Stat,
		ReadFile: os.ReadFile,
		LookPath: sbinLookPath,
		Shared:   func() bool { return install.SharedHost("linux") },
	}
}

// Check refuses a host where root-owned TUN capture is unsafe or impossible.
func Check(host Host) error {
	if host.GOOS != "linux" {
		return i18n.New("Linux TUN is available only on native Linux")
	}
	if host.Euid != 0 {
		if _, err := host.LookPath("sudo"); err != nil {
			return i18n.New("sudo is required to install the Linux TUN service")
		}
	} else {
		return i18n.New("run 'sbc tun on' as your user; sbc asks for sudo itself")
	}
	for _, name := range []string{"SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY"} {
		if host.Getenv != nil && host.Getenv(name) != "" {
			return i18n.New("Linux TUN cannot be configured from a remote SSH session; run it at the machine's own console")
		}
	}
	kernel := strings.ToLower(read(host, "/proc/sys/kernel/osrelease") + " " + read(host, "/proc/version"))
	if strings.Contains(kernel, "microsoft") || strings.Contains(kernel, "wsl") {
		return i18n.New("Linux TUN is refused under WSL2; use the Windows client or a native Linux machine")
	}
	if container := strings.TrimSpace(read(host, "/run/systemd/container")); container != "" {
		return i18n.New("Linux TUN is refused inside a container")
	}
	if exists(host, "/.dockerenv") {
		return i18n.New("Linux TUN is refused inside a container")
	}
	cgroup := strings.ToLower(read(host, "/proc/1/cgroup"))
	for _, marker := range []string{"docker", "containerd", "kubepods", "libpod", "podman", "lxc"} {
		if strings.Contains(cgroup, marker) {
			return i18n.New("Linux TUN is refused inside a container")
		}
	}
	if !exists(host, "/run/systemd/system") {
		return i18n.New("Linux TUN needs a running systemd system manager")
	}
	if !exists(host, "/dev/net/tun") {
		return i18n.New("Linux TUN needs /dev/net/tun")
	}
	for _, name := range []string{"ip", "useradd", "systemctl"} {
		if _, err := host.LookPath(name); err != nil {
			return i18n.Errorf("Linux TUN needs %s, which was not found", name)
		}
	}
	if host.Shared != nil && host.Shared() {
		return i18n.New("Linux TUN needs a single-user machine; this host has other login accounts")
	}
	return nil
}

func read(host Host, name string) string {
	if host.ReadFile == nil {
		return ""
	}
	data, _ := host.ReadFile(name)
	return string(data)
}

func exists(host Host, name string) bool {
	if host.Stat == nil {
		return false
	}
	_, err := host.Stat(name)
	return err == nil
}

// sbinLookPath finds an administrative tool even when /usr/sbin is not on PATH.
func sbinLookPath(name string) (string, error) {
	if path, err := exec.LookPath(name); err == nil {
		return path, nil
	}
	for _, dir := range []string{"/usr/sbin", "/sbin", "/usr/bin", "/bin"} {
		candidate := filepath.Join(dir, name)
		info, err := os.Stat(candidate)
		if err == nil && !info.IsDir() && info.Mode()&0o111 != 0 {
			return candidate, nil
		}
	}
	return "", exec.ErrNotFound
}

// Active reports whether the Linux TUN service is active.
func Active() bool {
	if runtime.GOOS != "linux" {
		return false
	}
	if ActiveAt(DefaultPaths().Active) {
		return true
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, "systemctl", "is-active", "--quiet", ServiceName).Run() == nil
}

// ActiveAt reports whether the marker path exists.
func ActiveAt(path string) bool {
	_, err := os.Lstat(path)
	return !os.IsNotExist(err)
}

// State is the owner's copy of the TUN API address. It is a credential and
// must be mode 0600.
type State struct {
	APIPort    int                         `json:"api_port"`
	APISecret  string                      `json:"api_secret"`
	Interface  string                      `json:"interface"`
	Since      string                      `json:"since,omitempty"`
	InboundTag string                      `json:"inbound_tag,omitempty"`
	IPv6Policy string                      `json:"ipv6_policy,omitempty"`
	SourceHash string                      `json:"source_hash,omitempty"`
	Hysteria2  *singbox.Hysteria2Bandwidth `json:"hysteria2,omitempty"`
}

// StatePath is the owner's local TUN state.
func StatePath(layout paths.Layout) string {
	return layout.TunState()
}

// WriteState writes the owner's TUN state with mode 0600.
func WriteState(layout paths.Layout, state State) error {
	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	return paths.WriteFile(StatePath(layout), append(data, '\n'), 0o600)
}

// StageState writes the owner's TUN state to a sibling staging file (mode 0600)
// so callers verify disk writability before switching the root TUN service and
// then commit atomically with os.Rename.
func StageState(layout paths.Layout, state State) (string, error) {
	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return "", err
	}
	staged := StatePath(layout) + ".next"
	if err := paths.WriteFile(staged, append(data, '\n'), 0o600); err != nil {
		return "", err
	}
	return staged, nil
}

// ReadState reads the owner's TUN state.
func ReadState(layout paths.Layout) (State, error) {
	data, err := os.ReadFile(StatePath(layout))
	if err != nil {
		return State{}, err
	}
	var state State
	if err := json.Unmarshal(data, &state); err != nil {
		return State{}, i18n.Errorf("read the TUN state: %w", err)
	}
	return state, nil
}

// RemoveState removes the owner's TUN state. A missing file is not an error.
func RemoveState(layout paths.Layout) error {
	err := os.Remove(StatePath(layout))
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

// Owner records which user owns the single TUN installation on a machine.
type Owner struct {
	UID  int    `json:"uid"`
	User string `json:"user"`
}

// ReadOwner reads the root owner manifest.
func ReadOwner(path string) (Owner, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Owner{}, err
	}
	var owner Owner
	if err := json.Unmarshal(data, &owner); err != nil {
		return Owner{}, i18n.Errorf("read the TUN owner manifest: %w", err)
	}
	if owner.UID <= 0 {
		return Owner{}, i18n.New("the TUN owner manifest has no user")
	}
	return owner, nil
}

// WriteOwner writes the root owner manifest atomically, refusing symlinks or
// non-regular targets. The caller sets its ownership.
func WriteOwner(path string, owner Owner) error {
	if info, err := os.Lstat(path); err == nil && !info.Mode().IsRegular() {
		return i18n.New("the TUN owner manifest is not a regular file")
	} else if err != nil && !os.IsNotExist(err) {
		return err
	}
	data, err := json.Marshal(owner)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err := tmp.Write(append(data, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o640); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}

// CleanRetiredControl removes control files left by older transactional sbc
// versions under the root TUN control directory.
func CleanRetiredControl(p Paths) error {
	if p.Lock == "" {
		p = DefaultPaths()
	}
	dir := filepath.Dir(p.Lock)
	for _, name := range []string{"transaction.json", "recover-sbc", "blocked"} {
		if err := removeIfPresent(filepath.Join(dir, name)); err != nil {
			return err
		}
	}
	return nil
}

// RandomSecret returns a 16-byte hex secret.
func RandomSecret() (string, error) {
	data := make([]byte, 16)
	if _, err := rand.Read(data); err != nil {
		return "", err
	}
	return hex.EncodeToString(data), nil
}

// ParseUID converts a numeric user ID from os/user.
func ParseUID(text string) (int, error) {
	uid, err := strconv.Atoi(text)
	if err != nil || uid <= 0 {
		return 0, i18n.Errorf("invalid user ID %q", text)
	}
	return uid, nil
}
