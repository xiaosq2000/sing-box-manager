package cli

import (
	"fmt"
	"os"
	"os/user"
	"strconv"
	"strings"
	"time"

	"github.com/xiaosq2000/sing-box-manager/internal/api"
	"github.com/xiaosq2000/sing-box-manager/internal/i18n"
	"github.com/xiaosq2000/sing-box-manager/internal/install"
	"github.com/xiaosq2000/sing-box-manager/internal/paths"
	"github.com/xiaosq2000/sing-box-manager/internal/singbox"
	"github.com/xiaosq2000/sing-box-manager/internal/tun"
)

func tunActive(env Env) bool {
	if env.TunActive != nil {
		return env.TunActive()
	}
	return tun.Active()
}

func runTunMaintenance(env Env, layout paths.Layout, action string, background bool) int {
	installer := env.Installer(layout, env.Stdout)
	if background {
		return checkTunMaintenance(env, layout, installer)
	}
	host := tun.SystemHost()
	if env.TunHost != nil {
		host = env.TunHost()
	}
	if err := tun.Check(host); err != nil {
		return fail(env, err)
	}
	if env.Sudo == nil {
		return fail(env, i18n.New("sudo is not available in this environment"))
	}
	client, err := activeTunAPI(layout)
	if err != nil {
		return fail(env, err)
	}
	mode, _, err := client.Modes()
	if err != nil {
		return fail(env, err)
	}
	protocol, _, err := client.Selected(api.ProxySelector)
	if err != nil {
		return fail(env, err)
	}
	selection := tun.Selection{Mode: mode, Protocol: protocol}
	link, err := install.ReadLink(layout)
	if err != nil {
		return fail(env, err)
	}
	cand, err := installer.StageCandidate(link, installedSBCVersion(layout, env.Version), action == "upgrade", true)
	if err != nil {
		return fail(env, err)
	}
	defer cand.Close()
	if len(cand.Envelope.ConfigTun) == 0 || string(cand.Envelope.ConfigTun) == "null" {
		return fail(env, i18n.New("the portal does not provide a Linux TUN config; update the portal"))
	}
	sourceHash, err := tun.InstalledFingerprint(cand.Layout, cand.Envelope.ConfigTun)
	if err != nil {
		return fail(env, err)
	}
	if err := cand.Preflight(); err != nil {
		return fail(env, err)
	}
	var port int
	var secret string
	if currentState, stateErr := tun.ReadState(layout); stateErr == nil && currentState.APIPort > 0 && currentState.APISecret != "" {
		port, secret = currentState.APIPort, currentState.APISecret
	} else {
		port, err = singbox.FreePort(0)
		if err != nil {
			return fail(env, err)
		}
		secret, err = tun.RandomSecret()
		if err != nil {
			return fail(env, err)
		}
	}
	cacheNonce, err := tun.RandomSecret()
	if err != nil {
		return fail(env, err)
	}
	hysteria2, hysteria2OK, err := singbox.LoadHysteria2Bandwidth(layout.Hysteria2File())
	if err != nil {
		return fail(env, err)
	}
	root := tunPaths(env)
	staged, cleanup, err := tun.Prepare(cand.Layout, cand.Envelope.ConfigTun, tun.Local{
		APIPort:   port,
		APISecret: secret,
		CachePath: root.Cache,
		RulesDir:  root.RulesDir,
		Selection: selection,
		CacheID:   "sbc-tun-" + cacheNonce,
		Hysteria2: hysteria2,
	})
	if err != nil {
		return fail(env, err)
	}
	defer cleanup()
	account, err := user.Current()
	if err != nil {
		return fail(env, i18n.New("cannot find the current user"))
	}
	controller, err := env.Self()
	if err != nil {
		return fail(env, err)
	}
	if cand.Upgraded.SBC != "" {
		controller = cand.Layout.SBC()
	}
	_, tunHasHy2, err := singbox.ReadHysteria2Bandwidth(cand.Envelope.ConfigTun)
	if err != nil {
		return fail(env, err)
	}
	inboundTag, ipv6Policy := tun.DiagnosticMetadata(cand.Envelope.ConfigTun)
	stagedState, err := tun.StageState(layout, tun.State{
		APIPort:    port,
		APISecret:  secret,
		Interface:  tun.InterfaceName,
		InboundTag: inboundTag,
		IPv6Policy: ipv6Policy,
		Since:      time.Now().UTC().Format(time.RFC3339),
		SourceHash: sourceHash,
		Hysteria2:  hysteria2Ptr(hysteria2, hysteria2OK && tunHasHy2),
	})
	if err != nil {
		return fail(env, err)
	}
	committedState := false
	defer func() {
		if !committedState {
			_ = os.Remove(stagedState)
		}
	}()
	args := []string{
		"_tun-apply",
		"--config", staged.Config,
		"--bin-dir", staged.BinDir,
		"--rules", staged.RulesDir,
		"--owner-uid", strconv.Itoa(os.Getuid()),
		"--owner-user", account.Username,
		"--route", mode,
		"--protocol", protocol,
	}
	if err := env.Sudo(controller, args); err != nil {
		return fail(env, err)
	}
	if err := os.Rename(stagedState, tun.StatePath(layout)); err != nil {
		return fail(env, err)
	}
	committedState = true
	if err := cand.Apply(layout, nil, nil); err != nil {
		return fail(env, err)
	}
	if err := saveTunUpdateHint(layout, cand.Pending.Any()); err != nil {
		fmt.Fprintln(env.Stderr, i18n.Errorf("The TUN update committed, but its update hint could not be saved: %w", err))
	}
	fmt.Fprintln(env.Stdout, i18n.T("Linux TUN maintenance committed. The mixed proxy remains off."))
	return 0
}

// checkTunMaintenance performs no root operation and changes no runtime files.
func checkTunMaintenance(env Env, layout paths.Layout, installer *install.Installer) int {
	state, err := tun.ReadState(layout)
	if err != nil {
		return fail(env, err)
	}
	link, err := install.ReadLink(layout)
	if err != nil {
		return fail(env, err)
	}
	available, manifest, err := installer.CheckUpgrade(link, installedSBCVersion(layout, env.Version))
	if err != nil {
		return fail(env, err)
	}
	version, err := os.ReadFile(layout.SingBoxVersion())
	if err != nil {
		return fail(env, err)
	}
	config, err := installer.FetchTun(link, strings.TrimSpace(string(version)))
	if err != nil {
		return fail(env, err)
	}
	fingerprint, err := tun.SourceFingerprint(config, func(name string) (string, error) {
		file, ok := manifest.Lookup("rules/" + name)
		if !ok {
			return "", i18n.Errorf("the signed release has no TUN rule snapshot %q", name)
		}
		return file.SHA256, nil
	})
	if err != nil {
		return fail(env, err)
	}
	if err = saveTunUpdateHint(layout, available.Any() || fingerprint != state.SourceHash); err != nil {
		return fail(env, err)
	}
	return 0
}

func saveTunUpdateHint(layout paths.Layout, pending bool) error {
	if pending {
		return paths.WriteFile(layout.TunUpdateHint(), []byte("Run 'sbc refresh' or 'sbc upgrade' to update the active TUN.\n"), 0o600)
	}
	err := os.Remove(layout.TunUpdateHint())
	if os.IsNotExist(err) {
		return nil
	}
	return err
}
