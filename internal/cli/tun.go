package cli

import (
	"errors"
	"fmt"
	"os"
	"os/user"
	"strconv"
	"strings"
	"time"

	"github.com/xiaosq2000/sing-box-manager/internal/desktop"
	"github.com/xiaosq2000/sing-box-manager/internal/docker"
	"github.com/xiaosq2000/sing-box-manager/internal/i18n"
	"github.com/xiaosq2000/sing-box-manager/internal/install"
	"github.com/xiaosq2000/sing-box-manager/internal/paths"
	"github.com/xiaosq2000/sing-box-manager/internal/singbox"
	"github.com/xiaosq2000/sing-box-manager/internal/tui"
	"github.com/xiaosq2000/sing-box-manager/internal/tun"
)

// runTunOn checks the host, fetches the additive TUN config, stages the local
// files, and asks root to apply and verify the service in a single sudo call.
func runTunOn(env Env) int {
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
	layout, err := env.Layout()
	if err != nil {
		return fail(env, err)
	}
	link, err := install.ReadLink(layout)
	if err != nil {
		return fail(env, i18n.New("run 'sbc install' before enabling Linux TUN"))
	}
	versionData, err := os.ReadFile(layout.SingBoxVersion())
	if err != nil {
		return fail(env, i18n.New("run 'sbc install' before enabling Linux TUN"))
	}
	version := strings.TrimSpace(string(versionData))
	installer := env.Installer(layout, env.Stdout)
	config, err := installer.FetchTun(link, version)
	if err != nil {
		return fail(env, err)
	}
	apiPort, err := singbox.FreePort(0)
	if err != nil {
		return fail(env, err)
	}
	secret, err := tun.RandomSecret()
	if err != nil {
		return fail(env, err)
	}
	hysteria2, hysteria2OK, err := singbox.LoadHysteria2Bandwidth(layout.Hysteria2File())
	if err != nil {
		return fail(env, err)
	}
	rootPaths := tun.DefaultPaths()
	staged, cleanup, err := tun.Prepare(layout, config, tun.Local{
		APIPort:   apiPort,
		APISecret: secret,
		CachePath: rootPaths.Cache,
		RulesDir:  rootPaths.RulesDir,
		Hysteria2: hysteria2,
	})
	if err != nil {
		return fail(env, err)
	}
	defer cleanup()
	sourceHash, err := tun.InstalledFingerprint(layout, config)
	if err != nil {
		return fail(env, err)
	}

	if err := clearMixedProxy(env, layout); err != nil {
		return fail(env, i18n.Errorf("Linux TUN was not started: %w", err))
	}
	self, err := env.Self()
	if err != nil {
		return fail(env, err)
	}
	account, err := user.Current()
	if err != nil {
		return fail(env, i18n.New("cannot find the current user"))
	}
	_, tunHasHy2, err := singbox.ReadHysteria2Bandwidth(config)
	if err != nil {
		return fail(env, err)
	}
	inboundTag, ipv6Policy := tun.DiagnosticMetadata(config)
	state := tun.State{
		InboundTag: inboundTag,
		IPv6Policy: ipv6Policy,
		APIPort:    apiPort,
		APISecret:  secret,
		Interface:  tun.InterfaceName,
		Since:      time.Now().UTC().Format(time.RFC3339),
		SourceHash: sourceHash,
		Hysteria2:  hysteria2Ptr(hysteria2, hysteria2OK && tunHasHy2),
	}
	stagedState, err := tun.StageState(layout, state)
	if err != nil {
		return fail(env, err)
	}
	defer os.Remove(stagedState)
	args := []string{
		"_tun-apply",
		"--config", staged.Config,
		"--bin-dir", staged.BinDir,
		"--rules", staged.RulesDir,
		"--owner-uid", strconv.Itoa(os.Getuid()),
		"--owner-user", account.Username,
	}
	if err := env.Sudo(self, args); err != nil {
		return fail(env, i18n.Errorf("Linux TUN setup failed: %w; the mixed proxy remains off", err))
	}
	if err := os.Rename(stagedState, tun.StatePath(layout)); err != nil {
		stopErr := env.Sudo(self, []string{"_tun-off"})
		return fail(env, errors.Join(err, stopErr))
	}
	fmt.Fprintf(env.Stdout, i18n.T("Linux TUN is active on %s. Traffic is captured; 'sbc tun off' stops it and leaves the mixed proxy off.\n"), tun.InterfaceName)
	return 0
}

// runTunOff asks root to stop and disable the service. It never starts the
// mixed proxy.
func runTunOff(env Env) int {
	if env.OS != "linux" {
		return fail(env, i18n.New("Linux TUN is available only on native Linux"))
	}
	if env.Sudo == nil {
		return fail(env, i18n.New("sudo is not available in this environment"))
	}
	layout, err := env.Layout()
	if err != nil {
		return fail(env, err)
	}
	self, err := env.Self()
	if err != nil {
		return fail(env, err)
	}
	if err := env.Sudo(self, []string{"_tun-off"}); err != nil {
		return fail(env, i18n.Errorf("Linux TUN removal failed: %w", err))
	}
	if err := tun.RemoveState(layout); err != nil {
		return fail(env, err)
	}
	fmt.Fprintln(env.Stdout, i18n.T("Linux TUN is off. The mixed proxy is not started; run 'sbc on' to use it."))
	return 0
}

func tunPaths(env Env) tun.Paths {
	if env.TunPaths != nil {
		return env.TunPaths()
	}
	return tun.DefaultPaths()
}

// runTunApply is the root-side hidden command.
func runTunApply(env Env, config, binDir, rules string, ownerUID int, ownerUser string, selection tun.Selection, transaction string) int {
	paths := tunPaths(env)
	if err := tun.Apply(tun.Options{
		Paths:     paths,
		Config:    config,
		BinDir:    binDir,
		RulesDir:  rules,
		OwnerUID:  ownerUID,
		OwnerUser: ownerUser,
		Selection: selection,
	}); err != nil {
		return fail(env, err)
	}
	if transaction == "" {
		_ = tun.CleanRetiredControl(paths)
	}
	fmt.Fprintln(env.Stdout, i18n.T("Linux TUN service verified."))
	return 0
}

// runTunCommit is a hidden transition shim called by older sbc versions
// finishing a cross-version TUN upgrade.
func runTunCommit(env Env) int {
	if err := tun.Commit(tun.StopOptions{Paths: tunPaths(env)}); err != nil {
		return fail(env, err)
	}
	return 0
}

// runTunOffRoot is the root-side hidden stop command.
func runTunOffRoot(env Env) int {
	if err := tun.Stop(tun.StopOptions{Paths: tunPaths(env)}); err != nil {
		return fail(env, err)
	}
	return 0
}

// clearMixedProxy stops the mixed service and removes the proxy settings sbc owns.
func clearMixedProxy(env Env, layout paths.Layout) error {
	warnMixedMigration(env, layout)
	local, localErr := readLocal(layout)
	if env.Desktop != nil {
		if desk, deskErr := env.Desktop(); deskErr == nil {
			port := -1
			if localErr == nil {
				port = local.ListenPort
			}
			state, err := desk.State(port)
			if err != nil {
				return err
			}
			switch state {
			case desktop.On:
				if err := desk.Off(); err != nil {
					return err
				}
				fmt.Fprintf(env.Stdout, i18n.T("The desktop proxy (%s) is off.\n"), tui.SafeText(desk.Name()))
			case desktop.Other:
				warnDesktopUnderTun(env, desk.Name())
			}
		}
	}
	if manager, err := env.Service(layout.SBC()); err == nil && manager.Active() {
		if err := manager.Stop(); err != nil {
			return i18n.Errorf("stop the mixed service: %w", err)
		}
	}
	if err := os.Remove(layout.EnvFile()); err != nil && !os.IsNotExist(err) {
		return err
	}
	if localErr != nil {
		return nil
	}
	daemon, err := env.Docker()
	if err != nil {
		return nil
	}
	state, err := daemon.State(local.ListenPort)
	if err != nil {
		return nil
	}
	if state == docker.On || state == docker.Stale {
		if err := daemon.Off(); err != nil {
			return i18n.Errorf("clear the Docker daemon proxy: %w", err)
		}
	}
	return nil
}
