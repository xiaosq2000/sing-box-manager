package cli

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"slices"

	"github.com/xiaosq2000/sing-box-manager/internal/api"
	"github.com/xiaosq2000/sing-box-manager/internal/i18n"
	"github.com/xiaosq2000/sing-box-manager/internal/install"
	"github.com/xiaosq2000/sing-box-manager/internal/paths"
	"github.com/xiaosq2000/sing-box-manager/internal/singbox"
	"github.com/xiaosq2000/sing-box-manager/internal/tui"
	"github.com/xiaosq2000/sing-box-manager/internal/tun"
)

func hysteria2Ptr(bw singbox.Hysteria2Bandwidth, ok bool) *singbox.Hysteria2Bandwidth {
	if !ok || !bw.Active() {
		return nil
	}
	copyBW := bw
	return &copyBW
}

func tunBrutalPending(applied *singbox.Hysteria2Bandwidth, saved singbox.Hysteria2Bandwidth, savedOK bool) bool {
	if !savedOK || !saved.Active() {
		return applied != nil && applied.Active()
	}
	return applied == nil || *applied != saved
}

// tunHasHysteria2 queries the active TUN selector to determine whether the
// running TUN profile contains a hysteria2 outbound. When the API cannot be
// reached, known is false so callers do not falsely assume absence.
func tunHasHysteria2(layout paths.Layout) (has bool, known bool) {
	client, err := activeTunAPI(layout)
	if err != nil {
		return false, false
	}
	_, options, err := client.Selected(api.ProxySelector)
	if err != nil {
		return false, false
	}
	return slices.Contains(options, "hysteria2"), true
}

func printMixedBrutalStatus(env Env, layout paths.Layout) {
	bw, ok, err := singbox.LoadHysteria2Bandwidth(layout.Hysteria2File())
	if err != nil || !ok {
		return
	}
	data, err := os.ReadFile(layout.ConfigFile())
	if err != nil {
		return
	}
	_, found, err := singbox.ReadHysteria2Bandwidth(data)
	if err != nil || !found {
		return
	}
	printStatusLine(env, fmt.Sprintf(i18n.T("brutal:   %d Mbps up, %d Mbps down (local)\n"), bw.UpMbps, bw.DownMbps))
}

func printTunBrutalStatus(env Env, layout paths.Layout) {
	if hasHy2, known := tunHasHysteria2(layout); known && !hasHy2 {
		return
	}
	saved, savedOK, err := singbox.LoadHysteria2Bandwidth(layout.Hysteria2File())
	if err != nil {
		return
	}
	state, stateErr := tun.ReadState(layout)
	var applied *singbox.Hysteria2Bandwidth
	if stateErr == nil {
		applied = state.Hysteria2
	}
	switch {
	case savedOK && stateErr == nil && !tunBrutalPending(applied, saved, true):
		printStatusLine(env, fmt.Sprintf(i18n.T("brutal:   %d Mbps up, %d Mbps down (local)\n"), saved.UpMbps, saved.DownMbps))
	case savedOK:
		printStatusLine(env, fmt.Sprintf(i18n.T("brutal:   %d Mbps up, %d Mbps down (local, pending 'sbc refresh')\n"), saved.UpMbps, saved.DownMbps))
	case applied != nil && applied.Active():
		printStatusLine(env, fmt.Sprintf(i18n.T("brutal:   %d Mbps up, %d Mbps down (removal pending 'sbc refresh')\n"), applied.UpMbps, applied.DownMbps))
	}
}

func snapshotFile(path string) ([]byte, bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, false, nil
		}
		return nil, false, err
	}
	return data, true, nil
}

func restoreFile(path string, data []byte, existed bool) error {
	if !existed {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	return paths.WriteFile(path, data, 0o600)
}

func runBrutal(env Env, off bool, upMbps, downMbps int) int {
	layout, err := env.Layout()
	if err != nil {
		return fail(env, err)
	}
	if !off && upMbps == 0 && downMbps == 0 {
		return runBrutalShow(env, layout)
	}
	if off {
		return runBrutalOff(env, layout)
	}
	return runBrutalSet(env, layout, singbox.Hysteria2Bandwidth{UpMbps: upMbps, DownMbps: downMbps})
}

func runBrutalShow(env Env, layout paths.Layout) int {
	override, overrideActive, err := singbox.LoadHysteria2Override(layout.Hysteria2File())
	if err != nil {
		return fail(env, err)
	}
	if tunActive(env) {
		if hasHy2, known := tunHasHysteria2(layout); known && !hasHy2 {
			printKVLine(env, i18n.T("Hysteria2: not configured\n"))
			return 0
		}
		state, stateErr := tun.ReadState(layout)
		var applied *singbox.Hysteria2Bandwidth
		if stateErr == nil {
			applied = state.Hysteria2
		}
		switch {
		case overrideActive && stateErr == nil && !tunBrutalPending(applied, override.Bandwidth(), true):
			printKVLine(env, fmt.Sprintf(i18n.T("Hysteria2: Brutal (%d Mbps up, %d Mbps down, local override)\n"), override.UpMbps, override.DownMbps))
		case overrideActive:
			printKVLine(env, fmt.Sprintf(i18n.T("Hysteria2: Brutal (%d Mbps up, %d Mbps down, local override pending 'sbc refresh')\n"), override.UpMbps, override.DownMbps))
		case applied != nil && applied.Active():
			printKVLine(env, fmt.Sprintf(i18n.T("Hysteria2: Brutal (%d Mbps up, %d Mbps down, removal pending 'sbc refresh')\n"), applied.UpMbps, applied.DownMbps))
		default:
			printKVLine(env, i18n.T("Hysteria2: default (no local override)\n"))
		}
		return 0
	}
	data, err := os.ReadFile(layout.ConfigFile())
	if err != nil {
		return fail(env, i18n.New("sbc is not installed; run 'sbc install'"))
	}
	effective, found, err := singbox.ReadHysteria2Bandwidth(data)
	if err != nil {
		return fail(env, err)
	}
	switch {
	case !found:
		printKVLine(env, i18n.T("Hysteria2: not configured\n"))
	case overrideActive:
		printKVLine(env, fmt.Sprintf(i18n.T("Hysteria2: Brutal (%d Mbps up, %d Mbps down, local override)\n"), override.UpMbps, override.DownMbps))
	case effective.UpMbps > 0 && effective.DownMbps > 0:
		printKVLine(env, fmt.Sprintf(i18n.T("Hysteria2: Brutal (%d Mbps up, %d Mbps down, from subscription)\n"), effective.UpMbps, effective.DownMbps))
	case effective.UpMbps > 0:
		printKVLine(env, fmt.Sprintf(i18n.T("Hysteria2: Brutal (%d Mbps up, from subscription)\n"), effective.UpMbps))
	case effective.DownMbps > 0:
		printKVLine(env, fmt.Sprintf(i18n.T("Hysteria2: Brutal (%d Mbps down, from subscription)\n"), effective.DownMbps))
	default:
		printKVLine(env, i18n.T("Hysteria2: BBR (default)\n"))
	}
	return 0
}

func runBrutalSet(env Env, layout paths.Layout, bw singbox.Hysteria2Bandwidth) int {
	if err := bw.Validate(); err != nil {
		return fail(env, err)
	}
	existing, existingOK, err := singbox.LoadHysteria2Override(layout.Hysteria2File())
	if err != nil {
		return fail(env, err)
	}
	prevData, prevExists, err := snapshotFile(layout.Hysteria2File())
	if err != nil {
		return fail(env, err)
	}
	if tunActive(env) {
		hasHy2, known := tunHasHysteria2(layout)
		if known && !hasHy2 {
			return fail(env, i18n.New("the config has no hysteria2 outbound"))
		}
		override := singbox.Hysteria2Override{
			UpMbps:               bw.UpMbps,
			DownMbps:             bw.DownMbps,
			SubscriptionUpMbps:   existing.SubscriptionUpMbps,
			SubscriptionDownMbps: existing.SubscriptionDownMbps,
		}
		var current, patched []byte
		reconcileMixed := false
		if data, readErr := os.ReadFile(layout.ConfigFile()); readErr == nil {
			subBW, found, bwErr := singbox.ReadHysteria2Bandwidth(data)
			if bwErr != nil {
				return fail(env, bwErr)
			}
			if !found && !known {
				return fail(env, i18n.New("the config has no hysteria2 outbound"))
			}
			if found {
				if !existingOK {
					override.SubscriptionUpMbps = subBW.UpMbps
					override.SubscriptionDownMbps = subBW.DownMbps
				}
				local, localErr := singbox.ReadLocal(data)
				if localErr != nil {
					return fail(env, localErr)
				}
				local.Hysteria2 = bw
				patched, err = singbox.Patch(data, local)
				if err != nil {
					return fail(env, err)
				}
				current = data
				reconcileMixed = !bytes.Equal(patched, current)
			}
		} else if !os.IsNotExist(readErr) {
			return fail(env, readErr)
		}
		if err := singbox.SaveHysteria2Override(layout.Hysteria2File(), override); err != nil {
			return fail(env, err)
		}
		if reconcileMixed {
			if err := install.ApplyConfig(layout, current, patched, nil, nil); err != nil {
				_ = restoreFile(layout.Hysteria2File(), prevData, prevExists)
				return fail(env, err)
			}
		}
		_ = os.Remove(layout.ETag())
		state, stateErr := tun.ReadState(layout)
		if stateErr == nil && !tunBrutalPending(state.Hysteria2, bw, true) {
			fmt.Fprintf(env.Stdout, i18n.T("Hysteria2 Brutal enabled locally (%d Mbps up, %d Mbps down).\n"), bw.UpMbps, bw.DownMbps)
			return 0
		}
		fmt.Fprintf(env.Stdout, i18n.T("Saved local Hysteria2 Brutal override (%d Mbps up, %d Mbps down). Linux TUN is active; run 'sbc refresh' to apply it.\n"), bw.UpMbps, bw.DownMbps)
		return 0
	}

	current, err := os.ReadFile(layout.ConfigFile())
	if err != nil {
		return fail(env, i18n.New("sbc is not installed; run 'sbc install'"))
	}
	subBW, found, err := singbox.ReadHysteria2Bandwidth(current)
	if err != nil {
		return fail(env, err)
	}
	if !found {
		return fail(env, i18n.New("the config has no hysteria2 outbound"))
	}
	override := singbox.Hysteria2Override{
		UpMbps:               bw.UpMbps,
		DownMbps:             bw.DownMbps,
		SubscriptionUpMbps:   existing.SubscriptionUpMbps,
		SubscriptionDownMbps: existing.SubscriptionDownMbps,
	}
	if !existingOK {
		override.SubscriptionUpMbps = subBW.UpMbps
		override.SubscriptionDownMbps = subBW.DownMbps
	}
	local, err := singbox.ReadLocal(current)
	if err != nil {
		return fail(env, err)
	}
	local.Hysteria2 = bw
	patched, err := singbox.Patch(current, local)
	if err != nil {
		return fail(env, err)
	}
	manager, err := env.Service(layout.SBC())
	if err != nil {
		return fail(env, err)
	}
	if err := singbox.SaveHysteria2Override(layout.Hysteria2File(), override); err != nil {
		return fail(env, err)
	}
	if !bytes.Equal(patched, current) {
		var restart func() error
		if manager.Active() {
			restart = func() error { return startManaged(env, layout, manager, true) }
		}
		if err := install.ApplyConfig(layout, current, patched, restart, nil); err != nil {
			restoreErr := restoreFile(layout.Hysteria2File(), prevData, prevExists)
			if errors.Is(err, install.ErrConfigRollback) {
				err = i18n.New("sing-box did not start with the change, so the previous config is back")
			}
			return fail(env, errors.Join(err, restoreErr))
		}
		if !manager.Active() {
			fmt.Fprintf(env.Stdout, i18n.T("Saved local Hysteria2 Brutal override (%d Mbps up, %d Mbps down). The service is not running; start it or restart 'sbc run' to apply.\n"), bw.UpMbps, bw.DownMbps)
			return 0
		}
	}
	fmt.Fprintf(env.Stdout, i18n.T("Hysteria2 Brutal enabled locally (%d Mbps up, %d Mbps down).\n"), bw.UpMbps, bw.DownMbps)
	if manager.Active() {
		if client, _, apiErr := localAPI(layout); apiErr == nil {
			if activeProtocol, _, selErr := client.Selected(api.ProxySelector); selErr == nil && activeProtocol != "" && activeProtocol != "hysteria2" {
				fmt.Fprintf(env.Stdout, i18n.T("Active protocol is %s; run 'sbc protocol hysteria2' to use Brutal.\n"), tui.SafeText(activeProtocol))
			}
		}
	}
	return 0
}

func runBrutalOff(env Env, layout paths.Layout) int {
	existing, existingOK, err := singbox.LoadHysteria2Override(layout.Hysteria2File())
	if err != nil {
		return fail(env, err)
	}
	if !existingOK {
		fmt.Fprintln(env.Stdout, i18n.T("No local Hysteria2 Brutal override is set."))
		return 0
	}
	prevData, prevExists, err := snapshotFile(layout.Hysteria2File())
	if err != nil {
		return fail(env, err)
	}
	if tunActive(env) {
		var current, restored []byte
		reconcileMixed := false
		if data, readErr := os.ReadFile(layout.ConfigFile()); readErr == nil {
			var found bool
			restored, found, err = singbox.SetHysteria2Bandwidth(data, existing.Subscription())
			if err != nil {
				return fail(env, err)
			}
			if found && !bytes.Equal(restored, data) {
				current = data
				reconcileMixed = true
			}
		} else if !os.IsNotExist(readErr) {
			return fail(env, readErr)
		}
		if err := os.Remove(layout.Hysteria2File()); err != nil && !os.IsNotExist(err) {
			return fail(env, err)
		}
		if reconcileMixed {
			if err := install.ApplyConfig(layout, current, restored, nil, nil); err != nil {
				_ = restoreFile(layout.Hysteria2File(), prevData, prevExists)
				return fail(env, err)
			}
		}
		_ = os.Remove(layout.ETag())
		state, stateErr := tun.ReadState(layout)
		if stateErr == nil && !tunBrutalPending(state.Hysteria2, singbox.Hysteria2Bandwidth{}, false) {
			fmt.Fprintln(env.Stdout, i18n.T("Local Hysteria2 Brutal override removed."))
			return 0
		}
		fmt.Fprintln(env.Stdout, i18n.T("Removed local Hysteria2 Brutal override. Linux TUN is active; run 'sbc refresh' to apply it."))
		return 0
	}

	current, err := os.ReadFile(layout.ConfigFile())
	if err != nil {
		if os.IsNotExist(err) {
			if rmErr := os.Remove(layout.Hysteria2File()); rmErr != nil && !os.IsNotExist(rmErr) {
				return fail(env, rmErr)
			}
			_ = os.Remove(layout.ETag())
			fmt.Fprintln(env.Stdout, i18n.T("Local Hysteria2 Brutal override removed."))
			return 0
		}
		return fail(env, err)
	}
	restored, found, err := singbox.SetHysteria2Bandwidth(current, existing.Subscription())
	if err != nil {
		return fail(env, err)
	}
	if !found {
		if err := os.Remove(layout.Hysteria2File()); err != nil && !os.IsNotExist(err) {
			return fail(env, err)
		}
		_ = os.Remove(layout.ETag())
		fmt.Fprintln(env.Stdout, i18n.T("Local Hysteria2 Brutal override removed."))
		return 0
	}
	manager, err := env.Service(layout.SBC())
	if err != nil {
		return fail(env, err)
	}
	if err := os.Remove(layout.Hysteria2File()); err != nil && !os.IsNotExist(err) {
		return fail(env, err)
	}
	if !bytes.Equal(restored, current) {
		var restart func() error
		if manager.Active() {
			restart = func() error { return startManaged(env, layout, manager, true) }
		}
		if err := install.ApplyConfig(layout, current, restored, restart, nil); err != nil {
			restoreErr := restoreFile(layout.Hysteria2File(), prevData, prevExists)
			if errors.Is(err, install.ErrConfigRollback) {
				err = i18n.New("sing-box did not start with the change, so the previous config is back")
			}
			return fail(env, errors.Join(err, restoreErr))
		}
		_ = os.Remove(layout.ETag())
		if !manager.Active() {
			fmt.Fprintln(env.Stdout, i18n.T("Removed local Hysteria2 Brutal override. The service is not running; start it or restart 'sbc run' to apply."))
			return 0
		}
	} else {
		_ = os.Remove(layout.ETag())
	}
	fmt.Fprintln(env.Stdout, i18n.T("Local Hysteria2 Brutal override removed."))
	return 0
}
