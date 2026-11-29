package tun

import (
	"time"

	"github.com/xiaosq2000/sing-box-manager/internal/api"
	"github.com/xiaosq2000/sing-box-manager/internal/i18n"
)

// Verify checks that sbc-tun.service is active, its TUN interface exists, its
// Clash API responds, any preserved route/protocol matches, and the selected
// proxy is reachable for non-direct routes.
func Verify(paths Paths, runner Runner, tools Tools, selection Selection) error {
	if err := waitActive(runner, tools); err != nil {
		return err
	}
	if err := waitInterface(runner, tools); err != nil {
		return err
	}
	port, secret, err := ReadAPI(paths.Config)
	if err != nil {
		return err
	}
	client := api.New(port, secret)
	if err := client.WaitReady(15 * time.Second); err != nil {
		return i18n.Errorf("the TUN API did not become ready: %w", err)
	}
	if err := verifySelection(paths, selection); err != nil {
		return err
	}
	mode, _, err := client.Modes()
	if err != nil {
		return err
	}
	if mode != "direct" {
		if _, err := client.Delay(api.ProxySelector, 10*time.Second); err != nil {
			return i18n.Errorf("the selected proxy is unavailable in TUN mode %s: %w", mode, err)
		}
	}
	return nil
}

func waitActive(runner Runner, tools Tools) error {
	for range 30 {
		if err := runner.Run(tools.Systemctl, "is-active", "--quiet", ServiceName); err == nil {
			return nil
		}
		time.Sleep(500 * time.Millisecond)
	}
	return i18n.New("the TUN service did not become active")
}

func waitInterface(runner Runner, tools Tools) error {
	deadline := time.Now().Add(15 * time.Second)
	for {
		if _, err := runner.Output(tools.IP, "-o", "link", "show", InterfaceName); err == nil {
			return nil
		}
		if time.Now().After(deadline) {
			return i18n.Errorf("the %s interface is missing", InterfaceName)
		}
		time.Sleep(200 * time.Millisecond)
	}
}
