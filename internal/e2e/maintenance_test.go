//go:build e2e

package e2e

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/xiaosq2000/sing-box-manager/internal/maintenance"
	"github.com/xiaosq2000/sing-box-manager/internal/paths"
)

// Called only by the explicitly enabled, disposable-host lifecycle.
func checkMaintenance(t *testing.T, l paths.Layout) {
	t.Helper()
	sbc := l.SBC()
	pid := singBoxPID(t, l.SingBox())
	expect(t, run(t, nil, sbc, "status"), "refresh:  auto on, interval 6h", "upgrade:  auto on, interval 6h")
	run(t, nil, sbc, "refresh", "interval", "30m")
	run(t, nil, sbc, "upgrade", "interval", "24h")
	for _, action := range []string{"refresh", "upgrade"} {
		name := "sbc-upgrade"
		seconds := "86400"
		label := "io.sbc.upgrade"
		if action == "refresh" {
			name = "sbc-config-refresh"
			seconds = "1800"
			label = "io.sbc.config.refresh"
		}
		switch runtime.GOOS {
		case "linux":
			expect(t, run(t, nil, "systemctl", "--user", "is-active", name+".timer"), "active")
			for _, file := range serviceFiles(t) {
				if filepath.Base(file) == name+".timer" {
					data, err := os.ReadFile(file)
					if err != nil || !strings.Contains(string(data), "OnUnitInactiveSec="+seconds+"s") {
						t.Fatalf("timer %s: %v %s", file, err, data)
					}
				}
			}
		case "darwin":
			run(t, nil, "launchctl", "print", fmt.Sprintf("gui/%d/%s", os.Getuid(), label))
			for _, file := range serviceFiles(t) {
				if filepath.Base(file) == label+".plist" {
					data, err := os.ReadFile(file)
					if err != nil || !strings.Contains(string(data), "<integer>"+seconds+"</integer>") {
						t.Fatalf("agent %s: %v %s", file, err, data)
					}
				}
			}
		case "windows":
			command := fmt.Sprintf("[System.Xml.XmlConvert]::ToTimeSpan((Get-ScheduledTask -TaskName '%s').Triggers.Repetition.Interval).TotalSeconds", name)
			expect(t, run(t, nil, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command), seconds)
		}
	}
	// Keep later lifecycle checks deterministic. Manual actions still work.
	for _, action := range []string{"refresh", "upgrade"} {
		run(t, nil, sbc, action, "auto", "off")
		if output := run(t, nil, sbc, "_maintenance", action); strings.TrimSpace(output) != "" {
			t.Fatalf("disabled worker ran: %s", output)
		}
	}
	if now := singBoxPID(t, l.SingBox()); now != pid {
		t.Fatalf("policy change restarted the proxy: %s -> %s", pid, now)
	}
	expect(t, run(t, nil, sbc, "status"), "refresh:  auto off, interval 30m", "upgrade:  auto off, interval 24h")
	unlock, err := maintenance.Lock(l)
	if err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"on"}, {"desktop", "on"}, {"docker", "on", "--yes"}} {
		if output, code := runCode(t, nil, sbc, args...); code != 1 || !strings.Contains(output, "another sbc") {
			unlock()
			t.Fatalf("start bypassed operation lock: %v %d %s", args, code, output)
		}
	}
	unlock()
	if _, code := runCode(t, nil, sbc, "run"); code != 1 {
		t.Fatal("duplicate native engine accepted")
	}
	run(t, nil, sbc, "stop")
	run(t, nil, sbc, "start")
}
