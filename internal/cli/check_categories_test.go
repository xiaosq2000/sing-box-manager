package cli

import (
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/xiaosq2000/sing-box-manager/internal/diagnostic"
	"github.com/xiaosq2000/sing-box-manager/internal/i18n"
	"github.com/xiaosq2000/sing-box-manager/internal/singbox"
)

// Reject CONNECT locally. Built-in selection tests must never dial public hosts.
func TestCheckCategorizedPresetSelectionIsOffline(t *testing.T) {
	for _, tc := range []struct {
		name, preset string
		all          bool
	}{
		{name: "default"},
		{name: "explicit-default", preset: "default"},
		{name: "china", preset: "china"},
		{name: "global", preset: "global"},
		{name: "ai", preset: "ai"},
		{name: "all", all: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			var mu sync.Mutex
			seen := map[string]int{}
			proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodConnect {
					t.Error("expected CONNECT")
				}
				mu.Lock()
				seen[r.Host]++
				mu.Unlock()
				w.WriteHeader(http.StatusBadGateway)
			}))
			defer proxy.Close()
			u, _ := url.Parse(proxy.URL)
			port, _ := strconv.Atoi(u.Port())
			h.writeLocal(t, func(local *singbox.Local) { local.ListenPort = port })
			args := []string{"check", "--json"}
			if tc.preset != "" {
				args = append(args, "--preset", tc.preset)
			}
			if tc.all {
				args = append(args, "--all")
			}
			if code := Run(h.env, args); code != 1 {
				t.Fatalf("rejected CONNECT returned %d: %s%s", code, h.out, h.errOut)
			}
			report := reportFrom(t, h)
			name := tc.preset
			if tc.all {
				name = "all"
			} else if name == "" {
				name = "default"
			}
			targets, err := diagnostic.Preset(name)
			if err != nil {
				t.Fatal(err)
			}
			if !report.ContextValid || len(report.Observations) != len(targets) {
				t.Fatal(h.out)
			}
			wantSeen := map[string]int{}
			for index, target := range targets {
				row := report.Observations[index]
				if row.ID != target.ID || row.Host != diagnostic.Host(target.URL) || row.Category != target.Category || len(row.Samples) != 1 {
					t.Fatalf("row = %+v; target = %+v", row, target)
				}
				wantSeen[net.JoinHostPort(row.Host, "443")]++
			}
			mu.Lock()
			defer mu.Unlock()
			if !reflect.DeepEqual(seen, wantSeen) {
				t.Fatalf("CONNECT destinations = %v, want %v", seen, wantSeen)
			}
		})
	}
}

func TestCheckCategoryAppearsInJSONAndBothHumanViews(t *testing.T) {
	defer i18n.SetChinese(false)
	h := newHarness(t)
	site, roots := diagnosticSite(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	h.env.DiagnosticRoots = roots
	tunnelProxy(t, h, site)
	u, _ := url.Parse(site.URL)
	target := "https://fixture.test:" + u.Port() + "/private-fixture?token=fixture"
	if code := Run(h.env, []string{"check", target, "--json"}); code != 0 {
		t.Fatal(code, h.out, h.errOut)
	}
	report := reportFrom(t, h)
	if report.SchemaVersion != 1 || len(report.Observations) != 1 || report.Observations[0].Category != "custom" {
		t.Fatal(h.out)
	}
	for _, chinese := range []bool{false, true} {
		i18n.SetChinese(chinese)
		h.out.Reset()
		h.errOut.Reset()
		if code := Run(h.env, []string{"check", target}); code != 0 {
			t.Fatal(code, h.out, h.errOut)
		}
		category, label := "Category", "Custom"
		if chinese {
			category, label = "分类", "自定义"
		}
		if !strings.Contains(h.out.String(), category) || !strings.Contains(h.out.String(), label) {
			t.Fatal(h.out)
		}
		// The live progress view and final renderer share these headers and rows.
		rows, _ := buildDiagnosticTableRows(report.Observations)
		if diagnosticHeaders("check")[4] != category || rows[0][4] != label {
			t.Fatal("live/final category mismatch", rows)
		}
		if strings.Contains(h.out.String(), "private-fixture") || strings.Contains(h.out.String(), "token=") {
			t.Fatal("report exposed a URL path or query")
		}
	}
}
