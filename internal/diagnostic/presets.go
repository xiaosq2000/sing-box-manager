package diagnostic

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"unicode"
)

const MaxTargets = 24

type Target struct {
	ID       string `json:"id"`
	URL      string `json:"url"`
	Category string `json:"category,omitempty"`
}

var presets = map[string][]Target{
	"china": {
		{ID: "baidu", URL: "https://www.baidu.com/favicon.ico", Category: "china"},
		{ID: "bilibili", URL: "https://www.bilibili.com/favicon.ico", Category: "china"},
		{ID: "wechat", URL: "https://www.wechat.com/favicon.ico", Category: "china"},
		{ID: "taobao", URL: "https://www.taobao.com/favicon.ico", Category: "china"},
		{ID: "zhihu", URL: "https://www.zhihu.com/favicon.ico", Category: "china"},
		{ID: "douyin", URL: "https://www.douyin.com/favicon.ico", Category: "china"},
		{ID: "um", URL: "https://www.um.edu.mo/favicon.ico", Category: "china"},
		{ID: "hku", URL: "https://www.hku.hk/favicon.ico", Category: "china"},
	},
	"global": {
		{ID: "github", URL: "https://github.com/favicon.ico", Category: "global"},
		{ID: "cloudflare", URL: "https://speed.cloudflare.com/favicon.ico", Category: "global"},
		{ID: "google", URL: "https://www.google.com/favicon.ico", Category: "global"},
		{ID: "youtube", URL: "https://www.youtube.com/favicon.ico", Category: "global"},
		{ID: "x", URL: "https://x.com/favicon.ico", Category: "global"},
		{ID: "tiktok", URL: "https://www.tiktok.com/favicon.ico", Category: "global"},
		{ID: "reddit", URL: "https://www.reddit.com/favicon.ico", Category: "global"},
		{ID: "telegram", URL: "https://telegram.org/favicon.ico", Category: "global"},
		{ID: "ieee", URL: "https://www.ieee.org/favicon.ico", Category: "global"},
	},
	"ai": {
		{ID: "chatgpt", URL: "https://chatgpt.com/", Category: "ai"},
		{ID: "claude", URL: "https://claude.ai/", Category: "ai"},
		{ID: "gemini", URL: "https://gemini.google.com/", Category: "ai"},
	},
}

// Preset returns a copy of a built-in website group: default, china, global, ai, or all.
func Preset(name string) ([]Target, error) {
	switch name {
	case "default":
		out := append([]Target{}, presets["china"]...)
		return append(out, presets["global"]...), nil
	case "all":
		out := append([]Target{}, presets["china"]...)
		out = append(out, presets["global"]...)
		return append(out, presets["ai"]...), nil
	}
	targets, ok := presets[name]
	if !ok {
		return nil, errors.New("unknown-preset")
	}
	return append([]Target{}, targets...), nil
}

// TargetCategory classifies exact built-in URLs or returns "custom".
func TargetCategory(target Target) string {
	if target.Category != "" {
		return target.Category
	}
	for _, targets := range presets {
		for _, builtin := range targets {
			if target.URL == builtin.URL {
				return builtin.Category
			}
		}
	}
	return "custom"
}

// ParseTarget validates syntax without local DNS resolution.
func ParseTarget(value string) (Target, error) {
	bad := func() (Target, error) { return Target{}, errors.New("invalid-target") }
	if len(value) > 4096 || strings.IndexFunc(value, func(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) }) >= 0 {
		return bad()
	}
	u, err := url.Parse(value)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" || u.Opaque != "" {
		return bad()
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.Contains(host, "%") {
		return bad()
	}
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return bad()
		}
	}
	if address, err := netip.ParseAddr(host); err == nil {
		address = address.Unmap()
		if !address.IsGlobalUnicast() || address.IsPrivate() || netip.MustParsePrefix("100.64.0.0/10").Contains(address) {
			return bad()
		}
	}
	sum := sha256.Sum256([]byte(value))
	return Target{ID: "url-" + hex.EncodeToString(sum[:6]), URL: value}, nil
}

// Host returns the sanitized hostname for display in reports.
func Host(page string) string {
	u, err := url.Parse(page)
	if err != nil {
		return "unknown"
	}
	return SafeText(u.Hostname())
}

func SafeText(value string) string {
	value = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, value)
	runes := []rune(value)
	if len(runes) > 80 {
		runes = runes[:80]
	}
	return string(runes)
}
