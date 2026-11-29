package shell

import (
	"fmt"
	"net/url"
	"strings"
)

// ProxyState supplies known proxy values and the optional Linux TUN active marker path.
type ProxyState struct {
	Known  map[string]string
	Active string
}

// Values returns the exact name/value pairs sbc issues for Mixed mode.
func Values(port int, username, password string) map[string]string {
	address := fmt.Sprintf("127.0.0.1:%d", port)
	if username != "" {
		address = url.UserPassword(username, password).String() + "@" + address
	}
	values := make(map[string]string)
	for base, value := range map[string]string{
		"http_proxy": "http://" + address, "https_proxy": "http://" + address,
		"ftp_proxy": "http://" + address, "socks_proxy": "socks5://" + address,
		"no_proxy": NoProxy,
	} {
		values[base], values[strings.ToUpper(base)] = value, value
	}
	return values
}

// Residue returns variable names only. A generic bypass list alone proves no
// ownership. Diagnostics must never print the corresponding values.
func Residue(getenv func(string) string, known map[string]string) (owned, other []string) {
	matched := false
	for name, value := range known {
		if !strings.EqualFold(name, "no_proxy") && value != "" && getenv(name) == value {
			matched = true
		}
	}
	for _, base := range proxyVariables {
		for _, name := range []string{base, strings.ToUpper(base)} {
			value := getenv(name)
			if value == "" {
				continue
			}
			if expected := known[name]; expected != "" && value == expected && (!strings.EqualFold(name, "no_proxy") || matched) {
				owned = append(owned, name)
			} else {
				other = append(other, name)
			}
		}
	}
	return owned, other
}

func proxyNames() []string {
	var names []string
	for _, base := range proxyVariables {
		// sbc does not issue all_proxy. Never capture a foreign fallback proxy
		// merely because env.sh was sourced.
		if base == "all_proxy" {
			continue
		}
		names = append(names, base, strings.ToUpper(base))
	}
	return names
}

func proxyHelpers(shellName string, state ProxyState) string {
	var code strings.Builder
	names := []string{"_sbc_matched"}
	for _, name := range proxyNames() {
		names = append(names, "_sbc_seen_"+name, "_sbc_before_"+name)
	}
	code.WriteString("_sbc_private() {\n    ")
	if shellName == "bash" {
		code.WriteString("export -n ")
	} else {
		code.WriteString("typeset -g +x ")
	}
	code.WriteString(strings.Join(names, " ") + "\n}\n_sbc_capture_off() {\n")
	if state.Active == "" {
		code.WriteString("    return 0\n")
	} else {
		q := Quote(state.Active)
		fmt.Fprintf(&code, "    [ ! -e %s ] && [ ! -L %s ]\n", q, q)
	}
	code.WriteString("}\n_sbc_before_proxy() {\n")
	for _, name := range proxyNames() {
		fmt.Fprintf(&code, "    _sbc_before_%s=${%s-}\n", name, name)
	}
	code.WriteString("}\n_sbc_forget_proxy() {\n    unset")
	for _, name := range proxyNames() {
		fmt.Fprintf(&code, " _sbc_before_%s", name)
	}
	code.WriteString("\n}\n_sbc_remember_proxy() {\n")
	for _, name := range proxyNames() {
		fmt.Fprintf(&code, "    if [ \"${%s-}\" != \"${_sbc_before_%s-}\" ] || { [ \"${_sbc_seen_%s+x}\" = x ] && [ \"${%s-}\" = \"$_sbc_seen_%s\" ]; }; then _sbc_seen_%s=${%s-}; fi\n", name, name, name, name, name, name, name)
	}
	code.WriteString("}\n_sbc_clear_proxy() {\n    _sbc_matched=\n")
	for _, name := range proxyNames() {
		if strings.EqualFold(name, "no_proxy") {
			continue
		}
		condition := fmt.Sprintf(`[ "${_sbc_seen_%s+x}" = x ] && [ "${%s-}" = "$_sbc_seen_%s" ]`, name, name, name)
		if value := state.Known[name]; value != "" {
			condition = "{ " + condition + "; } || [ \"${" + name + "-}\" = " + Quote(value) + " ]"
		}
		fmt.Fprintf(&code, "    if [ -n \"${%s-}\" ] && { %s; }; then unset %s; _sbc_matched=1; fi\n", name, condition, name)
	}
	for _, name := range []string{"no_proxy", "NO_PROXY"} {
		fmt.Fprintf(&code, "    if { [ \"${_sbc_seen_%s+x}\" = x ] && [ \"${%s-}\" = \"$_sbc_seen_%s\" ]; }", name, name, name)
		if value := state.Known[name]; value != "" {
			fmt.Fprintf(&code, " || { [ -n \"$_sbc_matched\" ] && [ \"${%s-}\" = %s ]; }", name, Quote(value))
		}
		fmt.Fprintf(&code, "; then unset %s; fi\n", name)
	}
	code.WriteString("    unset _sbc_matched _sbc_applied\n}\n")
	return code.String()
}
