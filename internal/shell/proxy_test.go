package shell

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func (s setup) useProxyState(t *testing.T, name string, state ProxyState) {
	t.Helper()
	code, err := Init(name, s.cli, s.env, s.hint, state)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(s.init, []byte(code), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestInheritedAndManualExportsNeedNoOwnershipMarker(t *testing.T) {
	for _, name := range shells(t) {
		s := newSetup(t, name)
		on := EnvOn(4321, "sbc", "p'@ss")
		s.useProxyState(t, name, ProxyState{Known: Values(4321, "sbc", "p'@ss")})
		for _, script := range []string{
			on + ". " + Quote(s.init) + "\n",
			on + "unset _sbc_applied\n_sbc_apply\n",
		} {
			output := s.run(t, name, script+`printf '%s %s %s\n' "${http_proxy-unset}" "${HTTPS_PROXY-unset}" "${no_proxy-unset}"
export -p`)
			if !strings.HasPrefix(output, "unset unset unset\n") || strings.Contains(output, "_sbc_") {
				t.Fatalf("%s left exports or exported state: %s", name, output)
			}
		}
	}
}

func TestCleanupPreservesChangedValuesAndForeignFallbacks(t *testing.T) {
	for _, name := range shells(t) {
		s := newSetup(t, name)
		if err := os.WriteFile(s.env, []byte(EnvOn(9876, "", "")), 0o600); err != nil {
			t.Fatal(err)
		}
		output := s.run(t, name, `
export HTTP_PROXY=http://corporate:3128
export ALL_PROXY=socks5://other:9999
export no_proxy=private.example
rm `+Quote(s.env)+`
PATH=/no-external-programs
_sbc_apply
printf '%s|%s|%s|%s|%s\n' "${http_proxy-unset}" "$HTTP_PROXY" "$ALL_PROXY" "$no_proxy" "${SOCKS_PROXY-unset}"`)
		if output != "unset|http://corporate:3128|socks5://other:9999|private.example|unset\n" {
			t.Fatalf("%s: %s", name, output)
		}
	}
}

func TestBypassListAloneDoesNotProveOwnership(t *testing.T) {
	for _, name := range shells(t) {
		s := newSetup(t, name)
		output := s.run(t, name, "export no_proxy="+Quote(NoProxy)+"\nexport all_proxy=http://127.0.0.1:4321\n_sbc_apply\nprintf '%s|%s\\n' \"$no_proxy\" \"$all_proxy\"")
		if output != NoProxy+"|http://127.0.0.1:4321\n" {
			t.Fatalf("%s: %s", name, output)
		}
	}
}

func TestPersistentParentNeedsItsOwnEnvironmentCleanup(t *testing.T) {
	for _, name := range shells(t) {
		s := newSetup(t, name)
		executable, err := exec.LookPath(name)
		if err != nil {
			t.Fatal(err)
		}
		child := Quote(executable)
		if name == "zsh" {
			child += " -f"
		} else {
			child += " --noprofile --norc"
		}
		clean := ". " + Quote(s.init) + `; printf 'child:%s\n' "${http_proxy-unset}"`
		stale := `printf 'later:%s\n' "${http_proxy-unset}"`
		output := s.run(t, name, EnvOn(4321, "", "")+child+" -c "+Quote(clean)+"\n"+
			`printf 'parent:%s\n' "$http_proxy"`+"\n"+child+" -c "+Quote(stale)+"\n_sbc_apply\n"+child+" -c "+Quote(clean))
		want := "child:unset\nparent:http://127.0.0.1:4321\nlater:http://127.0.0.1:4321\nchild:unset\n"
		if output != want {
			t.Fatalf("%s: %s", name, output)
		}
	}
}

func TestActiveMarkerBlocksStaleEnvironmentFiles(t *testing.T) {
	for _, name := range shells(t) {
		for _, tc := range []struct {
			name   string
			marker string
			allow  bool
		}{
			{"absent", "", true},
			{"active file", "file", false},
			{"broken symlink", "symlink", false},
		} {
			t.Run(name+"/"+tc.name, func(t *testing.T) {
				s := newSetup(t, name)
				active := filepath.Join(s.dir, "run", "sbc-tun", "active")
				os.MkdirAll(filepath.Dir(active), 0o755)
				switch tc.marker {
				case "file":
					os.WriteFile(active, nil, 0o644)
				case "symlink":
					os.Symlink(filepath.Join(s.dir, "missing"), active)
				}
				os.WriteFile(s.env, []byte(EnvOn(4321, "", "")), 0o600)
				s.useProxyState(t, name, ProxyState{Known: Values(4321, "", ""), Active: active})
				output := s.run(t, name, `PATH=/no-processes; _sbc_apply; printf '%s\n' "${http_proxy-unset}"`)
				want := "unset\n"
				if tc.allow {
					want = "http://127.0.0.1:4321\n"
				}
				if output != want {
					t.Fatalf("%s: got %s", tc.name, output)
				}
			})
		}
	}
}

func TestResidueUsesNamesAndConservativeOwnership(t *testing.T) {
	values := Values(4321, "sbc", "synthetic-secret")
	getenv := func(name string) string { return values[name] }
	owned, other := Residue(getenv, values)
	if len(owned) != 10 || len(other) != 0 {
		t.Fatalf("unexpected ownership counts: %d %d", len(owned), len(other))
	}
	owned, other = Residue(func(name string) string {
		if name == "no_proxy" {
			return NoProxy
		}
		return ""
	}, values)
	if len(owned) != 0 || fmt.Sprint(other) != "[no_proxy]" {
		t.Fatalf("generic bypass list proves no ownership: %v %v", owned, other)
	}
}
