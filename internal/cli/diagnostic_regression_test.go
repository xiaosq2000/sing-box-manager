package cli

import (
	"strings"
	"testing"
)

func TestDiagnosticOptionErrorsNeverEchoSecretURLs(t *testing.T) {
	env, out, errOut := inertEnv(t)
	secret := "https://example.com/private-fixture-path?token=fixture-secret-value"
	for _, args := range [][]string{
		{"check", "--samples", secret}, {"ip", "--json=" + secret},
		{"speed", "download", "--json=" + secret}, {"check", "--" + secret},
	} {
		out.Reset()
		errOut.Reset()
		if code := Run(env, args); code != 2 {
			t.Fatal(code)
		}
		text := out.String() + errOut.String()
		for _, value := range []string{"private-fixture-path", "fixture-secret-value", "example.com"} {
			if strings.Contains(text, value) {
				t.Fatalf("option error exposed %s: %s", value, text)
			}
		}
	}
}
