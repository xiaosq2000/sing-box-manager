package diagnostic

import (
	"fmt"
	"strings"
	"testing"
)

func TestParseExitIPValidatesAddressAndFamily(t *testing.T) {
	for _, entry := range []struct {
		body, want, failure string
		family              int
	}{
		{" 203.0.113.7\n", "203.0.113.7", "", 4},
		{"2001:0db8:0000::1\n", "2001:db8::1", "", 6},
		{"::ffff:203.0.113.7", "203.0.113.7", "", 4},
		{"", "", "the site gave no valid IP address", 4},
		{"<html>challenge</html>", "", "the site gave no valid IP address", 4},
		{"fe80::1%eth0", "", "the site gave no valid IP address", 6},
		{"127.0.0.1", "", "the site gave no valid IP address", 4},
		{"192.168.1.1", "", "the site gave no valid IP address", 4},
		{"2001:db8::1", "", "the site returned IPv6, expected IPv4", 4},
		{"203.0.113.7", "", "the site returned IPv4, expected IPv6", 6},
	} {
		t.Run(fmt.Sprintf("family%d/%s", entry.family, entry.want+entry.failure), func(t *testing.T) {
			got, err := ParseExitIP([]byte(entry.body), entry.family)
			if got != entry.want || (err == nil) != (entry.failure == "") || (err != nil && err.Error() != entry.failure) {
				t.Fatalf("got %q, %v; want %q, %q", got, err, entry.want, entry.failure)
			}
		})
	}
}

func TestParseIPDetailsValidatesAndSanitizes(t *testing.T) {
	body := `{"success":true,"ip":"203.0.113.7","country":"United States","region":"California","city":"Los Angeles","connection":{"asn":64500,"org":"Example Network","isp":"Example ISP"}}`
	details, err := ParseIPDetails([]byte(body), "203.0.113.7")
	if err != nil || details.Location() != "United States / California / Los Angeles" || details.ASN != 64500 || details.Organization != "Example Network" {
		t.Fatalf("got %+v, %v", details, err)
	}
	if got := (IPDetails{Country: "China", Region: "Shanghai", City: "Shanghai"}).Location(); got != "China / Shanghai" {
		t.Fatal(got)
	}
	body = `{"success":true,"ip":"2001:0db8:0::1","country":" Test\nCountry\t","region":"\u001b[31mRegion","city":"\u202eCity","connection":{"org":"` + strings.Repeat("界", 90) + `"}}`
	details, err = ParseIPDetails([]byte(body), "2001:db8::1")
	if err != nil || details.Country != "Test Country" || strings.ContainsAny(details.Location(), "\n\t\x1b\u202e") || len([]rune(details.Organization)) != 81 {
		t.Fatalf("details %+v, err %v", details, err)
	}
	for _, entry := range []struct{ body, want string }{
		{"not JSON", "the IP database returned an invalid response"},
		{`{"success":false}`, "the IP database rejected the lookup"},
		{`{"success":true,"ip":"198.51.100.9"}`, "the IP database returned a different address"},
	} {
		if _, err := ParseIPDetails([]byte(entry.body), "203.0.113.7"); err == nil || err.Error() != entry.want {
			t.Fatalf("got %v, want %q", err, entry.want)
		}
	}
}
