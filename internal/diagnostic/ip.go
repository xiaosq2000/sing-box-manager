package diagnostic

import (
	"encoding/json"
	"net/netip"
	"slices"
	"strings"
	"unicode"

	"github.com/xiaosq2000/sing-box-manager/internal/i18n"
)

// Sites holds managed diagnostic endpoints. Tests replace them with fixtures.
type Sites struct {
	IPify4, IPify6     string
	IdentMe4, IdentMe6 string
	IPDetails          string
	Download           string
}

var DefaultSites = Sites{
	IPify4: "https://api.ipify.org/", IPify6: "https://api6.ipify.org/",
	IdentMe4: "https://4.ident.me/", IdentMe6: "https://6.ident.me/",
	IPDetails: "https://ipwho.is/", Download: "https://speed.cloudflare.com/__down",
}

// IPDetails holds IP database estimates. Empty fields are unknown.
type IPDetails struct {
	Country      string `json:"country"`
	Region       string `json:"region"`
	City         string `json:"city"`
	ASN          uint32 `json:"asn"`
	Organization string `json:"organization"`
}

// Location lists each available geographic name once, from country to city.
func (d IPDetails) Location() string {
	var parts []string
	for _, part := range []string{d.Country, d.Region, d.City} {
		if part != "" && !slices.Contains(parts, part) {
			parts = append(parts, part)
		}
	}
	return strings.Join(parts, " / ")
}

// ParseExitIP validates a plain-text exit IP response for the requested family.
func ParseExitIP(body []byte, family int) (string, error) {
	ip, err := netip.ParseAddr(strings.TrimSpace(string(body)))
	if err != nil || ip.Zone() != "" {
		return "", i18n.New("the site gave no valid IP address")
	}
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return "", i18n.New("the site gave no valid IP address")
	}
	got := 6
	if ip.Is4() {
		got = 4
	}
	if got != family {
		return "", i18n.Errorf("the site returned IPv%d, expected IPv%d", got, family)
	}
	return ip.String(), nil
}

// ParseIPDetails validates database data for the explicitly observed address.
func ParseIPDetails(body []byte, address string) (IPDetails, error) {
	ip, err := netip.ParseAddr(address)
	if err != nil || ip.Zone() != "" {
		return IPDetails{}, i18n.New("cannot look up an invalid IP address")
	}
	var data struct {
		IP          string `json:"ip"`
		Success     *bool  `json:"success"`
		Country     string `json:"country"`
		CountryCode string `json:"country_code"`
		Region      string `json:"region"`
		City        string `json:"city"`
		Connection  struct {
			ASN uint32 `json:"asn"`
			Org string `json:"org"`
			ISP string `json:"isp"`
		} `json:"connection"`
	}
	if json.Unmarshal(body, &data) != nil || data.Success == nil {
		return IPDetails{}, i18n.New("the IP database returned an invalid response")
	}
	if !*data.Success {
		return IPDetails{}, i18n.New("the IP database rejected the lookup")
	}
	answer, err := netip.ParseAddr(data.IP)
	if err != nil || answer.Zone() != "" {
		return IPDetails{}, i18n.New("the IP database returned an invalid response")
	}
	if answer.Unmap() != ip.Unmap() {
		return IPDetails{}, i18n.New("the IP database returned a different address")
	}
	country := detailText(data.Country)
	if country == "" {
		country = detailText(data.CountryCode)
	}
	org := detailText(data.Connection.Org)
	if org == "" {
		org = detailText(data.Connection.ISP)
	}
	return IPDetails{
		Country: country, Region: detailText(data.Region), City: detailText(data.City),
		ASN: data.Connection.ASN, Organization: org,
	}, nil
}

func detailText(value string) string {
	value = strings.Join(strings.FieldsFunc(value, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r) || unicode.Is(unicode.Cf, r)
	}), " ")
	runes := []rune(value)
	if len(runes) > 80 {
		return string(runes[:80]) + "…"
	}
	return value
}
