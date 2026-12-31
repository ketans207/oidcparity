package rules

import (
	"net"
	"net/url"
	"strings"
	"unicode"
)

// originOf returns a normalized scheme://host:port string for comparisons.
// It returns "" when the URL has no usable host.
func originOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return ""
	}
	port := u.Port()
	if port == "" {
		switch u.Scheme {
		case "https":
			port = "443"
		case "http":
			port = "80"
		}
	}
	return strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Hostname()) + ":" + port
}

// displayOrigin is the human-readable form of an origin key (default ports dropped).
func displayOrigin(key string) string {
	key = strings.TrimSuffix(key, ":443")
	if strings.HasPrefix(key, "http://") {
		key = strings.TrimSuffix(key, ":80")
	}
	return key
}

// twoLevelSuffixes is a deliberately small list. Sibling grouping is a heuristic,
// not a full public suffix lookup, and the README documents that limit.
var twoLevelSuffixes = map[string]bool{
	"co.uk": true, "org.uk": true, "ac.uk": true, "com.au": true, "co.in": true,
	"co.jp": true, "com.br": true, "co.nz": true, "co.za": true,
}

// parentDomain returns the registrable-domain approximation used to decide
// which origins are siblings. IP addresses and single-label hosts map to themselves.
func parentDomain(host string) string {
	host = strings.ToLower(host)
	if net.ParseIP(host) != nil {
		return host
	}
	labels := strings.Split(host, ".")
	if len(labels) <= 2 {
		return host
	}
	last2 := strings.Join(labels[len(labels)-2:], ".")
	if twoLevelSuffixes[last2] {
		return strings.Join(labels[len(labels)-3:], ".")
	}
	return last2
}

// clean makes untrusted text safe to print: it drops control characters and
// caps the length.
func clean(s string) string {
	var b strings.Builder
	n := 0
	for _, r := range s {
		if unicode.IsControl(r) {
			continue
		}
		b.WriteRune(r)
		n++
		if n >= 64 {
			b.WriteString("...")
			break
		}
	}
	return b.String()
}
