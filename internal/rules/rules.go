// Package rules contains the OAuth 2.0 / OIDC checks.
//
// There are two kinds of rule. A Rule looks at one captured request at a time.
// A CaptureRule looks at the whole capture, which is what cross-origin
// consistency, value reuse, and scope-baseline checks need.
package rules

import (
	"net/url"
	"strings"

	"github.com/ketans207/oidcparity/internal/har"
)

// Severity levels, lowest to highest.
const (
	Info     = "info"
	Low      = "low"
	Medium   = "medium"
	High     = "high"
	Critical = "critical"
)

var rank = map[string]int{Info: 0, Low: 1, Medium: 2, High: 3, Critical: 4}

// Rank returns a sortable number for a severity; unknown values rank as -1.
func Rank(s string) int {
	if r, ok := rank[s]; ok {
		return r
	}
	return -1
}

// Finding is one detected issue. It never contains token values or query strings.
type Finding struct {
	RuleID   string `json:"ruleId"`
	Severity string `json:"severity"`
	Title    string `json:"title"`
	Message  string `json:"message"`
	URL      string `json:"url"`
}

// Rule is a single check applied to each captured entry.
type Rule struct {
	ID    string
	Title string
	Check func(e har.Entry) []Finding
}

// Config carries optional inputs for capture-level rules.
type Config struct {
	// Baseline is the scope policy. When nil, scope rules are skipped.
	Baseline *Baseline
}

// CaptureRule is a check that needs to see the whole capture.
type CaptureRule struct {
	ID    string
	Title string
	Check func(entries []har.Entry, cfg Config) []Finding
}

// RuleInfo describes a rule for listings and SARIF output.
type RuleInfo struct {
	ID    string
	Title string
}

// All returns every built-in per-entry rule.
func All() []Rule {
	return []Rule{
		pkceMissing, pkcePlain, implicitFlow, redirectURI, stateMissing, nonceMissing,
		tokenInURL, tokenInReferer,
		jwtAlgNone, jwtMissingClaims, jwtExpiredAccepted, jwtAudMismatch, idTokenAsBearer,
	}
}

// Catalog lists every rule (per-entry and capture-level) in a stable order.
func Catalog() []RuleInfo {
	var out []RuleInfo
	for _, r := range All() {
		out = append(out, RuleInfo{r.ID, r.Title})
	}
	for _, r := range captureRules() {
		out = append(out, RuleInfo{r.ID, r.Title})
	}
	return out
}

// Run applies per-entry rules to all entries and returns findings in capture order.
func Run(entries []har.Entry, rs []Rule) []Finding {
	var out []Finding
	for _, e := range entries {
		for _, r := range rs {
			out = append(out, r.Check(e)...)
		}
	}
	return out
}

// Analyze runs every built-in rule: per-entry rules first, then capture-level rules.
func Analyze(entries []har.Entry, cfg Config) []Finding {
	out := Run(entries, All())
	for _, r := range captureRules() {
		out = append(out, r.Check(entries, cfg)...)
	}
	return out
}

// safeURL strips the query string and fragment so findings never leak secrets.
func safeURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "(unparseable URL)"
	}
	u.RawQuery = ""
	u.Fragment = ""
	u.User = nil
	return u.String()
}

// authzParams returns the query of an authorization request, or nil if the
// entry does not look like one.
func authzParams(e har.Entry) url.Values {
	u, err := url.Parse(e.URL)
	if err != nil {
		return nil
	}
	q := u.Query()
	if q.Get("response_type") == "" || q.Get("client_id") == "" {
		return nil
	}
	return q
}

func hasResponseType(q url.Values, want string) bool {
	for _, t := range strings.Fields(q.Get("response_type")) {
		if t == want {
			return true
		}
	}
	return false
}

func hasScope(q url.Values, want string) bool {
	for _, s := range strings.Fields(q.Get("scope")) {
		if s == want {
			return true
		}
	}
	return false
}

func finding(id, sev, title, msg string, e har.Entry) Finding {
	return Finding{RuleID: id, Severity: sev, Title: title, Message: msg, URL: safeURL(e.URL)}
}
