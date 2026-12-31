package rules

import (
	"strings"
	"testing"

	"github.com/ketans207/oidcparity/internal/har"
)

// authzFor builds an authorization request for an app at redirect.
func authzFor(redirect, extra string) har.Entry {
	return entry("https://idp.example.test/authorize?response_type=code&client_id=web&redirect_uri=" +
		strings.ReplaceAll(strings.ReplaceAll(redirect, ":", "%3A"), "/", "%2F") + extra)
}

const strong = "&code_challenge=abc&code_challenge_method=S256&state=s"

func capIDs(entries []har.Entry, cfg Config) string {
	var out []string
	for _, f := range Analyze(entries, cfg) {
		if strings.HasPrefix(f.RuleID, "XORIG") || strings.HasPrefix(f.RuleID, "SCOPE") ||
			f.RuleID == "STATE002" || f.RuleID == "NONCE002" {
			out = append(out, f.RuleID)
		}
	}
	return strings.Join(out, ",")
}

func TestCrossOriginFlagsTheWeakSibling(t *testing.T) {
	entries := []har.Entry{
		authzFor("https://shop.example.test/cb", strong+"1"),
		authzFor("https://docs.example.test/cb", strong+"2"),
		authzFor("https://admin.example.test/cb", "&state=s3"), // no PKCE
	}
	fs := Analyze(entries, Config{})
	var x []Finding
	for _, f := range fs {
		if f.RuleID == "XORIG001" {
			x = append(x, f)
		}
	}
	if len(x) != 1 {
		t.Fatalf("want one XORIG001, got %d: %v", len(x), x)
	}
	if x[0].Severity != Medium {
		t.Errorf("2 of 3 siblings are strong, so severity should be medium, got %s", x[0].Severity)
	}
	if !strings.Contains(x[0].Message, "admin.example.test") {
		t.Errorf("message should name the weak origin: %s", x[0].Message)
	}
}

func TestCrossOriginTwoSiblingsTieIsLow(t *testing.T) {
	entries := []har.Entry{
		authzFor("https://a.example.test/cb", strong+"1"),
		authzFor("https://b.example.test/cb", "&state=s2"),
	}
	for _, f := range Analyze(entries, Config{}) {
		if f.RuleID == "XORIG001" && f.Severity != Low {
			t.Errorf("1 of 2 is strong, not a majority: want low, got %s", f.Severity)
		}
	}
}

func TestCrossOriginIgnoresUnrelatedDomains(t *testing.T) {
	entries := []har.Entry{
		authzFor("https://shop.example.test/cb", strong+"1"),
		authzFor("https://shop.other.test/cb", "&state=s2"), // weaker, but not a sibling
	}
	if got := capIDs(entries, Config{}); got != "" {
		t.Errorf("different parent domains are not siblings: got %q", got)
	}
}

func TestCrossOriginUsesTheWeakestObservedPosture(t *testing.T) {
	entries := []har.Entry{
		authzFor("https://a.example.test/cb", strong+"1"),
		authzFor("https://b.example.test/cb", strong+"2"),
		authzFor("https://b.example.test/cb", "&state=s3"), // b sometimes skips PKCE
	}
	if got := capIDs(entries, Config{}); got != "XORIG001" {
		t.Errorf("an origin that sometimes skips PKCE is the weak one: got %q", got)
	}
}

func TestCrossOriginSingleOriginHasNoSiblings(t *testing.T) {
	entries := []har.Entry{authzFor("https://a.example.test/cb", "&state=s1")}
	if got := capIDs(entries, Config{}); got != "" {
		t.Errorf("got %q", got)
	}
}

func TestReuseOfStateAndNonce(t *testing.T) {
	a := authzFor("https://a.example.test/cb", strong+"&scope=openid&nonce=n1")
	entries := []har.Entry{a, a, authzFor("https://a.example.test/cb", strong+"x&nonce=n2")}
	fs := Analyze(entries, Config{})
	var got []string
	for _, f := range fs {
		if f.RuleID == "STATE002" || f.RuleID == "NONCE002" {
			got = append(got, f.RuleID)
			if strings.Contains(f.Message, "n1") || strings.Contains(f.Message, "=s") {
				t.Errorf("reuse finding must not print the value: %s", f.Message)
			}
		}
	}
	if strings.Join(got, ",") != "STATE002,NONCE002" {
		t.Errorf("got %v", got)
	}
}

func baselineFor(t *testing.T, doc string) *Baseline {
	t.Helper()
	b, err := ParseBaseline([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestScopeRequested(t *testing.T) {
	cfg := Config{Baseline: baselineFor(t, `{"clients":{"*":{"maxScopes":["openid","profile"]},"kiosk":{"maxScopes":["openid"]}}}`)}

	ok := authzFor("https://a.example.test/cb", strong+"&scope=openid%20profile")
	if got := capIDs([]har.Entry{ok}, cfg); got != "" {
		t.Errorf("within baseline: got %q", got)
	}
	over := authzFor("https://a.example.test/cb", strong+"&scope=openid%20admin")
	fs := Analyze([]har.Entry{over}, cfg)
	found := false
	for _, f := range fs {
		if f.RuleID == "SCOPE001" {
			found = true
			if !strings.Contains(f.Message, "admin") {
				t.Errorf("message should name the extra scope: %s", f.Message)
			}
		}
	}
	if !found {
		t.Errorf("expected SCOPE001, got %v", fs)
	}

	// Client-specific policy wins over "*".
	kiosk := entry("https://idp.example.test/authorize?response_type=code&client_id=kiosk&state=s" +
		"&code_challenge=a&code_challenge_method=S256&scope=openid%20profile")
	if got := capIDs([]har.Entry{kiosk}, cfg); got != "SCOPE001" {
		t.Errorf("kiosk may only use openid: got %q", got)
	}
}

func TestScopeRulesNeedABaseline(t *testing.T) {
	over := authzFor("https://a.example.test/cb", strong+"&scope=admin")
	if got := capIDs([]har.Entry{over}, Config{}); got != "" {
		t.Errorf("no baseline means no scope findings: got %q", got)
	}
}

func TestUnlistedClientWithoutDefaultIsIgnored(t *testing.T) {
	cfg := Config{Baseline: baselineFor(t, `{"clients":{"other":{"maxScopes":["openid"]}}}`)}
	over := authzFor("https://a.example.test/cb", strong+"&scope=admin")
	if got := capIDs([]har.Entry{over}, cfg); got != "" {
		t.Errorf("got %q", got)
	}
}

func tokenExchange(status int, body string) har.Entry {
	e := entry("https://idp.example.test/token")
	e.Method = "POST"
	e.Status = status
	e.ReqBody = "grant_type=authorization_code&client_id=web&code=SYNTHETIC-CODE"
	e.RespBody = body
	return e
}

func TestScopeGranted(t *testing.T) {
	cfg := Config{Baseline: baselineFor(t, `{"clients":{"*":{"maxScopes":["openid"]}}}`)}

	over := tokenExchange(200, `{"access_token":"SYNTHETIC-SECRET-9","token_type":"Bearer","scope":"openid admin"}`)
	fs := Analyze([]har.Entry{over}, cfg)
	var got *Finding
	for i := range fs {
		if fs[i].RuleID == "SCOPE002" {
			got = &fs[i]
		}
	}
	if got == nil {
		t.Fatalf("expected SCOPE002, got %v", fs)
	}
	for _, s := range []string{got.Message, got.URL, got.Title} {
		if strings.Contains(s, "SYNTHETIC") {
			t.Errorf("finding leaked a secret: %q", s)
		}
	}

	for name, e := range map[string]har.Entry{
		"error response":      tokenExchange(400, `{"error":"invalid_grant"}`),
		"no scope field":      tokenExchange(200, `{"access_token":"x","token_type":"Bearer"}`),
		"within the baseline": tokenExchange(200, `{"access_token":"x","scope":"openid"}`),
		"not JSON":            tokenExchange(200, `<html>`),
	} {
		if got := capIDs([]har.Entry{e}, cfg); got != "" {
			t.Errorf("%s: got %q", name, got)
		}
	}
}

func TestScopeGrantedClientFromBasicAuth(t *testing.T) {
	cfg := Config{Baseline: baselineFor(t, `{"clients":{"*":{"maxScopes":["openid","profile"]},"web":{"maxScopes":["openid"]}}}`)}
	e := tokenExchange(200, `{"access_token":"x","scope":"openid profile"}`)
	e.ReqBody = "grant_type=client_credentials"
	e.ReqHeaders["authorization"] = "Basic d2ViOnNlY3JldA==" // web:secret
	if got := capIDs([]har.Entry{e}, cfg); got != "SCOPE002" {
		t.Errorf("client id should come from Basic auth: got %q", got)
	}
}

func TestParseBaselineValidation(t *testing.T) {
	for name, doc := range map[string]string{
		"typo in key":       `{"clients":{"*":{"maxScope":["openid"]}}}`,
		"missing maxScopes": `{"clients":{"*":{}}}`,
		"no clients":        `{"clients":{}}`,
		"unknown top level": `{"clients":{"*":{"maxScopes":[]}},"extra":1}`,
		"not json":          `nope`,
	} {
		if _, err := ParseBaseline([]byte(doc)); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
	if _, err := ParseBaseline([]byte(`{"clients":{"*":{"maxScopes":[]}}}`)); err != nil {
		t.Errorf("an empty maxScopes list is valid (allow nothing): %v", err)
	}
}

func TestParentDomain(t *testing.T) {
	for host, want := range map[string]string{
		"shop.example.test":  "example.test",
		"a.b.example.test":   "example.test",
		"example.test":       "example.test",
		"localhost":          "localhost",
		"10.0.0.1":           "10.0.0.1",
		"shop.example.co.uk": "example.co.uk",
	} {
		if got := parentDomain(host); got != want {
			t.Errorf("parentDomain(%q) = %q, want %q", host, got, want)
		}
	}
}
