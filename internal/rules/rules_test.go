package rules

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/ketans207/oidcparity/internal/har"
)

func jwtWith(header, claims map[string]any) string {
	enc := func(m map[string]any) string {
		b, _ := json.Marshal(m)
		return base64.RawURLEncoding.EncodeToString(b)
	}
	return enc(header) + "." + enc(claims) + ".sig"
}

func entry(url string) har.Entry {
	return har.Entry{URL: url, Status: 200, ReqHeaders: map[string]string{}, RespHeaders: map[string]string{}}
}

func ids(fs []Finding) string {
	var out []string
	for _, f := range fs {
		out = append(out, f.RuleID)
	}
	return strings.Join(out, ",")
}

const authz = "https://idp.example.test/authorize?response_type=code&client_id=app1&state=s1"

const good = "&code_challenge=abc&code_challenge_method=S256"

func TestPKCE(t *testing.T) {
	if got := ids(Run([]har.Entry{entry(authz)}, All())); got != "PKCE001" {
		t.Errorf("missing PKCE: got %q", got)
	}
	ok := entry(authz + good)
	if got := ids(Run([]har.Entry{ok}, All())); got != "" {
		t.Errorf("S256 PKCE should be clean: got %q", got)
	}
	plain := entry(authz + "&code_challenge=abc&code_challenge_method=plain")
	if got := ids(Run([]har.Entry{plain}, All())); got != "PKCE002" {
		t.Errorf("plain PKCE: got %q", got)
	}
}

func TestImplicitFlow(t *testing.T) {
	e := entry("https://idp.example.test/authorize?response_type=token&client_id=app1&state=s1")
	if got := ids(Run([]har.Entry{e}, All())); got != "FLOW001" {
		t.Errorf("got %q", got)
	}
}

func TestRedirectURI(t *testing.T) {
	wild := entry(authz + good + "&redirect_uri=https%3A%2F%2F*.example.test%2Fcb")
	if got := ids(Run([]har.Entry{wild}, All())); got != "REDIR001" {
		t.Errorf("wildcard: got %q", got)
	}
	plainHTTP := entry(authz + good + "&redirect_uri=http%3A%2F%2Fapp.example.test%2Fcb")
	if got := ids(Run([]har.Entry{plainHTTP}, All())); got != "REDIR001" {
		t.Errorf("http: got %q", got)
	}
	loop := entry(authz + good + "&redirect_uri=http%3A%2F%2Flocalhost%3A3000%2Fcb")
	if got := ids(Run([]har.Entry{loop}, All())); got != "" {
		t.Errorf("localhost should be allowed: got %q", got)
	}
}

func TestTokenInURLNeverLeaksIntoFinding(t *testing.T) {
	e := entry("https://api.example.test/v1/items?access_token=SECRETVALUE123")
	fs := Run([]har.Entry{e}, All())
	if ids(fs) != "TOKEN001" {
		t.Fatalf("got %q", ids(fs))
	}
	f := fs[0]
	for _, s := range []string{f.URL, f.Message, f.Title} {
		if strings.Contains(s, "SECRETVALUE123") {
			t.Errorf("finding leaks token value: %q", s)
		}
	}
	if strings.Contains(f.URL, "?") {
		t.Errorf("finding URL kept its query string: %q", f.URL)
	}
}

func TestTokenInFragmentAndReferer(t *testing.T) {
	e := entry("https://app.example.test/cb#id_token=abc.def.ghi")
	if got := ids(Run([]har.Entry{e}, All())); got != "TOKEN001" {
		t.Errorf("fragment: got %q", got)
	}
	r := entry("https://cdn.example.test/lib.js")
	r.ReqHeaders["referer"] = "https://app.example.test/page?access_token=xyz"
	if got := ids(Run([]har.Entry{r}, All())); got != "TOKEN002" {
		t.Errorf("referer: got %q", got)
	}
}

func TestJWTRules(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)

	none := entry("https://api.example.test/v1/me")
	none.ReqHeaders["authorization"] = "Bearer " + jwtWith(
		map[string]any{"alg": "none"},
		map[string]any{"iss": "i", "aud": "a", "exp": float64(now.Unix() + 3600)})
	none.Started = now
	if got := ids(Run([]har.Entry{none}, All())); got != "JWT001" {
		t.Errorf("alg none: got %q", got)
	}

	thin := entry("https://api.example.test/v1/me")
	thin.ReqHeaders["authorization"] = "Bearer " + jwtWith(
		map[string]any{"alg": "RS256"}, map[string]any{"sub": "u1"})
	thin.Started = now
	if got := ids(Run([]har.Entry{thin}, All())); got != "JWT002" {
		t.Errorf("missing claims: got %q", got)
	}

	expired := entry("https://api.example.test/v1/me")
	expired.ReqHeaders["authorization"] = "Bearer " + jwtWith(
		map[string]any{"alg": "RS256"},
		map[string]any{"iss": "i", "aud": "a", "exp": float64(now.Unix() - 60)})
	expired.Started = now
	if got := ids(Run([]har.Entry{expired}, All())); got != "JWT003" {
		t.Errorf("expired accepted: got %q", got)
	}
	expired.Status = 401
	if got := ids(Run([]har.Entry{expired}, All())); got != "" {
		t.Errorf("expired but rejected should be clean: got %q", got)
	}
}

func TestOpaqueBearerIgnored(t *testing.T) {
	e := entry("https://api.example.test/v1/me")
	e.ReqHeaders["authorization"] = "Bearer opaque-token-value"
	if got := ids(Run([]har.Entry{e}, All())); got != "" {
		t.Errorf("opaque token should be ignored: got %q", got)
	}
}

func TestPKCEMissingMethodDefaultsToPlain(t *testing.T) {
	e := entry(authz + "&code_challenge=abc")
	if got := ids(Run([]har.Entry{e}, All())); got != "PKCE002" {
		t.Errorf("challenge without method: got %q", got)
	}
}

func TestStateAndNonce(t *testing.T) {
	noState := entry("https://idp.example.test/authorize?response_type=code&client_id=app1" + good)
	if got := ids(Run([]har.Entry{noState}, All())); got != "STATE001" {
		t.Errorf("missing state: got %q", got)
	}
	if fs := Run([]har.Entry{noState}, All()); fs[0].Severity != Low {
		t.Errorf("state missing with PKCE should be low, got %s", fs[0].Severity)
	}

	oidcCode := entry(authz + good + "&scope=openid%20profile")
	fs := Run([]har.Entry{oidcCode}, All())
	if ids(fs) != "NONCE001" || fs[0].Severity != Low {
		t.Errorf("openid code flow without nonce: got %q %v", ids(fs), fs)
	}

	hybrid := entry("https://idp.example.test/authorize?response_type=code%20id_token&client_id=app1&state=s1&scope=openid" + good)
	fs = Run([]har.Entry{hybrid}, All())
	if ids(fs) != "NONCE001" || fs[0].Severity != High {
		t.Errorf("hybrid without nonce should be high: got %q %v", ids(fs), fs)
	}

	withNonce := entry(authz + good + "&scope=openid&nonce=n1")
	if got := ids(Run([]har.Entry{withNonce}, All())); got != "" {
		t.Errorf("nonce present should be clean: got %q", got)
	}

	// Not an OIDC request, so no nonce is expected.
	oauthOnly := entry(authz + good + "&scope=profile")
	if got := ids(Run([]har.Entry{oauthOnly}, All())); got != "" {
		t.Errorf("non-openid request should not need nonce: got %q", got)
	}
}

func bearerEntry(url string, claims map[string]any) har.Entry {
	e := entry(url)
	e.ReqHeaders["authorization"] = "Bearer " + jwtWith(map[string]any{"alg": "RS256"}, claims)
	e.Started = time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	return e
}

func goodClaims() map[string]any {
	return map[string]any{"iss": "i", "aud": "orders-api", "exp": float64(time.Date(2026, 1, 1, 13, 0, 0, 0, time.UTC).Unix())}
}

func TestAudienceMismatch(t *testing.T) {
	c := goodClaims()
	c["aud"] = "https://billing.example.test/"
	e := bearerEntry("https://api.example.test/v1/me", c)
	if got := ids(Run([]har.Entry{e}, All())); got != "AUD001" {
		t.Errorf("mismatched URL aud: got %q", got)
	}

	c["aud"] = []any{"https://billing.example.test/", "https://api.example.test"}
	e = bearerEntry("https://api.example.test/v1/me", c)
	if got := ids(Run([]har.Entry{e}, All())); got != "" {
		t.Errorf("array containing the right origin should be clean: got %q", got)
	}

	// Opaque audiences cannot be compared to a host, so they are skipped.
	e = bearerEntry("https://api.example.test/v1/me", goodClaims())
	if got := ids(Run([]har.Entry{e}, All())); got != "" {
		t.Errorf("opaque aud should be skipped: got %q", got)
	}

	// Default ports must not cause false mismatches.
	c["aud"] = "https://api.example.test:443/"
	e = bearerEntry("https://api.example.test/v1/me", c)
	if got := ids(Run([]har.Entry{e}, All())); got != "" {
		t.Errorf("explicit default port should match: got %q", got)
	}
}

func TestIDTokenAsBearer(t *testing.T) {
	c := goodClaims()
	c["nonce"] = "n1"
	e := bearerEntry("https://api.example.test/v1/me", c)
	if got := ids(Run([]har.Entry{e}, All())); got != "AUD002" {
		t.Errorf("id token as bearer: got %q", got)
	}
}
