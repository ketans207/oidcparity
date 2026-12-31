package rules

import (
	"net/url"
	"strings"

	"github.com/ketans207/oidcparity/internal/har"
)

var pkceMissing = Rule{
	ID:    "PKCE001",
	Title: "Authorization code request without PKCE",
	Check: func(e har.Entry) []Finding {
		q := authzParams(e)
		if q == nil || !hasResponseType(q, "code") || q.Get("code_challenge") != "" {
			return nil
		}
		return []Finding{finding("PKCE001", Medium, "Authorization code request without PKCE",
			"The authorization request has no code_challenge. Public clients (SPAs, mobile) must use PKCE; OAuth 2.1 recommends it for all clients.", e)}
	},
}

var pkcePlain = Rule{
	ID:    "PKCE002",
	Title: "PKCE without the S256 challenge method",
	Check: func(e har.Entry) []Finding {
		q := authzParams(e)
		if q == nil || !hasResponseType(q, "code") || q.Get("code_challenge") == "" || q.Get("code_challenge_method") == "S256" {
			return nil
		}
		return []Finding{finding("PKCE002", Medium, "PKCE without the S256 challenge method",
			"code_challenge_method is plain or missing (RFC 7636 defaults to plain). Plain offers little protection if the request is observed. Use S256.", e)}
	},
}

var implicitFlow = Rule{
	ID:    "FLOW001",
	Title: "Implicit flow in use",
	Check: func(e har.Entry) []Finding {
		q := authzParams(e)
		if q == nil || !hasResponseType(q, "token") {
			return nil
		}
		return []Finding{finding("FLOW001", Medium, "Implicit flow in use",
			"response_type includes token, which returns access tokens in the URL. Prefer the authorization code flow with PKCE.", e)}
	},
}

var redirectURI = Rule{
	ID:    "REDIR001",
	Title: "Risky redirect_uri value",
	Check: func(e har.Entry) []Finding {
		q := authzParams(e)
		if q == nil || q.Get("redirect_uri") == "" {
			return nil
		}
		raw := q.Get("redirect_uri")
		if strings.Contains(raw, "*") {
			return []Finding{finding("REDIR001", High, "Wildcard in redirect_uri",
				"redirect_uri contains a wildcard. Redirect URIs must be matched exactly against a registered value.", e)}
		}
		u, err := url.Parse(raw)
		if err != nil {
			return nil
		}
		host := u.Hostname()
		if u.Scheme == "http" && host != "localhost" && host != "127.0.0.1" && host != "::1" {
			return []Finding{finding("REDIR001", Medium, "Non-TLS redirect_uri",
				"redirect_uri uses http for a non-loopback host, which exposes the authorization code in transit.", e)}
		}
		return nil
	},
}

var stateMissing = Rule{
	ID:    "STATE001",
	Title: "Authorization request without state",
	Check: func(e har.Entry) []Finding {
		q := authzParams(e)
		if q == nil || q.Get("state") != "" {
			return nil
		}
		// PKCE gives some CSRF protection for the code flow, so it lowers the severity.
		sev := Medium
		if q.Get("code_challenge") != "" {
			sev = Low
		}
		return []Finding{finding("STATE001", sev, "Authorization request without state",
			"The request has no state parameter, so the client cannot tie the response to the browser session that started it (login CSRF).", e)}
	},
}

var nonceMissing = Rule{
	ID:    "NONCE001",
	Title: "OpenID Connect request without nonce",
	Check: func(e har.Entry) []Finding {
		q := authzParams(e)
		if q == nil || !hasScope(q, "openid") || q.Get("nonce") != "" {
			return nil
		}
		idToken := hasResponseType(q, "id_token")
		if !idToken && !hasResponseType(q, "code") {
			return nil
		}
		if idToken {
			return []Finding{finding("NONCE001", High, "OpenID Connect request without nonce",
				"response_type returns an ID token through the front channel, and the OpenID Connect spec requires a nonce in that case. Without it, ID tokens can be replayed.", e)}
		}
		return []Finding{finding("NONCE001", Low, "OpenID Connect request without nonce",
			"An openid code-flow request has no nonce. It is optional for this flow but recommended, because it binds the ID token to the session.", e)}
	},
}
