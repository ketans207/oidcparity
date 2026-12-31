package rules

import (
	"encoding/base64"
	"encoding/json"
	"strings"

	"github.com/ketans207/oidcparity/internal/har"
)

// bearerJWT extracts and decodes an unverified JWT from the Authorization header.
// It returns ok=false for missing, opaque, or malformed tokens.
func bearerJWT(e har.Entry) (header, claims map[string]any, ok bool) {
	auth := e.ReqHeaders["authorization"]
	if len(auth) < 8 || !strings.EqualFold(auth[:7], "bearer ") {
		return nil, nil, false
	}
	parts := strings.Split(strings.TrimSpace(auth[7:]), ".")
	if len(parts) != 3 {
		return nil, nil, false
	}
	decode := func(seg string) map[string]any {
		b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(seg, "="))
		if err != nil {
			return nil
		}
		var m map[string]any
		if json.Unmarshal(b, &m) != nil {
			return nil
		}
		return m
	}
	header, claims = decode(parts[0]), decode(parts[1])
	if header == nil || claims == nil {
		return nil, nil, false
	}
	return header, claims, true
}

var jwtAlgNone = Rule{
	ID:    "JWT001",
	Title: "JWT uses alg none",
	Check: func(e har.Entry) []Finding {
		h, _, ok := bearerJWT(e)
		if !ok {
			return nil
		}
		if alg, _ := h["alg"].(string); strings.EqualFold(alg, "none") {
			return []Finding{finding("JWT001", Critical, "JWT uses alg none",
				"An unsigned token (alg none) was sent as a bearer token. If the API accepts it, anyone can forge tokens.", e)}
		}
		return nil
	},
}

var jwtMissingClaims = Rule{
	ID:    "JWT002",
	Title: "JWT missing recommended claims",
	Check: func(e har.Entry) []Finding {
		_, c, ok := bearerJWT(e)
		if !ok {
			return nil
		}
		var missing []string
		for _, name := range []string{"iss", "aud", "exp"} {
			if _, present := c[name]; !present {
				missing = append(missing, name)
			}
		}
		if len(missing) == 0 {
			return nil
		}
		return []Finding{finding("JWT002", Medium, "JWT missing recommended claims",
			"The bearer token is missing these claims: "+strings.Join(missing, ", ")+". Resource servers need them to validate issuer, audience, and lifetime.", e)}
	},
}

var jwtExpiredAccepted = Rule{
	ID:    "JWT003",
	Title: "Expired JWT accepted",
	Check: func(e har.Entry) []Finding {
		_, c, ok := bearerJWT(e)
		if !ok || e.Started.IsZero() || e.Status < 200 || e.Status > 299 {
			return nil
		}
		exp, isNum := c["exp"].(float64)
		if !isNum || float64(e.Started.Unix()) <= exp {
			return nil
		}
		return []Finding{finding("JWT003", High, "Expired JWT accepted",
			"The token's exp claim was in the past at request time, yet the server answered with a success status.", e)}
	},
}

// audiences returns the aud claim as a list of strings (it may be a string or an array).
func audiences(claims map[string]any) []string {
	switch v := claims["aud"].(type) {
	case string:
		return []string{v}
	case []any:
		var out []string
		for _, x := range v {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func isURLish(s string) bool {
	return strings.HasPrefix(s, "https://") || strings.HasPrefix(s, "http://")
}

var jwtAudMismatch = Rule{
	ID:    "AUD001",
	Title: "JWT audience does not match the API it was sent to",
	Check: func(e har.Entry) []Finding {
		_, c, ok := bearerJWT(e)
		if !ok {
			return nil
		}
		var urlAuds []string
		for _, a := range audiences(c) {
			if isURLish(a) {
				urlAuds = append(urlAuds, a)
			}
		}
		// Only URL-style audiences can be compared to a request host. Opaque
		// identifiers such as client IDs or api:// names are skipped to avoid noise.
		if len(urlAuds) == 0 {
			return nil
		}
		reqOrigin := originOf(e.URL)
		for _, a := range urlAuds {
			if originOf(a) == reqOrigin {
				return nil
			}
		}
		return []Finding{finding("AUD001", Medium, "JWT audience does not match the API it was sent to",
			"The token's aud claim names other resource servers, but it was presented to this one. If this API accepts it, tokens issued for one service can be replayed against another.", e)}
	},
}

var idTokenAsBearer = Rule{
	ID:    "AUD002",
	Title: "ID token used as a bearer credential",
	Check: func(e har.Entry) []Finding {
		_, c, ok := bearerJWT(e)
		if !ok {
			return nil
		}
		_, hasNonce := c["nonce"]
		_, hasAtHash := c["at_hash"]
		if !hasNonce && !hasAtHash {
			return nil
		}
		return []Finding{finding("AUD002", Medium, "ID token used as a bearer credential",
			"The bearer token carries nonce or at_hash claims, which only ID tokens have. ID tokens prove who signed in to the client; they are not meant to authorize API calls.", e)}
	},
}
