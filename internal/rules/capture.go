package rules

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"

	"github.com/ketans207/oidcparity/internal/har"
)

// authzReq is one authorization request with the fields capture rules need.
type authzReq struct {
	entry    har.Entry
	q        url.Values
	clientID string
}

func collectAuthz(entries []har.Entry) []authzReq {
	var out []authzReq
	for _, e := range entries {
		if q := authzParams(e); q != nil {
			out = append(out, authzReq{entry: e, q: q, clientID: q.Get("client_id")})
		}
	}
	return out
}

func captureRules() []CaptureRule {
	rs := make([]CaptureRule, 0, 8)
	for _, d := range consistencyDims {
		rs = append(rs, d.rule())
	}
	rs = append(rs, stateReuse, nonceReuse, scopeRequested, scopeGranted)
	return rs
}

// ---- Cross-origin consistency -------------------------------------------------

// consistencyDim is one security property compared across sibling origins.
// Higher rank means stronger handling.
type consistencyDim struct {
	id      string
	title   string
	noun    string
	names   []string // human label per rank
	applies func(q url.Values) bool
	rank    func(q url.Values) int
}

var consistencyDims = []consistencyDim{
	{
		id: "XORIG001", title: "PKCE handling differs between sibling origins", noun: "PKCE",
		names:   []string{"no PKCE", "PKCE without S256", "PKCE with S256"},
		applies: func(q url.Values) bool { return hasResponseType(q, "code") },
		rank: func(q url.Values) int {
			switch {
			case q.Get("code_challenge") == "":
				return 0
			case q.Get("code_challenge_method") != "S256":
				return 1
			}
			return 2
		},
	},
	{
		id: "XORIG002", title: "state handling differs between sibling origins", noun: "state",
		names:   []string{"no state", "state"},
		applies: func(q url.Values) bool { return true },
		rank: func(q url.Values) int {
			if q.Get("state") != "" {
				return 1
			}
			return 0
		},
	},
	{
		id: "XORIG003", title: "nonce handling differs between sibling origins", noun: "nonce",
		names: []string{"no nonce", "nonce"},
		applies: func(q url.Values) bool {
			return hasScope(q, "openid") && (hasResponseType(q, "code") || hasResponseType(q, "id_token"))
		},
		rank: func(q url.Values) int {
			if q.Get("nonce") != "" {
				return 1
			}
			return 0
		},
	},
	{
		id: "XORIG004", title: "Flow type differs between sibling origins", noun: "flow type",
		names:   []string{"implicit flow", "code flow"},
		applies: func(q url.Values) bool { return true },
		rank: func(q url.Values) int {
			if hasResponseType(q, "token") {
				return 0
			}
			return 1
		},
	},
}

type originPosture struct {
	key    string
	parent string
	first  har.Entry
	rank   int
}

func (d consistencyDim) rule() CaptureRule {
	return CaptureRule{ID: d.id, Title: d.title, Check: d.check}
}

// check groups authorization requests by the origin of their redirect_uri (the
// application that started the flow), groups origins that share a parent domain
// into sibling sets, and flags any origin whose handling is weaker than the
// strongest sibling. An origin's posture is the weakest one it was observed using.
func (d consistencyDim) check(entries []har.Entry, _ Config) []Finding {
	byOrigin := map[string]*originPosture{}
	for _, r := range collectAuthz(entries) {
		redirect := r.q.Get("redirect_uri")
		if redirect == "" || !d.applies(r.q) {
			continue
		}
		key := originOf(redirect)
		u, err := url.Parse(redirect)
		if key == "" || err != nil {
			continue
		}
		rk := d.rank(r.q)
		if p, ok := byOrigin[key]; ok {
			if rk < p.rank {
				p.rank = rk
			}
			continue
		}
		byOrigin[key] = &originPosture{key: key, parent: parentDomain(u.Hostname()), first: r.entry, rank: rk}
	}

	groups := map[string][]*originPosture{}
	for _, p := range byOrigin {
		groups[p.parent] = append(groups[p.parent], p)
	}
	parents := make([]string, 0, len(groups))
	for p := range groups {
		parents = append(parents, p)
	}
	sort.Strings(parents)

	var out []Finding
	for _, parent := range parents {
		g := groups[parent]
		if len(g) < 2 {
			continue
		}
		sort.Slice(g, func(i, j int) bool { return g[i].key < g[j].key })
		best, atBest := -1, 0
		for _, p := range g {
			switch {
			case p.rank > best:
				best, atBest = p.rank, 1
			case p.rank == best:
				atBest++
			}
		}
		sev := Low
		if atBest*2 > len(g) {
			sev = Medium // most siblings handle it the stronger way, so this one is the outlier
		}
		for _, p := range g {
			if p.rank >= best {
				continue
			}
			msg := fmt.Sprintf("%s uses %s, while %d of %d sibling origins under %s use %s. Services that share a login should handle %s the same way.",
				displayOrigin(p.key), d.names[p.rank], atBest, len(g), parent, d.names[best], d.noun)
			out = append(out, finding(d.id, sev, d.title, msg, p.first))
		}
	}
	return out
}

// ---- Reuse of state and nonce -------------------------------------------------

func reuseRule(id, title, param string) CaptureRule {
	return CaptureRule{ID: id, Title: title, Check: func(entries []har.Entry, _ Config) []Finding {
		counts := map[string]int{}
		var order []string
		later := map[string]har.Entry{}
		for _, r := range collectAuthz(entries) {
			v := r.q.Get(param)
			if v == "" {
				continue
			}
			counts[v]++
			if counts[v] == 1 {
				order = append(order, v)
			} else if counts[v] == 2 {
				later[v] = r.entry
			}
		}
		var out []Finding
		for _, v := range order {
			if counts[v] < 2 {
				continue
			}
			msg := fmt.Sprintf("The same %s value was used in %d authorization requests. It must be unguessable and unique per request. The value is not shown here.", param, counts[v])
			out = append(out, finding(id, Medium, title, msg, later[v]))
		}
		return out
	}}
}

var (
	stateReuse = reuseRule("STATE002", "state value reused across requests", "state")
	nonceReuse = reuseRule("NONCE002", "nonce value reused across requests", "nonce")
)

// ---- Scope baseline -----------------------------------------------------------

func scopeExtras(requested string, allowed map[string]bool) []string {
	var extra []string
	seen := map[string]bool{}
	for _, s := range strings.Fields(requested) {
		if !allowed[s] && !seen[s] {
			seen[s] = true
			extra = append(extra, clean(s))
		}
	}
	sort.Strings(extra)
	return extra
}

var scopeRequested = CaptureRule{
	ID:    "SCOPE001",
	Title: "Client requested scopes beyond its baseline",
	Check: func(entries []har.Entry, cfg Config) []Finding {
		if cfg.Baseline == nil {
			return nil
		}
		var out []Finding
		for _, r := range collectAuthz(entries) {
			allowed, ok := cfg.Baseline.allowed(r.clientID)
			if !ok {
				continue
			}
			if extra := scopeExtras(r.q.Get("scope"), allowed); len(extra) > 0 {
				out = append(out, finding("SCOPE001", Medium, "Client requested scopes beyond its baseline",
					fmt.Sprintf("Client %s asked for scopes its baseline does not allow: %s.", clean(r.clientID), strings.Join(extra, ", ")), r.entry))
			}
		}
		return out
	},
}

// tokenResponse extracts the client and granted scope from a successful token
// endpoint response. It never keeps or returns the token itself.
func tokenResponse(e har.Entry) (clientID, scope string, ok bool) {
	if e.Status < 200 || e.Status > 299 || e.RespBody == "" {
		return "", "", false
	}
	var body map[string]any
	if json.Unmarshal([]byte(e.RespBody), &body) != nil {
		return "", "", false
	}
	if tok, _ := body["access_token"].(string); tok == "" {
		return "", "", false
	}
	scope, _ = body["scope"].(string)
	if scope == "" {
		return "", "", false
	}
	if form, err := url.ParseQuery(e.ReqBody); err == nil {
		clientID = form.Get("client_id")
	}
	if clientID == "" {
		if auth := e.ReqHeaders["authorization"]; len(auth) > 6 && strings.EqualFold(auth[:6], "basic ") {
			if raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(auth[6:])); err == nil {
				clientID, _, _ = strings.Cut(string(raw), ":") // the secret half is discarded
			}
		}
	}
	return clientID, scope, true
}

var scopeGranted = CaptureRule{
	ID:    "SCOPE002",
	Title: "Token granted scopes beyond the client baseline",
	Check: func(entries []har.Entry, cfg Config) []Finding {
		if cfg.Baseline == nil {
			return nil
		}
		var out []Finding
		for _, e := range entries {
			clientID, scope, ok := tokenResponse(e)
			if !ok {
				continue
			}
			allowed, found := cfg.Baseline.allowed(clientID)
			if !found {
				continue
			}
			if extra := scopeExtras(scope, allowed); len(extra) > 0 {
				out = append(out, finding("SCOPE002", High, "Token granted scopes beyond the client baseline",
					fmt.Sprintf("The token endpoint granted scopes outside the baseline for client %s: %s. A stolen token would carry this extra access.", clean(clientID), strings.Join(extra, ", ")), e))
			}
		}
		return out
	},
}
