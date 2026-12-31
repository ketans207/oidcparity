# OIDCParity

A passive OAuth 2.0 / OpenID Connect misconfiguration scanner for captured HTTP traffic.

OAuth 2.0 and OpenID Connect are the technology behind "Sign in with Google" and most company single sign-on.
OIDCParity checks that every app sharing a login protects it equally, and flags the ones that fall short.

OIDCParity reads a HAR capture (from browser dev tools, mitmproxy, a CI test run, or any tool that exports HAR)
and flags common authentication mistakes. It never sends requests, so it is safe to run against
traffic you have already captured.

Most scanners check one request at a time. OIDCParity also looks across the whole capture:

- **Cross-origin consistency.** When several apps share one login, it flags the app that handles
  PKCE, `state`, `nonce`, or the flow type more weakly than its siblings. This is the kind of drift
  that appears when different teams build different front ends against the same identity provider.
- **Scope baselines.** Declare the most each client may request, and it flags anything over that,
  both in the request and in what the token endpoint actually granted.

> **Status:** v1.0, a research artifact. The rule set is small and interfaces may change.
>
> OIDCParity is an independent open-source project. It is not affiliated with, certified by, or endorsed by the OpenID Foundation. "OpenID" is a trademark of the OpenID Foundation.

## What it checks

| Rule | Severity | What it flags |
|------|----------|---------------|
| PKCE001 | medium | Authorization code request with no `code_challenge` |
| PKCE002 | medium | PKCE without the `S256` method (`plain`, or a missing method, which defaults to `plain`) |
| FLOW001 | medium | Implicit flow (`response_type` includes `token`) |
| REDIR001 | medium / high | `redirect_uri` with a wildcard, or plain `http` on a non-loopback host |
| STATE001 | medium / low | Authorization request with no `state` (low when PKCE is present) |
| NONCE001 | high / low | `openid` request with no `nonce` (high when an ID token returns through the front channel) |
| TOKEN001 | high | `access_token`, `id_token`, or `refresh_token` in a URL query or fragment |
| TOKEN002 | high | The same tokens leaking through the `Referer` header |
| JWT001 | critical | Bearer JWT with `alg: none` |
| JWT002 | medium | Bearer JWT missing `iss`, `aud`, or `exp` |
| JWT003 | high | Expired JWT that the server still accepted (2xx response) |
| AUD001 | medium | Token whose URL-style `aud` does not match the API it was sent to |
| AUD002 | medium | ID token (has `nonce` or `at_hash`) used as a bearer credential |
| XORIG001-004 | medium / low | PKCE, `state`, `nonce`, or flow type weaker than sibling origins |
| STATE002 / NONCE002 | medium | The same `state` or `nonce` value reused across requests |
| SCOPE001 | medium | Client requested scopes beyond its baseline (needs `-baseline`) |
| SCOPE002 | high | Token endpoint granted scopes beyond the baseline (needs `-baseline`) |

Run `oidcparity -list-rules` for the full list. JWT checks decode tokens without verifying
signatures: they look at what the client sent, not at how the server validates it.

### How cross-origin consistency works

1. Each authorization request is attributed to the origin of its `redirect_uri` (the app that started the flow).
2. Origins that share a parent domain (for example `shop.example.com` and `admin.example.com`) form a sibling set.
3. For each property, an origin is flagged if it is weaker than the strongest sibling. An origin's posture is the
   weakest one it was seen using.
4. Severity is **medium** when most siblings use the stronger approach (this origin is the outlier) and **low**
   when it is a tie or a minority (the group is inconsistent, but it is unclear which side is intended).

Limits: sibling grouping uses the last two host labels plus a short list of two-level suffixes such as `co.uk`. It is
not a full public-suffix lookup. Origins with no `redirect_uri` in the request are skipped.

## Install and run

Requires Go 1.22 or newer.

```sh
go install github.com/ketans207/oidcparity/cmd/oidcparity@latest
oidcparity -har capture.har
```

Try it on the bundled synthetic capture, with and without a scope baseline:

```sh
go run ./cmd/oidcparity -har testdata/sample.har -fail-on none
go run ./cmd/oidcparity -har testdata/sample.har -baseline examples/baseline.json -fail-on none
```

### Options

| Flag | Default | Description |
|------|---------|-------------|
| `-har` | (required) | HAR file to analyze |
| `-baseline` | | Scope baseline JSON; turns on SCOPE001 and SCOPE002 |
| `-format` | `text` | `text`, `json`, or `sarif` |
| `-fail-on` | `high` | Exit 1 if any finding is at or above this severity (`info`, `low`, `medium`, `high`, `critical`, or `none`) |
| `-list-rules` | | Print every rule and exit |
| `-version` | | Print the version |

Exit codes: `0` clean (or below threshold), `1` findings at or above the threshold, `2` usage or input error.

### Scope baseline

```json
{
  "clients": {
    "*": { "maxScopes": ["openid", "profile", "email"] },
    "kiosk": { "maxScopes": ["openid"] }
  }
}
```

- Keys are `client_id` values. `"*"` is the default for clients that are not listed.
- `maxScopes` is required. Use `[]` to allow nothing.
- A client with no entry and no `"*"` is ignored.
- Unknown fields are rejected, so a typo such as `maxScope` fails loudly instead of silently disabling a policy.
- For token responses, the client is read from the `client_id` form field or the Basic auth header (the secret half is discarded).

### CI example

```yaml
- run: oidcparity -har traffic.har -baseline scopes.json -format sarif -fail-on high > oidcparity.sarif
```

SARIF output can be uploaded to GitHub code scanning or any SARIF-aware tool.

## Safety and data handling

- Findings contain the rule, a description, and the URL **without its query string or fragment**.
  Token values, `state` values, and `nonce` values are never printed. Tests run every report format over
  the whole corpus to check this.
- HAR files often hold live credentials. Do not commit them (the repo's `.gitignore` blocks `*.har`
  except the synthetic fixtures) and do not attach real captures to issues.
- Only analyze traffic from systems you are authorized to test.
- Development and tests use only synthetic data and the reserved `.test` domains. No production systems,
  credentials, or user data were used.

## Evaluation

`testdata/corpus` holds 150 synthetic captures with labels. `testdata/gen_corpus.py` builds them by injecting
faults on purpose and recording what it injected; it never runs OIDCParity, so the labels do not depend on the
code being measured. The corpus includes hard negatives: loopback `http` redirects, expired tokens that the
server rejected, `access_token_ttl` parameters, opaque bearer tokens, apps under a different parent domain, and
error token responses.

```sh
go run ./cmd/oidcparity-eval -corpus testdata/corpus -min-f1 0.95
```

This prints per-rule precision, recall, and F1 as a Markdown table, and exits 1 if any rule falls below the
threshold. CI runs it on every change.

**How to read the results.** The corpus is written by the same author as the rules, so a perfect score means the
rules match their specifications and have not regressed. It is not evidence of accuracy on traffic from real
applications. A mutation check (deliberately breaking a rule) confirms the harness fails when it should. Accuracy
claims for real systems need captures from independent test beds; see the roadmap.

## How it relates to other tools

Several tools already cover active OAuth/OIDC testing, including the Burp extension OAUTHScan. OIDCParity is
deliberately narrower: passive, offline analysis of existing captures, with CI-friendly exit codes and SARIF output,
plus the cross-origin and baseline checks above. Use it alongside interactive testing tools, not instead of them.

## Maintenance status

OIDCParity is a research artifact released as v1.0. After release it receives best-effort fixes only, and issues
may go unanswered. Forks are welcome under the Apache 2.0 license. The repository may be archived later; it will
remain publicly readable.

## Future work

Ideas for anyone who wants to extend the tool. These are not commitments.

- Evaluation on captures from more independently built, deliberately vulnerable OAuth/OIDC test applications
- Token lifetime checks and `aud` baselines
- Public-suffix-aware sibling grouping
- A Burp Suite or mitmproxy integration that reuses the rule engine

## Development

```sh
go vet ./...
go test ./...
```

New rules live in `internal/rules`. A per-entry rule is a small function over one captured request. A rule that
needs the whole capture goes in `capture.go`. Add a unit test with synthetic data, and add the new rule's faults
and hard negatives to `testdata/gen_corpus.py` so the evaluation covers it.

## Citation

If you use OIDCParity in research, please cite it. GitHub's "Cite this repository" button uses `CITATION.cff`.

Savajiyani, K. (2026). *OIDCParity* (v1.0.0). Zenodo. https://doi.org/10.5281/zenodo.25851055

## License

Apache License 2.0. See [LICENSE](LICENSE).
