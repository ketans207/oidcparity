#!/usr/bin/env python3
"""Write testdata/sample.har: a small synthetic capture that trips most rule families.

Three sibling apps share one login. Two handle it well; "admin" skips PKCE and state and
asks for an extra scope. All hosts are reserved *.test names and all tokens are fake.
"""
import base64
import json
import os
from urllib.parse import quote, urlencode


def b64(obj):
    return base64.urlsafe_b64encode(json.dumps(obj, separators=(",", ":")).encode()).rstrip(b"=").decode()


def entry(t, method, url, status, headers=None, body=None, resp=None):
    e = {
        "startedDateTime": f"2026-01-01T12:00:{t:02d}.000Z",
        "request": {"method": method, "url": url,
                    "headers": [{"name": k, "value": v} for k, v in (headers or {}).items()]},
        "response": {"status": status, "headers": []},
    }
    if body:
        e["request"]["postData"] = {"mimeType": "application/x-www-form-urlencoded", "text": body}
    if resp:
        e["response"]["content"] = {"mimeType": "application/json", "text": json.dumps(resp)}
    return e


def authz(app, client, scope, strong):
    p = [("response_type", "code"), ("client_id", client),
         ("redirect_uri", f"https://{app}.example.test/callback"), ("scope", scope)]
    if strong:
        p += [("state", f"synthetic-state-{app}"), ("nonce", f"synthetic-nonce-{app}"),
              ("code_challenge", "Zm9v"), ("code_challenge_method", "S256")]
    return "https://idp.example.test/realms/main/authorize?" + urlencode(p, quote_via=quote)


forged = b64({"alg": "none", "typ": "JWT"}) + "." + b64({"sub": "test-user"}) + "."
entries = [
    entry(0, "GET", authz("shop", "web-shop", "openid profile", True), 302),
    entry(2, "GET", authz("docs", "web-docs", "openid profile", True), 302),
    entry(4, "GET", authz("admin", "web-admin", "openid profile admin", False), 302),
    entry(6, "POST", "https://idp.example.test/realms/main/token", 200,
          body="grant_type=authorization_code&client_id=web-admin&code=SYNTHETIC-CODE-0001",
          resp={"access_token": "SYNTHETIC-SECRET-0001", "token_type": "Bearer", "scope": "openid profile admin"}),
    entry(8, "GET", "https://api.example.test/v1/items?access_token=SYNTHETIC-SECRET-0002", 200),
    entry(10, "GET", "https://api.example.test/v1/me", 200, headers={"Authorization": "Bearer " + forged}),
]
har = {"log": {"version": "1.2", "creator": {"name": "synthetic-fixture", "version": "2"}, "entries": entries}}
out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "sample.har")
with open(out, "w") as f:
    json.dump(har, f, indent=2)
    f.write("\n")
print("wrote", out)
