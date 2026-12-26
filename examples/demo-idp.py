#!/usr/bin/env python3
"""A one-person OpenID Connect provider for the demo, so the web console
can be signed in to without a real one. It approves every sign-in as the
person named on its command line, at once and with no page: discovery, an
authorization endpoint that redirects straight back with a code, a token
endpoint that checks the code's PKCE verifier and redirect URI, and a key
set. ID tokens are signed RS256 with a key made by openssl at start-up.

Never run it anywhere but loopback: anyone who can reach it signs in.

usage: demo-idp.py PORT MEMBER EMAIL "DISPLAY NAME"
"""
import base64
import hashlib
import http.server
import json
import os
import secrets
import signal
import subprocess
import sys
import tempfile
import time
import urllib.parse


def b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


class Key:
    """An RSA key held in a file only this process reads."""

    def __init__(self):
        fd, self.path = tempfile.mkstemp(prefix="relink-demo-idp-", suffix=".pem")
        os.close(fd)
        subprocess.run(["openssl", "genrsa", "-out", self.path, "2048"],
                       check=True, capture_output=True)
        out = subprocess.run(["openssl", "rsa", "-in", self.path, "-noout", "-modulus"],
                             check=True, capture_output=True, text=True).stdout
        modulus = bytes.fromhex(out.strip().split("=", 1)[1])
        self.jwk = {"kty": "RSA", "alg": "RS256", "use": "sig", "kid": "demo",
                    "n": b64url(modulus.lstrip(b"\0")), "e": b64url((65537).to_bytes(3, "big"))}

    def sign(self, claims):
        header = b64url(json.dumps({"alg": "RS256", "typ": "JWT", "kid": "demo"}).encode())
        payload = b64url(json.dumps(claims).encode())
        signing_input = f"{header}.{payload}".encode("ascii")
        sig = subprocess.run(["openssl", "dgst", "-sha256", "-sign", self.path],
                             input=signing_input, check=True, capture_output=True).stdout
        return f"{header}.{payload}.{b64url(sig)}"

    def remove(self):
        os.unlink(self.path)


class Provider(http.server.BaseHTTPRequestHandler):
    issuer = ""
    person = {}
    key = None
    # code -> (client_id, redirect_uri, code_challenge, nonce)
    codes = {}

    def log_message(self, *_):
        pass

    def reply(self, status, body, headers=()):
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(data)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        if url.path == "/.well-known/openid-configuration":
            self.reply(200, {
                "issuer": self.issuer,
                "authorization_endpoint": f"{self.issuer}/authorize",
                "token_endpoint": f"{self.issuer}/token",
                "jwks_uri": f"{self.issuer}/jwks",
                "response_types_supported": ["code"],
                "subject_types_supported": ["public"],
                "id_token_signing_alg_values_supported": ["RS256"],
                "code_challenge_methods_supported": ["S256"],
            })
        elif url.path == "/jwks":
            self.reply(200, {"keys": [self.key.jwk]})
        elif url.path == "/authorize":
            q = dict(urllib.parse.parse_qsl(url.query))
            if q.get("response_type") != "code" or q.get("code_challenge_method") != "S256" \
                    or not q.get("redirect_uri") or not q.get("code_challenge"):
                self.reply(400, {"error": "invalid_request"})
                return
            code = secrets.token_urlsafe(24)
            self.codes[code] = (q.get("client_id"), q["redirect_uri"], q["code_challenge"],
                                q.get("nonce"))
            back = q["redirect_uri"] + ("&" if "?" in q["redirect_uri"] else "?") + \
                urllib.parse.urlencode({"code": code, "state": q.get("state", "")})
            self.send_response(302)
            self.send_header("Location", back)
            self.send_header("Content-Length", "0")
            self.end_headers()
        else:
            self.reply(404, {"error": "not_found"})

    def do_POST(self):
        if urllib.parse.urlsplit(self.path).path != "/token":
            self.reply(404, {"error": "not_found"})
            return
        length = int(self.headers.get("Content-Length", "0"))
        form = dict(urllib.parse.parse_qsl(self.rfile.read(length).decode()))
        grant = self.codes.pop(form.get("code", ""), None)
        if form.get("grant_type") != "authorization_code" or grant is None:
            self.reply(400, {"error": "invalid_grant"})
            return
        client_id, redirect_uri, challenge, nonce = grant
        verifier = form.get("code_verifier", "").encode()
        if b64url(hashlib.sha256(verifier).digest()) != challenge \
                or form.get("redirect_uri") != redirect_uri:
            self.reply(400, {"error": "invalid_grant"})
            return
        now = int(time.time())
        claims = dict(self.person, iss=self.issuer, aud=client_id, iat=now, exp=now + 300)
        if nonce:
            claims["nonce"] = nonce
        self.reply(200, {"access_token": secrets.token_urlsafe(16), "token_type": "Bearer",
                         "expires_in": 300, "id_token": self.key.sign(claims)})


def main():
    if len(sys.argv) != 5:
        sys.exit(__doc__.strip().splitlines()[-1])
    port, member, email, name = sys.argv[1:]
    Provider.issuer = f"http://127.0.0.1:{port}"
    Provider.person = {"sub": f"demo-{member}", "preferred_username": member, "email": email,
                       "email_verified": True, "name": name}
    Provider.key = Key()
    server = http.server.ThreadingHTTPServer(("127.0.0.1", int(port)), Provider)
    signal.signal(signal.SIGTERM, lambda *_: (_ for _ in ()).throw(KeyboardInterrupt))
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        Provider.key.remove()


if __name__ == "__main__":
    main()
