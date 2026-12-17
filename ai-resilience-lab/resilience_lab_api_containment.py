"""Local lab API with file-backed, fail-closed containment. Not for production."""
import json
import os
from pathlib import Path
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.request import urlopen
from uuid import UUID

import jwt

ROLE = "Lab.Data.Read"
POLICY = Path(__file__).resolve().with_name("resilience_lab_containment.json")


def read_policy(path, tenant, api_id, client_id):
    policy = json.loads(path.read_text(encoding="utf-8-sig"))
    expected = {"tenant_id": tenant, "api_id": api_id, "client_id": client_id}
    if not isinstance(policy, dict) or any(policy.get(k) != v for k, v in expected.items()):
        raise ValueError("Policy scope mismatch")
    if type(policy.get("blocked")) is not bool:
        raise ValueError("Invalid policy state")
    cutoff = policy.get("min_iat")
    if type(cutoff) is not int or cutoff < 0:
        raise ValueError("Invalid issuance cutoff")
    return policy


def enforce_policy(path, tenant, api_id, client_id, issued_at):
    # The policy is checked on every authorized request. Missing or invalid
    # state fails closed; only trusted local operators may edit this file.
    try:
        policy = read_policy(path, tenant, api_id, client_id)
    except (OSError, ValueError, UnicodeError):
        return 503, "containment_policy_unavailable"
    if policy["blocked"]:
        return 403, "client_contained"
    if issued_at < policy["min_iat"]:
        return 403, "token_issued_before_recovery"
    return 200, "access_granted"


def initialize_policy(path, tenant, api_id, client_id):
    if not path.exists():
        if input("Type INITIALIZE to create the local lab policy: ").strip() != "INITIALIZE":
            raise RuntimeError("Policy initialization cancelled")
        policy = {"tenant_id": tenant, "api_id": api_id, "client_id": client_id,
                  "blocked": False, "min_iat": 0}
        # Exclusive creation prevents accidentally overwriting a blocked policy.
        with path.open("x", encoding="utf-8") as file:
            json.dump(policy, file)
            file.flush()
            os.fsync(file.fileno())
    return read_policy(path, tenant, api_id, client_id)


def read_id(prompt):
    return str(UUID(input(prompt).strip()))


def fetch_json(url):
    with urlopen(url, timeout=15) as result:
        return json.load(result)


def load_authorities(tenant):
    authorities = {}
    for version, suffix, expected_issuer in (
        ("1.0", "", f"https://sts.windows.net/{tenant}/"),
        ("2.0", "/v2.0", f"https://login.microsoftonline.com/{tenant}/v2.0"),
    ):
        metadata = fetch_json(
            f"https://login.microsoftonline.com/{tenant}{suffix}/.well-known/openid-configuration"
        )
        if metadata["issuer"] != expected_issuer:
            raise RuntimeError("Unexpected identity provider issuer")
        keys = fetch_json(metadata["jwks_uri"])["keys"]
        authorities[version] = (expected_issuer, keys)
    return authorities


def authorise(token, tenant, api_id, client_id, authorities, policy_path=POLICY):
    # Unverified claims are used only to select a PRECONFIGURED validator.
    version = jwt.decode(token, options={"verify_signature": False}).get("ver")
    if version not in authorities:
        return 401, "unsupported_token_version"
    expected_issuer, keys = authorities[version]
    header = jwt.get_unverified_header(token)
    if header.get("alg") != "RS256":
        return 401, "invalid_signature_algorithm"
    audiences = [api_id] if version == "2.0" else [api_id, f"api://{api_id}"]
    claims = None
    for jwk in keys:
        if jwk.get("kid") != header.get("kid") or jwk.get("kty") != "RSA":
            continue
        if jwk.get("use", "sig") != "sig":
            continue
        key_issuer = jwk.get("issuer")
        if key_issuer and key_issuer.replace("{tenantid}", tenant) != expected_issuer:
            continue
        try:
            claims = jwt.decode(
                token, jwt.PyJWK.from_dict(jwk).key, algorithms=["RS256"],
                audience=audiences, issuer=expected_issuer,
                options={"require": ["exp", "nbf", "iat", "aud", "iss", "tid", "ver"]},
            )
            break
        except jwt.ExpiredSignatureError:
            return 401, "token_expired"
        except jwt.InvalidTokenError:
            continue
    if claims is None or claims.get("tid") != tenant or claims.get("ver") != version:
        return 401, "invalid_token"
    caller = claims.get("azp") if version == "2.0" else claims.get("appid")
    if caller != client_id or claims.get("scp") or ROLE not in claims.get("roles", []):
        return 403, "permission_denied"
    return enforce_policy(policy_path, tenant, api_id, client_id, int(claims["iat"]))


def main():
    tenant = read_id("Tenant ID: ")
    api_id = read_id("API application ID: ")
    client_id = read_id("Client application ID: ")
    initialize_policy(POLICY, tenant, api_id, client_id)
    authorities = load_authorities(tenant)

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_GET(self):
            if self.path != "/lab":
                status, result = 404, "not_found"
            else:
                auth = self.headers.get("Authorization", "")
                if not auth.startswith("Bearer "):
                    status, result = 401, "token_required"
                else:
                    try:
                        status, result = authorise(
                            auth[7:], tenant, api_id, client_id, authorities
                        )
                    except jwt.InvalidTokenError:
                        status, result = 401, "invalid_token"
            payload = {"result": result, "utc": datetime.now(timezone.utc).isoformat()}
            if status == 200:
                payload["data"] = "synthetic lab data"
            encoded = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)
            print(f"{payload['utc']} | HTTP {status} | {result}", flush=True)

    print("Protected API ready on http://127.0.0.1:8765/lab", flush=True)
    print("Scoped resource containment policy active", flush=True)
    HTTPServer(("127.0.0.1", 8765), Handler).serve_forever()


if __name__ == "__main__":
    main()
