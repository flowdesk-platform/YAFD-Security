import json
import time
from uuid import uuid4

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from yafd_security.jwt import JWKSVerifier, KeyUnavailable, decode

ISSUER = "https://issuer.example"


@pytest.fixture
def signing():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def issue(**changes):
        now = int(time.time())
        fields = {
            "sub": str(uuid4()),
            "sid": str(uuid4()),
            "jti": str(uuid4()),
            "iat": now,
            "exp": now + 120,
            "iss": ISSUER,
            "aud": ["chat", "tickets"],
            "role": "user",
            "token_use": "access",
            "identity_version": 1,
            "scope": "chat:read",
        }
        fields.update(changes)
        return jwt.encode(fields, key, algorithm="RS256", headers={"kid": "one", "typ": "at+jwt"})

    return key.public_key(), issue


@pytest.mark.parametrize(
    "changes",
    [
        {"iss": "other"},
        {"aud": ["tickets"]},
        {"exp": 1},
        {"scope": []},
        {"token_use": "refresh"},
        {"role": "owner"},
    ],
)
def test_rejects_invalid_access(signing, changes):
    public, issue = signing
    with pytest.raises(jwt.InvalidTokenError):
        decode(issue(**changes), public, ISSUER, "chat")


async def test_verifier_cache_and_outage(signing):
    public, issue = signing
    key = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(public))
    key.update(kid="one", alg="RS256", use="sig")
    calls = []

    def respond(request):
        calls.append(request.url)
        return httpx.Response(200, json={"keys": [key]}) if len(calls) == 1 else httpx.Response(503)

    async with httpx.AsyncClient(transport=httpx.MockTransport(respond)) as http:
        v = JWKSVerifier(ISSUER + "/keys", ISSUER, "chat", client=http)
        token = issue()
        assert (await v.verify(token))["role"] == "user"
        assert (await v.verify(token))["scope"] == "chat:read"
        assert len(calls) == 1
        v.loaded_at -= v.stale_seconds + 1
        v.attempted_at -= 10
        with pytest.raises(KeyUnavailable):
            await v.verify(token)
        assert len(calls) == 2
