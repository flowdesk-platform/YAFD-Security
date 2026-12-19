import asyncio
import time
from typing import Any
from uuid import UUID

import httpx
import jwt


class KeyUnavailable(Exception):
    """A trusted key cannot currently be obtained; do not turn this into anonymous access."""


def decode(token: str, key: Any, issuer: str, audience: str) -> dict[str, Any]:
    header = jwt.get_unverified_header(token)
    if header.get("alg") != "RS256" or header.get("typ") != "at+jwt":
        raise jwt.InvalidTokenError("Invalid token header")
    claims = jwt.decode(
        token,
        key,
        algorithms=["RS256"],
        issuer=issuer,
        audience=audience,
        options={
            "require": [
                "sub",
                "iss",
                "aud",
                "iat",
                "exp",
                "jti",
                "sid",
                "token_use",
                "role",
                "scope",
                "identity_version",
            ]
        },
    )
    UUID(claims["sub"])
    UUID(claims["sid"])
    UUID(claims["jti"])
    if claims["token_use"] != "access" or claims["role"] not in {"user", "support", "admin"}:
        raise jwt.InvalidTokenError("Invalid access claims")
    if not isinstance(claims["scope"], str) or not isinstance(claims["identity_version"], int):
        raise jwt.InvalidTokenError("Invalid authorization claims")
    if claims["exp"] - claims["iat"] > 3600:
        raise jwt.InvalidTokenError("Invalid token lifetime")
    return claims


class JWKSVerifier:
    def __init__(
        self,
        url: str,
        issuer: str,
        audience: str,
        *,
        client: httpx.AsyncClient | None = None,
        cache_seconds: int = 300,
        stale_seconds: int = 7200,
    ) -> None:
        self.url, self.issuer, self.audience = url, issuer, audience
        self.client = client or httpx.AsyncClient(timeout=3, follow_redirects=False)
        self.cache_seconds, self.stale_seconds = cache_seconds, stale_seconds
        self.keys: dict[str, Any] = {}
        self.loaded_at = float("-inf")
        self.attempted_at = float("-inf")
        self.lock = asyncio.Lock()
        self.last_fetch_failed = False

    async def close(self) -> None:
        await self.client.aclose()

    async def refresh(self) -> None:
        async with self.lock:
            now = time.monotonic()
            if now - self.attempted_at < 5:
                return
            self.attempted_at = now
            try:
                response = await self.client.get(self.url)
                response.raise_for_status()
                body = response.json()
                keys = {}
                for item in body["keys"]:
                    if item.get("kty") != "RSA" or item.get("alg") != "RS256":
                        continue
                    if item.get("use") != "sig" or not item.get("kid"):
                        continue
                    if item["kid"] in keys or "d" in item:
                        raise ValueError("Invalid JWKS")
                    key = jwt.PyJWK.from_dict(item).key
                    if key.key_size < 2048:
                        raise ValueError("Weak RSA key")
                    keys[item["kid"]] = key
                if not keys:
                    raise ValueError("Empty JWKS")
                self.keys, self.loaded_at = keys, time.monotonic()
                self.last_fetch_failed = False
            except (httpx.HTTPError, ValueError, KeyError, TypeError, jwt.PyJWTError):
                self.last_fetch_failed = True

    async def verify(self, token: str) -> dict[str, Any]:
        header = jwt.get_unverified_header(token)
        kid = header.get("kid")
        if not isinstance(kid, str) or not 1 <= len(kid) <= 128:
            raise jwt.InvalidTokenError("Invalid kid")
        if header.get("alg") != "RS256":
            raise jwt.InvalidTokenError("Invalid algorithm")
        if kid not in self.keys or time.monotonic() - self.loaded_at >= self.cache_seconds:
            await self.refresh()
        if time.monotonic() - self.loaded_at > self.stale_seconds:
            raise KeyUnavailable()
        if kid not in self.keys:
            if self.last_fetch_failed:
                raise KeyUnavailable()
            raise jwt.InvalidTokenError("Unknown kid")
        return decode(token, self.keys[kid], self.issuer, self.audience)
