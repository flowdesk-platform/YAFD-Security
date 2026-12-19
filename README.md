# YAFD Security

A typed Python library shared by the five [YetAnotherFlowDesk](https://github.com/maniakalochka/YetAnotherFlowDesk) applications. It validates RS256 access tokens against an issuer, a target audience and a published JWKS. The calling service enforces resource permissions and session policy.

## Use

Construct `JWKSVerifier(jwks_url, issuer, audience)` once per application, await `verify(token)` for the verified claims, then await `close()` on shutdown. Map invalid tokens to 401 and `KeyUnavailable` to 503. Known keys are cached for five minutes and may be used for up to two hours after the last successful fetch. Account for this window when rotating keys.

## Build and verify

Use Python 3.13 and uv. All tests use ephemeral signing keys and mock HTTP.

```sh
uv sync --frozen --python 3.13
uv run ruff check .
uv run ruff format --check .
uv run mypy
uv run pytest -vv --cov=yafd_security --cov-branch
uv run pre-commit run --all-files
uv build --wheel
shasum -a 256 dist/*.whl
```

Release 0.1.0 uses `yafd_security-0.1.0-py3-none-any.whl` with SHA-256
`7bc6a72be46eab5c4eaf3bebfa5149eb1a60534c0eda0e4fc1dc8251d0dcf84a`.

For updates, bump the version and regenerate the lock. Build once from a clean commit, verify a fresh installation and distribute the same wheel to all five consumers. Replace the old wheel, update vendor/SHA256SUMS, the version and path in pyproject.toml and run `uv lock` in each repository. Run the boundary check and E2E suite before advancing the integration manifest to the new source commits.
