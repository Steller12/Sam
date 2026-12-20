"""How Sam signs in to the Claude API.

Sam never needs an API key if you'd rather not create one:

* On your own computer, run ``ant auth login`` once. The Anthropic SDK finds
  that sign-in by itself, so ``sam review`` just works.
* In GitHub Actions, use Workload Identity Federation: GitHub vouches for the
  workflow run, and Anthropic gives it a short-lived token for your Console
  organization. Set ``ANTHROPIC_FEDERATION_RULE_ID`` and
  ``ANTHROPIC_ORGANIZATION_ID`` (plus ``ANTHROPIC_SERVICE_ACCOUNT_ID`` and,
  if needed, ``ANTHROPIC_WORKSPACE_ID``) and give the job ``id-token: write``.
  Sam then asks GitHub for a fresh identity token whenever the SDK needs one,
  so long reviews don't run into the token's five-minute lifetime.
* An ``ANTHROPIC_API_KEY`` still works and, if set, wins over everything else.
"""

from __future__ import annotations

import json
import os
import urllib.parse
from typing import Any, Mapping

import httpx

from .base import LLMError

AUDIENCE = "https://api.anthropic.com"
FEDERATION_VARS = (
    "ANTHROPIC_FEDERATION_RULE_ID",
    "ANTHROPIC_ORGANIZATION_ID",
)

NO_CREDENTIALS_HELP = (
    "Sam found no Claude credentials. On your own computer, run `ant auth login` once "
    "(or set ANTHROPIC_API_KEY). In GitHub Actions, either set up Workload Identity "
    "Federation (see docs/setup.md) or pass an ANTHROPIC_API_KEY secret."
)


def github_oidc_token(env: Mapping[str, str], *, http: httpx.Client | None = None, audience: str = AUDIENCE) -> str:
    """Ask the GitHub Actions runner for an OIDC token for `audience`."""
    url = env.get("ACTIONS_ID_TOKEN_REQUEST_URL")
    bearer = env.get("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
    if not url or not bearer:
        raise LLMError(
            "GitHub didn't give this job an identity token. Add `id-token: write` to the workflow's permissions."
        )
    sep = "&" if "?" in url else "?"
    full = f"{url}{sep}audience={urllib.parse.quote(audience, safe='')}"
    client = http or httpx.Client(timeout=30)
    try:
        resp = client.get(full, headers={"Authorization": f"Bearer {bearer}"})
    except httpx.HTTPError as exc:
        raise LLMError(f"Could not get an identity token from GitHub: {exc}") from exc
    finally:
        if http is None:
            client.close()
    if resp.status_code != 200:
        raise LLMError(f"GitHub refused the identity token request (HTTP {resp.status_code}).")
    try:
        value = resp.json()["value"]
    except (ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
        raise LLMError("GitHub's identity token response had no token in it.") from exc
    if not isinstance(value, str) or not value:
        raise LLMError("GitHub's identity token response had no token in it.")
    return value


def uses_github_federation(env: Mapping[str, str]) -> bool:
    """True when Sam should fetch GitHub OIDC tokens itself for federation."""
    if env.get("ANTHROPIC_API_KEY") or env.get("ANTHROPIC_AUTH_TOKEN"):
        return False
    if not all(env.get(v) for v in FEDERATION_VARS):
        return False
    # A token file or literal token set by the workflow is read by the SDK itself.
    if env.get("ANTHROPIC_IDENTITY_TOKEN_FILE") or env.get("ANTHROPIC_IDENTITY_TOKEN"):
        return False
    return bool(env.get("ACTIONS_ID_TOKEN_REQUEST_URL"))


def client_kwargs(env: Mapping[str, str] | None = None) -> dict[str, Any]:
    """Keyword arguments for `anthropic.Anthropic(...)`.

    Empty means "let the SDK find credentials itself": ANTHROPIC_API_KEY, then
    an explicit profile, then federation variables with a token file, then
    the `ant auth login` profile on disk.
    """
    env = dict(os.environ if env is None else env)
    if not uses_github_federation(env):
        return {}
    from anthropic.lib.credentials import WorkloadIdentityCredentials

    def identity_token() -> str:
        # Called by the SDK whenever it needs a new Anthropic token. GitHub's
        # identity tokens last about five minutes, so fetch a fresh one each time.
        return github_oidc_token(env)

    creds = WorkloadIdentityCredentials(
        identity_token_provider=identity_token,
        federation_rule_id=env["ANTHROPIC_FEDERATION_RULE_ID"],
        organization_id=env["ANTHROPIC_ORGANIZATION_ID"],
        service_account_id=env.get("ANTHROPIC_SERVICE_ACCOUNT_ID") or None,
        workspace_id=env.get("ANTHROPIC_WORKSPACE_ID") or None,
    )
    return {"credentials": creds}


def describe(env: Mapping[str, str] | None = None) -> str:
    """One line saying which kind of credential Sam will use (never the credential)."""
    env = dict(os.environ if env is None else env)
    if env.get("ANTHROPIC_API_KEY"):
        return "API key (ANTHROPIC_API_KEY)"
    if env.get("ANTHROPIC_AUTH_TOKEN"):
        return "access token (ANTHROPIC_AUTH_TOKEN)"
    if env.get("ANTHROPIC_PROFILE"):
        return f"sign-in profile {env['ANTHROPIC_PROFILE']!r}"
    if all(env.get(v) for v in FEDERATION_VARS):
        return "Workload Identity Federation (no key)"
    return "your `ant auth login` sign-in, if there is one"
