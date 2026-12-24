"""Microsoft Graph device code login and read-only audit fetch (adr/0006).

Protocol and permission sources, verified against live Microsoft Learn on
2026-12-23:

- OAuth 2.0 device authorization grant (page updated 2025-01-04):
  https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-device-code
  POST /{tenant}/oauth2/v2.0/devicecode with client_id and scope; poll
  /{tenant}/oauth2/v2.0/token with
  grant_type=urn:ietf:params:oauth:grant-type:device_code; expected errors
  authorization_pending / authorization_declined / expired_token /
  bad_verification_code; default user sign-in window is 15 minutes.
- List directoryAudits permissions (page updated 2025-11-03):
  https://learn.microsoft.com/en-us/graph/api/directoryaudit-list?view=graph-rest-1.0
  Least privileged delegated permission: AuditLog.Read.All (higher:
  Directory.Read.All). The signed-in user needs Reports Reader, Security
  Administrator, or Security Reader.
- List group members (page updated 2025-07-23):
  https://learn.microsoft.com/en-us/graph/api/group-list-members?view=graph-rest-1.0
  Least privileged delegated permission: GroupMember.ReadBasic.All. The
  operation is not transitive: group members can be groups, so nested
  expansion is the caller's job. In v1.0 service principals are omitted
  from the member list (known Graph issue).
- Device code via a first-party public client (verified live 2026-12-23):
  the Azure CLI client id below accepts AuditLog.Read.All against
  /organizations. The Microsoft Graph PowerShell default client id
  (615e6e7c-aa11-4402-91a1-6234967405d5, from the authentication-commands
  page updated 2026-05-06) failed: AADSTS50059 on /common and /organizations,
  AADSTS700016 in a test client tenant (app not registered there). For client
  work, register a dedicated app per the XCP-Work pattern and pass --client-id.

Hygiene (XCP-Work reference/microsoft/macos-m365-toolkit.md and adr/0006):
tokens never print, never enter the repo; the token cache lives outside the
repo with 0600 permissions; fetched client data goes to a gitignored
directory and only counts and activity names are summarized.
"""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

LOGIN_BASE = "https://login.microsoftonline.com"
GRAPH_BASE = "https://graph.microsoft.com/v1.0"
# Azure CLI first-party public client; verified live 2026-12-23 to accept
# AuditLog.Read.All device code requests against /organizations. Override
# with --client-id for a dedicated app registration.
DEFAULT_CLIENT_ID = "04b07795-8ddb-461a-bbee-02f9e1bf7b46"
DEFAULT_TENANT = "organizations"
DEFAULT_SCOPE = "AuditLog.Read.All"
DEVICE_CODE_GRANT = "urn:ietf:params:oauth:grant-type:device_code"
DEFAULT_CACHE = Path.home() / ".cache" / "posture-lab" / "entra-token.json"
CACHE_SKEW_SECONDS = 60

Opener = Callable[[urllib.request.Request], "tuple[int, bytes]"]


class AuthError(ValueError):
    """Raised when the device code login fails."""


class GraphError(ValueError):
    """Raised when a Graph request fails."""


def _urllib_open(request: urllib.request.Request) -> tuple[int, bytes]:
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


def _http(request: urllib.request.Request, opener: Opener | None) -> tuple[int, bytes]:
    return (opener or _urllib_open)(request)


def _form_post(url: str, fields: dict[str, str], opener: Opener | None) -> tuple[int, bytes]:
    data = urllib.parse.urlencode(fields).encode("utf-8")
    request = urllib.request.Request(
        url, data=data, headers={"Content-Type": "application/x-www-form-urlencoded"}
    )
    return _http(request, opener)


def _json_body(body: bytes) -> dict[str, Any]:
    try:
        parsed = json.loads(body)
    except json.JSONDecodeError:
        return {}
    return parsed if isinstance(parsed, dict) else {}


def request_device_code(
    client_id: str = DEFAULT_CLIENT_ID,
    tenant: str = DEFAULT_TENANT,
    scope: str = DEFAULT_SCOPE,
    opener: Opener | None = None,
) -> dict[str, Any]:
    """Ask the identity platform for a device and user code."""
    url = f"{LOGIN_BASE}/{tenant}/oauth2/v2.0/devicecode"
    status, body = _form_post(url, {"client_id": client_id, "scope": scope}, opener)
    payload = _json_body(body)
    if status != 200 or "device_code" not in payload:
        raise AuthError(
            f"device code request failed ({status}): "
            f"{payload.get('error', 'unknown error')} {payload.get('error_description', '')}".strip()
        )
    return payload


def poll_token(
    client_id: str,
    tenant: str,
    device_code: str,
    interval: int,
    timeout: int,
    opener: Opener | None = None,
    sleep: Callable[[float], None] = time.sleep,
    monotonic: Callable[[], float] = time.monotonic,
) -> dict[str, Any]:
    """Poll the token endpoint until the user signs in or the code expires."""
    url = f"{LOGIN_BASE}/{tenant}/oauth2/v2.0/token"
    fields = {
        "grant_type": DEVICE_CODE_GRANT,
        "client_id": client_id,
        "device_code": device_code,
    }
    deadline = monotonic() + timeout
    while True:
        status, body = _form_post(url, fields, opener)
        payload = _json_body(body)
        if status == 200 and "access_token" in payload:
            return payload
        error = payload.get("error", f"http_{status}")
        if error == "authorization_pending":
            if monotonic() > deadline:
                raise AuthError("device code login timed out before sign-in completed")
            sleep(max(interval, 1))
            continue
        if error == "authorization_declined":
            raise AuthError("user declined the device code sign-in")
        if error == "expired_token":
            raise AuthError("device code expired before sign-in")
        if error == "bad_verification_code":
            raise AuthError("device code was not recognized")
        raise AuthError(
            f"token endpoint error ({status}): {error} {payload.get('error_description', '')}".strip()
        )


def device_login(
    client_id: str = DEFAULT_CLIENT_ID,
    tenant: str = DEFAULT_TENANT,
    scope: str = DEFAULT_SCOPE,
    cache_path: Path | None = DEFAULT_CACHE,
    force: bool = False,
    opener: Opener | None = None,
    printer: Callable[[str], None] = print,
    sleep: Callable[[float], None] = time.sleep,
) -> dict[str, Any]:
    """Run the device code flow, reusing a valid cached token when present."""
    if cache_path is not None and not force:
        cached = load_cached_token(cache_path)
        if cached is not None:
            return cached
    request = request_device_code(client_id, tenant, scope, opener)
    printer(f"To sign in: open {request['verification_uri']} and enter code {request['user_code']}")
    printer(f"(sign-in window: {request.get('expires_in', 900)} seconds)")
    token = poll_token(
        client_id,
        tenant,
        request["device_code"],
        int(request.get("interval", 5)),
        int(request.get("expires_in", 900)) + 60,
        opener,
        sleep,
    )
    if cache_path is not None:
        save_token_cache(cache_path, token, scope=scope, client_id=client_id, tenant=tenant)
    return token


def save_token_cache(
    path: Path, token: dict[str, Any], scope: str, client_id: str, tenant: str
) -> None:
    """Write the token cache outside the repo with owner-only permissions."""
    payload = {
        "access_token": token["access_token"],
        "expires_at": time.time() + int(token.get("expires_in", 3600)) - CACHE_SKEW_SECONDS,
        "scope": scope,
        "client_id": client_id,
        "tenant": tenant,
        "saved_at": datetime.now(UTC).isoformat(timespec="seconds"),
    }
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    path.chmod(0o600)


def load_cached_token(path: Path | None) -> dict[str, Any] | None:
    """Return the cached token when it exists and has not expired."""
    if path is None:
        return None
    path = Path(path)
    if not path.is_file():
        return None
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return None
    if not isinstance(payload, dict):
        return None
    expires_at = payload.get("expires_at")
    if not isinstance(expires_at, (int, float)) or expires_at <= time.time():
        return None
    if not payload.get("access_token"):
        return None
    return payload


def _encode_query(params: dict[str, str]) -> str:
    """Encode an OData query string, keeping "$" literal (so $top/$filter stay readable)."""
    return "&".join(
        f"{urllib.parse.quote(str(k), safe='$')}={urllib.parse.quote(str(v), safe='$')}"
        for k, v in params.items()
    )


def graph_request(
    url_or_path: str,
    access_token: str,
    params: dict[str, str] | None = None,
    opener: Opener | None = None,
) -> dict[str, Any]:
    """GET a Graph URL (relative path or absolute nextLink) with a bearer token."""
    if url_or_path.startswith(("http://", "https://")):
        url = url_or_path
    else:
        url = f"{GRAPH_BASE}/{url_or_path.lstrip('/')}"
    if params:
        url = f"{url}?{_encode_query(params)}"
    request = urllib.request.Request(url, headers={"Authorization": f"Bearer {access_token}"})
    status, body = _http(request, opener)
    if status == 401:
        raise GraphError("graph rejected the token (401); run sdg entra-login again")
    if status != 200:
        raise GraphError(f"graph request failed ({status}): {body[:200]!r}")
    payload = _json_body(body)
    if not payload:
        raise GraphError(f"graph returned non-JSON ({status})")
    return payload


def _fetch_paginated(
    path: str,
    access_token: str,
    params: dict[str, str] | None,
    max_pages: int,
    opener: Opener | None,
) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    url: str | None = path
    for _ in range(max(1, max_pages)):
        page = graph_request(url, access_token, params, opener)
        values = page.get("value", [])
        if isinstance(values, list):
            entries.extend(v for v in values if isinstance(v, dict))
        url = page.get("@odata.nextLink") or ""
        if not url:
            break
        params = None  # nextLink carries its own query
    return entries


def fetch_directory_audits(
    access_token: str,
    since: str | None = None,
    top: int = 999,
    max_pages: int = 20,
    opener: Opener | None = None,
) -> list[dict[str, Any]]:
    """Fetch directory audit entries, following @odata.nextLink pagination.

    `since` is an ISO 8601 UTC timestamp; the API filters with
    activityDateTime ge <since> (List directoryAudits supports $filter ge).
    """
    params: dict[str, str] = {"$top": str(top)}
    if since:
        params["$filter"] = f"activityDateTime ge {since}"
    return _fetch_paginated("auditLogs/directoryAudits", access_token, params, max_pages, opener)


def fetch_ca_policies(
    access_token: str,
    top: int = 999,
    max_pages: int = 10,
    opener: Opener | None = None,
) -> list[dict[str, Any]]:
    """Fetch current Conditional Access policies (List conditionalAccessPolicies)."""
    return _fetch_paginated(
        "identity/conditionalAccess/policies", access_token, {"$top": str(top)}, max_pages, opener
    )


def fetch_group_members(
    group_id: str,
    access_token: str,
    top: int = 999,
    max_pages: int = 10,
    opener: Opener | None = None,
) -> list[dict[str, Any]]:
    """Fetch the direct members of one group (List group members).

    Least privileged delegated scope: GroupMember.ReadBasic.All. Members can
    be users, devices, service principals, or other groups; the result keeps
    @odata.type so callers can recurse into nested groups.
    """
    quoted = urllib.parse.quote(group_id, safe="")
    return _fetch_paginated(
        f"groups/{quoted}/members", access_token, {"$top": str(top)}, max_pages, opener
    )


def default_since(days: int = 30) -> str:
    """ISO 8601 UTC timestamp `days` ago; audit retention defaults to 30 days."""
    moment = datetime.now(UTC) - timedelta(days=days)
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")