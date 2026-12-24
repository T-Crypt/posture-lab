"""Device code login and read-only Graph fetch: protocol behavior and hygiene.

No network: every HTTP interaction goes through an injected fake opener.
"""

import json
import os

import pytest

import sdg.cli
from sdg.auth.entra import (
    AuthError,
    GraphError,
    default_since,
    device_login,
    fetch_directory_audits,
    load_cached_token,
    poll_token,
    request_device_code,
    save_token_cache,
)


class FakeOpener:
    def __init__(self, responses):
        self.responses = list(responses)
        self.requests = []

    def __call__(self, request):
        self.requests.append(request)
        if not self.responses:
            raise AssertionError("no more fake responses prepared")
        return self.responses.pop(0)


class FakeClock:
    def __init__(self):
        self.now = 0.0
        self.slept = []

    def monotonic(self):
        return self.now

    def sleep(self, seconds):
        self.slept.append(seconds)
        self.now += seconds


def device_code_response(**overrides):
    payload = {
        "device_code": "DEV-SECRET",
        "user_code": "ABC-123",
        "verification_uri": "https://microsoft.com/devicelogin",
        "expires_in": 900,
        "interval": 5,
        "message": "To sign in, use a web browser to open the provided URL and enter the code.",
    }
    payload.update(overrides)
    return 200, json.dumps(payload).encode()


def token_response(**overrides):
    payload = {"token_type": "Bearer", "expires_in": 3599, "access_token": "AT-1"}
    payload.update(overrides)
    return 200, json.dumps(payload).encode()


def pending():
    return 400, json.dumps({"error": "authorization_pending"}).encode()


# --- device code request ---


def test_request_device_code_sends_client_and_scope():
    opener = FakeOpener([device_code_response()])
    request_device_code(client_id="cid", tenant="contoso", scope="AuditLog.Read.All", opener=opener)
    request = opener.requests[0]
    assert request.full_url == "https://login.microsoftonline.com/contoso/oauth2/v2.0/devicecode"
    body = request.data.decode()
    assert "client_id=cid" in body
    assert "scope=AuditLog.Read.All" in body


def test_request_device_code_error_raises():
    opener = FakeOpener([(400, json.dumps({"error": "invalid_client"}).encode())])
    with pytest.raises(AuthError, match="invalid_client"):
        request_device_code(opener=opener)


# --- polling ---


def test_poll_waits_on_pending_then_succeeds():
    clock = FakeClock()
    opener = FakeOpener([pending(), pending(), token_response()])
    token = poll_token("cid", "common", "DEV", 5, 900, opener, clock.sleep, clock.monotonic)
    assert token["access_token"] == "AT-1"
    assert clock.slept == [5, 5]


def test_poll_declined_raises():
    opener = FakeOpener([(400, json.dumps({"error": "authorization_declined"}).encode())])
    with pytest.raises(AuthError, match="declined"):
        poll_token("cid", "common", "DEV", 5, 900, opener, lambda s: None, lambda: 0.0)


def test_poll_expired_raises():
    opener = FakeOpener([(400, json.dumps({"error": "expired_token"}).encode())])
    with pytest.raises(AuthError, match="expired"):
        poll_token("cid", "common", "DEV", 5, 900, opener, lambda s: None, lambda: 0.0)


def test_poll_times_out_past_deadline():
    clock = FakeClock()
    opener = FakeOpener([pending()] * 100)
    with pytest.raises(AuthError, match="timed out"):
        poll_token("cid", "common", "DEV", 5, 12, opener, clock.sleep, clock.monotonic)


# --- device_login orchestration and cache ---


def test_device_login_prints_code_and_caches_token(tmp_path):
    cache = tmp_path / "token.json"
    printed = []
    clock = FakeClock()
    opener = FakeOpener([device_code_response(user_code="XYZ-789"), pending(), token_response()])
    token = device_login(
        cache_path=cache, opener=opener, printer=printed.append, sleep=clock.sleep
    )
    assert token["access_token"] == "AT-1"
    assert any("XYZ-789" in line and "microsoft.com/devicelogin" in line for line in printed)
    assert cache.is_file()
    assert os.stat(cache).st_mode & 0o777 == 0o600
    cached = json.loads(cache.read_text())
    assert cached["access_token"] == "AT-1"
    assert cached["expires_at"] > 0
    # The token itself never appears in printed output.
    assert not any("AT-1" in line for line in printed)


def test_device_login_reuses_valid_cache(tmp_path):
    cache = tmp_path / "token.json"
    save_token_cache(cache, {"access_token": "CACHED", "expires_in": 3599},
                     scope="AuditLog.Read.All", client_id="cid", tenant="common")
    opener = FakeOpener([])  # any call would fail: no responses prepared
    token = device_login(cache_path=cache, opener=opener, printer=lambda line: None)
    assert token["access_token"] == "CACHED"
    assert opener.requests == []


def test_device_login_relogins_when_cache_expired(tmp_path):
    cache = tmp_path / "token.json"
    cache.write_text(json.dumps({"access_token": "OLD", "expires_at": 1.0}))
    clock = FakeClock()
    opener = FakeOpener([device_code_response(), token_response()])
    token = device_login(cache_path=cache, opener=opener, printer=lambda line: None,
                         sleep=clock.sleep)
    assert token["access_token"] == "AT-1"


def test_load_cached_token_handles_garbage(tmp_path):
    cache = tmp_path / "token.json"
    cache.write_text("not json")
    assert load_cached_token(cache) is None
    assert load_cached_token(tmp_path / "missing.json") is None


# --- graph requests ---


def test_graph_request_builds_url_and_bearer():
    opener = FakeOpener([(200, json.dumps({"value": []}).encode())])
    from sdg.auth.entra import graph_request

    graph_request("auditLogs/directoryAudits", "AT-1", {"$top": "999"}, opener)
    request = opener.requests[0]
    assert request.full_url.startswith("https://graph.microsoft.com/v1.0/auditLogs/directoryAudits")
    assert "$top=999" in request.full_url
    assert request.get_header("Authorization") == "Bearer AT-1"


def test_graph_request_401_raises():
    from sdg.auth.entra import graph_request

    opener = FakeOpener([(401, b'{"error": "expired"}')])
    with pytest.raises(GraphError, match="401"):
        graph_request("me", "AT-1", None, opener)


def test_fetch_follows_next_link():
    page1 = {
        "value": [{"id": "e1"}],
        "@odata.nextLink": "https://graph.microsoft.com/v1.0/auditLogs/directoryAudits?$skiptoken=X",
    }
    page2 = {"value": [{"id": "e2"}]}
    opener = FakeOpener([(200, json.dumps(page1).encode()), (200, json.dumps(page2).encode())])
    entries = fetch_directory_audits("AT-1", opener=opener)
    assert [e["id"] for e in entries] == ["e1", "e2"]
    assert "$skiptoken=X" in opener.requests[1].full_url


def test_fetch_respects_max_pages():
    pages = [
        (200, json.dumps({"value": [{"id": f"e{i}"}],
                         "@odata.nextLink": f"https://graph.microsoft.com/v1.0/x?$skiptoken={i}"}).encode())
        for i in range(5)
    ]
    opener = FakeOpener(pages)
    entries = fetch_directory_audits("AT-1", max_pages=2, opener=opener)
    assert len(entries) == 2
    assert len(opener.requests) == 2


def test_fetch_sends_since_filter():
    opener = FakeOpener([(200, json.dumps({"value": []}).encode())])
    fetch_directory_audits("AT-1", since="2026-12-01T00:00:00Z", opener=opener)
    assert "activityDateTime%20ge%202026-12-01T00%3A00%3A00Z" in opener.requests[0].full_url


def test_default_since_format():
    value = default_since(30)
    assert value.endswith("Z")
    assert len(value) == len("2026-12-01T00:00:00Z")


# --- CLI hygiene ---


def test_cli_fetch_writes_data_and_prints_counts_only(monkeypatch, capsys, tmp_path):
    entries = [{
        "id": "secret-entry-id",
        "category": "GroupManagement",
        "activityDisplayName": "Add member to group",
        "activityDateTime": "2026-12-20T10:00:00Z",
        "initiatedBy": {"user": {"userPrincipalName": "secret-user@client.com"}},
    }]
    monkeypatch.setattr(sdg.cli, "load_cached_token", lambda path: {"access_token": "AT-1"})
    monkeypatch.setattr(sdg.cli, "fetch_directory_audits", lambda *a, **k: entries)
    out = tmp_path / "audit.json"
    code = sdg.cli.main(["entra-fetch-audit", "--out", str(out)])
    assert code == 0
    captured = capsys.readouterr()
    assert "entries: 1" in captured.out
    assert "Add member to group=1" in captured.out
    # Client identifiers stay in the data file, never in the summary.
    assert "secret-user@client.com" not in captured.out
    assert "secret-entry-id" not in captured.out
    assert json.loads(out.read_text())["value"][0]["id"] == "secret-entry-id"


def test_cli_login_reports_without_printing_token(monkeypatch, capsys, tmp_path):
    monkeypatch.setattr(
        sdg.cli, "device_login",
        lambda **kwargs: {"access_token": "SUPER-SECRET", "expires_in": 3599},
    )
    cache = tmp_path / "token.json"
    code = sdg.cli.main(["entra-login", "--token-cache", str(cache)])
    assert code == 0
    out = capsys.readouterr().out
    assert "authenticated" in out
    assert "SUPER-SECRET" not in out