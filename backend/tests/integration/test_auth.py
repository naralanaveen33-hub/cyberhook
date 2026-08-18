"""Auth flow, RBAC and audit logging."""
import pytest

pytestmark = pytest.mark.asyncio


async def test_register_login_refresh_logout(client):
    reg = await client.post("/api/v1/auth/register", json={
        "email": "user@example.com", "username": "user1", "password": "Str0ng-Passw0rd!x",
    })
    assert reg.status_code == 201
    assert reg.json()["user"]["role"] == "viewer"

    login = await client.post("/api/v1/auth/login", json={
        "email": "user@example.com", "password": "Str0ng-Passw0rd!x",
    })
    assert login.status_code == 200
    refresh_token = login.json()["refresh_token"]

    rotated = await client.post("/api/v1/auth/refresh", json={"refresh_token": refresh_token})
    assert rotated.status_code == 200
    assert rotated.json()["refresh_token"] != refresh_token, "refresh tokens must rotate"

    reused = await client.post("/api/v1/auth/refresh", json={"refresh_token": refresh_token})
    assert reused.status_code == 401, "a used refresh token must not work twice"


async def test_weak_passwords_rejected(client):
    for password in ["short", "alllowercaseletters", "12345678901234"]:
        res = await client.post("/api/v1/auth/register", json={
            "email": f"x{password}@example.com", "username": f"u{len(password)}",
            "password": password,
        })
        assert res.status_code == 422, password


async def test_login_failure_does_not_enumerate_accounts(client):
    await client.post("/api/v1/auth/register", json={
        "email": "real@example.com", "username": "real", "password": "Str0ng-Passw0rd!x",
    })
    missing = await client.post("/api/v1/auth/login", json={
        "email": "nobody@example.com", "password": "Str0ng-Passw0rd!x",
    })
    wrong = await client.post("/api/v1/auth/login", json={
        "email": "real@example.com", "password": "Wr0ng-Passw0rd!x",
    })
    assert missing.status_code == wrong.status_code == 401
    assert missing.json()["detail"] == wrong.json()["detail"]


async def test_endpoints_require_authentication(client):
    for path in ["/api/v1/scans", "/api/v1/devices", "/api/v1/incidents", "/api/v1/alerts"]:
        assert (await client.get(path)).status_code == 401, path


async def test_viewer_cannot_scan(client):
    reg = await client.post("/api/v1/auth/register", json={
        "email": "viewer@example.com", "username": "viewer1", "password": "Str0ng-Passw0rd!x",
    })
    headers = {"Authorization": f"Bearer {reg.json()['access_token']}"}
    res = await client.post("/api/v1/scans", json={"url": "http://example.com"}, headers=headers)
    assert res.status_code == 403


async def test_analyst_cannot_reach_admin_settings(client, analyst):
    assert (await client.get("/api/v1/settings", headers=analyst)).status_code == 403
    assert (await client.get("/api/v1/settings", headers={})).status_code == 401


async def test_admin_reaches_settings_and_no_secrets_leak(client, admin):
    res = await client.get("/api/v1/settings", headers=admin)
    assert res.status_code == 200
    body = res.text.lower()
    for forbidden in ["secret_key", "service_token", "password_hash", "anthropic_api_key"]:
        assert forbidden not in body, f"{forbidden} must never be returned"


async def test_auth_events_are_audited(client, admin):
    res = await client.get("/api/v1/settings/audit", headers=admin)
    actions = {row["action"] for row in res.json()}
    assert "auth.register" in actions and "auth.login" in actions


async def test_password_change_revokes_sessions(client):
    reg = await client.post("/api/v1/auth/register", json={
        "email": "rot@example.com", "username": "rot", "password": "Str0ng-Passw0rd!x",
    })
    headers = {"Authorization": f"Bearer {reg.json()['access_token']}"}
    old_refresh = reg.json()["refresh_token"]

    changed = await client.post("/api/v1/auth/change-password", headers=headers, json={
        "current_password": "Str0ng-Passw0rd!x", "new_password": "An0ther-Passw0rd!y",
    })
    assert changed.status_code == 200
    assert (await client.post("/api/v1/auth/refresh",
                              json={"refresh_token": old_refresh})).status_code == 401
