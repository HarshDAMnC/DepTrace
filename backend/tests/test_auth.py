"""Tests for user authentication and authorization endpoints."""

import pytest
from httpx import AsyncClient


@pytest.mark.asyncio
class TestAuthAPI:
    """Authentication and JWT authorization test suite."""

    async def test_register_user_success(self, client: AsyncClient):
        payload = {
            "email": "alice@example.com",
            "username": "alice",
            "password": "Password123!",
            "role": "user",
        }
        resp = await client.post("/api/v1/auth/register", json=payload)
        assert resp.status_code == 201
        data = resp.json()
        assert "access_token" in data
        assert "refresh_token" in data
        assert data["user"]["username"] == "alice"
        assert data["user"]["email"] == "alice@example.com"
        assert data["user"]["role"] == "user"

    async def test_register_duplicate_email(self, client: AsyncClient):
        payload = {
            "email": "dup@example.com",
            "username": "user1",
            "password": "Password123!",
            "role": "user",
        }
        resp1 = await client.post("/api/v1/auth/register", json=payload)
        assert resp1.status_code == 201

        payload["username"] = "user2"
        resp2 = await client.post("/api/v1/auth/register", json=payload)
        assert resp2.status_code == 409
        assert "already registered" in resp2.json()["detail"]

    async def test_login_success(self, client: AsyncClient):
        # Register
        reg_payload = {
            "email": "bob@example.com",
            "username": "bob",
            "password": "SecretPassword!",
            "role": "user",
        }
        await client.post("/api/v1/auth/register", json=reg_payload)

        # Login with username
        login_resp = await client.post(
            "/api/v1/auth/login",
            json={"username_or_email": "bob", "password": "SecretPassword!"},
        )
        assert login_resp.status_code == 200
        data = login_resp.json()
        assert "access_token" in data
        assert data["user"]["username"] == "bob"

        # Login with email
        login_email_resp = await client.post(
            "/api/v1/auth/login",
            json={"username_or_email": "bob@example.com", "password": "SecretPassword!"},
        )
        assert login_email_resp.status_code == 200

    async def test_login_invalid_password(self, client: AsyncClient):
        reg_payload = {
            "email": "charlie@example.com",
            "username": "charlie",
            "password": "ValidPassword123",
            "role": "user",
        }
        await client.post("/api/v1/auth/register", json=reg_payload)

        login_resp = await client.post(
            "/api/v1/auth/login",
            json={"username_or_email": "charlie", "password": "WrongPassword"},
        )
        assert login_resp.status_code == 401

    async def test_get_me_profile(self, client: AsyncClient):
        reg_payload = {
            "email": "dana@example.com",
            "username": "dana",
            "password": "DanaPassword123",
            "role": "user",
        }
        reg_resp = await client.post("/api/v1/auth/register", json=reg_payload)
        token = reg_resp.json()["access_token"]

        me_resp = await client.get(
            "/api/v1/auth/me",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert me_resp.status_code == 200
        data = me_resp.json()
        assert data["username"] == "dana"
        assert data["email"] == "dana@example.com"

    async def test_get_me_unauthorized(self, client: AsyncClient):
        me_resp = await client.get("/api/v1/auth/me")
        assert me_resp.status_code == 401

    async def test_refresh_token_flow(self, client: AsyncClient):
        reg_payload = {
            "email": "evan@example.com",
            "username": "evan",
            "password": "EvanPassword123",
            "role": "user",
        }
        reg_resp = await client.post("/api/v1/auth/register", json=reg_payload)
        ref_token = reg_resp.json()["refresh_token"]

        refresh_resp = await client.post(
            "/api/v1/auth/refresh",
            json={"refresh_token": ref_token},
        )
        assert refresh_resp.status_code == 200
        new_data = refresh_resp.json()
        assert "access_token" in new_data
        assert "refresh_token" in new_data

    async def test_register_privilege_escalation_blocked(self, client: AsyncClient):
        for role in ("admin", "analyst"):
            resp = await client.post(
                "/api/v1/auth/register",
                json={
                    "email": f"{role}_evil@example.com",
                    "username": f"{role}_evil",
                    "password": "Password123!",
                    "role": role,
                },
            )
            assert resp.status_code == 403

    async def test_permissions_and_admin_role_management(
        self, client: AsyncClient, user_headers, analyst_headers, admin_headers
    ):
        guest_perms = await client.get("/api/v1/auth/permissions")
        assert guest_perms.status_code == 200
        assert guest_perms.json()["role"] == "guest"

        user_perms = await client.get("/api/v1/auth/permissions", headers=user_headers)
        assert user_perms.status_code == 200
        assert user_perms.json()["role"] == "user"

        # Non-admins cannot list users
        for hdrs in (user_headers, analyst_headers):
            forbidden = await client.get("/api/v1/auth/users", headers=hdrs)
            assert forbidden.status_code == 403

        # Admin can list users and promote user -> analyst
        users_resp = await client.get("/api/v1/auth/users", headers=admin_headers)
        assert users_resp.status_code == 200
        users = users_resp.json()
        target = next(u for u in users if u["username"] == "test_user")

        # Changing role without step-up auth must be rejected (403)
        blocked_no_stepup = await client.patch(
            f"/api/v1/auth/users/{target['id']}/role",
            headers=admin_headers,
            json={"role": "analyst"},
        )
        assert blocked_no_stepup.status_code == 403

        # Admin can promote user -> analyst after providing current_password step-up verification
        promote_resp = await client.patch(
            f"/api/v1/auth/users/{target['id']}/role",
            headers=admin_headers,
            json={"role": "analyst", "current_password": "TestPass123!"},
        )
        assert promote_resp.status_code == 200
        assert promote_resp.json()["role"] == "analyst"
