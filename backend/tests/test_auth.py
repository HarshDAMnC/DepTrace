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
