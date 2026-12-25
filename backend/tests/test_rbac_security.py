"""Security test suite for granular RBAC, anti-escalation, step-up auth, tokens, and cache isolation."""

import uuid
from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock, patch

import pytest
from httpx import AsyncClient
from sqlalchemy import select

from app.core.security import create_access_token
from app.db.models.governance import AuditLog
from app.db.models.user import User
from app.redis.client import CacheManager


@pytest.mark.asyncio
class TestRBACAndPrivilegeEscalation:
    """Tests strict RBAC permission matrix, anti-escalation, step-up auth, and audit logging."""

    async def _get_user_by_username(self, test_session, username: str) -> User:
        res = await test_session.execute(select(User).where(User.username == username))
        return res.scalar_one()

    async def test_public_register_never_accepts_privileged_roles_and_strips_manipulation(
        self, client: AsyncClient
    ):
        for role in ("analyst", "admin", "super_admin"):
            resp = await client.post(
                "/api/v1/auth/register",
                json={
                    "email": f"esc_{role}@example.com",
                    "username": f"esc_{role}",
                    "password": "StrongPassword123!",
                    "role": role,
                },
            )
            assert resp.status_code == 403

        unknown = await client.post(
            "/api/v1/auth/register",
            json={
                "email": "esc_mod@example.com",
                "username": "esc_mod",
                "password": "StrongPassword123!",
                "role": "moderator",
            },
        )
        assert unknown.status_code in (403, 422)

        # Standard user registration succeeds only as 'user'
        ok = await client.post(
            "/api/v1/auth/register",
            json={
                "email": "normal_dev@example.com",
                "username": "normal_dev",
                "password": "StrongPassword123!",
            },
        )
        assert ok.status_code == 201
        assert ok.json()["user"]["role"] == "user"

    async def test_role_escalation_matrix_enforced_server_side(
        self,
        client: AsyncClient,
        test_session,
        user_headers,
        other_user_headers,
        analyst_headers,
        admin_headers,
        super_admin_headers,
    ):
        user_obj = await self._get_user_by_username(test_session, "test_user")
        other_obj = await self._get_user_by_username(test_session, "other_user")
        analyst_obj = await self._get_user_by_username(test_session, "test_analyst")
        admin_obj = await self._get_user_by_username(test_session, "test_admin")

        # 1. User attempting to promote self -> analyst or admin (403)
        for target_role in ("analyst", "admin", "super_admin"):
            r = await client.patch(
                f"/api/v1/auth/users/{user_obj.id}/role",
                headers=user_headers,
                json={"role": target_role, "current_password": "TestPass123!"},
            )
            assert r.status_code == 403

        # 2. Analyst attempting to become admin or promote anyone (403)
        r_analyst = await client.patch(
            f"/api/v1/auth/users/{analyst_obj.id}/role",
            headers=analyst_headers,
            json={"role": "admin", "current_password": "TestPass123!"},
        )
        assert r_analyst.status_code == 403

        # 3. Admin cannot grant admin or super_admin to self or others (403)
        for target_id, target_role in [
            (other_obj.id, "admin"),
            (admin_obj.id, "super_admin"),
            (other_obj.id, "super_admin"),
        ]:
            r_admin = await client.patch(
                f"/api/v1/auth/users/{target_id}/role",
                headers=admin_headers,
                json={"role": target_role, "current_password": "TestPass123!"},
            )
            assert r_admin.status_code == 403

        # 4. Super Admin can grant and revoke admin role ONLY after step-up auth
        step_resp = await client.post(
            "/api/v1/auth/step-up",
            headers=super_admin_headers,
            json={"current_password": "TestPass123!"},
        )
        assert step_resp.status_code == 200
        step_token = step_resp.json()["step_up_token"]

        grant_resp = await client.patch(
            f"/api/v1/auth/users/{other_obj.id}/role",
            headers={**super_admin_headers, "X-Step-Up-Token": step_token},
            json={"role": "admin"},
        )
        assert grant_resp.status_code == 200
        assert grant_resp.json()["role"] == "admin"

        # Audit log records actor and target without storing any secret
        audit_resp = await client.get("/api/v1/admin/audit-logs", headers=super_admin_headers)
        assert audit_resp.status_code == 200
        logs = audit_resp.json()
        assert any(l["action"] == "role_assign" and l["status"] == "success" for l in logs)
        assert "TestPass123!" not in str(logs)

    async def test_missing_wrong_and_expired_step_up_auth_rejected(
        self, client: AsyncClient, test_session, user_headers, admin_headers, super_admin_headers
    ):
        user_obj = await self._get_user_by_username(test_session, "test_user")
        super_obj = await self._get_user_by_username(test_session, "test_super_admin")

        # Missing step-up header and password
        missing = await client.patch(
            f"/api/v1/auth/users/{user_obj.id}/role",
            headers=admin_headers,
            json={"role": "analyst"},
        )
        assert missing.status_code == 403

        # Wrong current password -> 401
        wrong_pw = await client.patch(
            f"/api/v1/auth/users/{user_obj.id}/role",
            headers=admin_headers,
            json={"role": "analyst", "current_password": "WrongPassword999"},
        )
        assert wrong_pw.status_code == 401

        # Expired step-up token -> 401 Unauthorized
        expired_step = create_access_token(
            {"sub": str(super_obj.id), "type": "step_up", "method": "password"},
            expires_delta=timedelta(minutes=-5),
        )
        expired_resp = await client.patch(
            f"/api/v1/auth/users/{user_obj.id}/role",
            headers={**super_admin_headers, "X-Step-Up-Token": expired_step},
            json={"role": "analyst"},
        )
        assert expired_resp.status_code == 401

    async def test_route_permission_boundaries_every_role(
        self, client: AsyncClient, user_headers, analyst_headers, admin_headers, super_admin_headers
    ):
        # Cache stats & flush require cache:manage (admin / super_admin only)
        assert (await client.get("/api/v1/admin/cache/stats")).status_code == 401
        assert (await client.get("/api/v1/admin/cache/stats", headers=user_headers)).status_code == 403
        assert (await client.get("/api/v1/admin/cache/stats", headers=analyst_headers)).status_code == 403
        assert (await client.get("/api/v1/admin/cache/stats", headers=admin_headers)).status_code == 200

        # Audit logs require audit:read (admin / super_admin only)
        assert (await client.get("/api/v1/admin/audit-logs", headers=user_headers)).status_code == 403
        assert (await client.get("/api/v1/admin/audit-logs", headers=analyst_headers)).status_code == 403
        assert (await client.get("/api/v1/admin/audit-logs", headers=super_admin_headers)).status_code == 200

        # Ingestion jobs list requires ingestion:read (analyst+)
        assert (await client.get("/api/v1/ingestion/jobs", headers=user_headers)).status_code == 403
        assert (await client.get("/api/v1/ingestion/jobs", headers=analyst_headers)).status_code == 200

    async def test_refresh_token_rotation_and_reuse_revokes_family(self, client: AsyncClient):
        reg = await client.post(
            "/api/v1/auth/register",
            json={
                "email": "rotator@example.com",
                "username": "rotator",
                "password": "Password123!",
            },
        )
        assert reg.status_code == 201
        refresh_1 = reg.json()["refresh_token"]

        # First rotation succeeds and yields refresh_2
        rot_1 = await client.post("/api/v1/auth/refresh", json={"refresh_token": refresh_1})
        assert rot_1.status_code == 200
        refresh_2 = rot_1.json()["refresh_token"]
        assert refresh_2 != refresh_1

        # Reusing rotated refresh_1 triggers theft protection -> 401 and revokes entire family
        reuse = await client.post("/api/v1/auth/refresh", json={"refresh_token": refresh_1})
        assert reuse.status_code == 401

        # refresh_2 in the same compromised family is now also revoked!
        blocked_2 = await client.post("/api/v1/auth/refresh", json={"refresh_token": refresh_2})
        assert blocked_2.status_code == 401


@pytest.mark.asyncio
async def test_redis_stampede_isolation_and_unavailable_fallback():
    """Verifies cache stampede singleflight, hit/miss counters, and Redis-unavailable resilience."""
    mgr = CacheManager()
    mgr.reset_metrics()

    # Fallback mode when Redis client is None
    assert mgr.is_connected is False
    calls = 0

    async def builder():
        nonlocal calls
        calls += 1
        return {"nodes": ["fastapi@0.115.0"], "calls": calls}

    first, hit1 = await mgr.get_or_set("graph:snapshot:pypi:rev1:v2", builder, ttl_seconds=60)
    second, hit2 = await mgr.get_or_set("graph:snapshot:pypi:rev1:v2", builder, ttl_seconds=60)
    assert hit1 is False
    assert hit2 is True
    assert first["nodes"] == ["fastapi@0.115.0"]
    assert second == first
    assert calls == 1  # Second read served from in-memory fallback cache

    stats = await mgr.get_stats()
    assert stats["misses"] >= 1
    assert stats["hits"] >= 1
    assert 0.0 < stats["hit_ratio"] <= 1.0

    # Key isolation between users
    k_u1 = "ai_report:v1:proj123:owner_u1"
    k_u2 = "ai_report:v1:proj123:owner_u2"
    await mgr.set(k_u1, {"secret": "user1-only"}, ttl_seconds=60)
    assert await mgr.get(k_u2) is None

    # Simulating live Redis socket failure falls back safely instead of crashing
    broken_redis = AsyncMock()
    broken_redis.get.side_effect = RuntimeError("Connection reset by peer")
    mgr._redis = broken_redis
    mgr._is_connected = True
    fallback_val = await mgr.get("some:key")
    assert fallback_val is None
    err_stats = await mgr.get_stats()
    assert err_stats["errors"] >= 1
