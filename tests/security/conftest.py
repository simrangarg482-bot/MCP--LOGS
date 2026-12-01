"""Fixtures for the real-Postgres access tests: a throw-away migrated database on
a LOCAL server (same contract as the other `*_postgres` tests)."""

from __future__ import annotations

import asyncio
import uuid

import asyncpg
import pytest

from app.retrieval import embedding
from app.shared.config.settings import get_settings
from tests.database.test_roles_migration_postgres import _alembic, _dsn
from tests.security.world import EMBEDDING, App, seed


@pytest.fixture(scope="module")
def database():
    name = f"ekip_sec_{uuid.uuid4().hex[:8]}"

    async def run(sql: str) -> None:
        conn = await asyncpg.connect(_dsn("postgres"))
        try:
            await conn.execute(sql)
        finally:
            await conn.close()

    asyncio.run(run(f'CREATE DATABASE "{name}"'))
    try:
        result = _alembic(name, "upgrade", "head")
        assert result.returncode == 0, result.stderr[-3000:]
        yield name, asyncio.run(seed(name))
    finally:
        asyncio.run(run(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)'))


@pytest.fixture()
async def app(database, monkeypatch):
    name, world = database
    harness = App(name, world)

    async def embed_query(text):
        return list(EMBEDDING)

    async def embed_texts(texts):
        return [list(EMBEDDING) for _ in texts]

    monkeypatch.setattr(embedding, "embed_query", embed_query)
    monkeypatch.setattr(embedding, "embed_texts", embed_texts)
    settings = get_settings()
    monkeypatch.setattr(settings, "agent_reranking_enabled", False)
    monkeypatch.setattr(settings, "investigation_live_evidence_enabled", False)
    monkeypatch.setattr("app.agents.service.get_llm", lambda: harness.llm)
    harness.database = name
    try:
        yield harness
    finally:
        await harness.engine.dispose()
