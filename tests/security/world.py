"""A two-organization, multi-project fixture world on REAL Postgres, with unique
marker strings ("canaries") in every piece of restricted content.

Real: migrations, row-level security (every application query runs as
`ekip_app`), SQL, pgvector, the services, the agent graphs, the FastAPI app and
token verification.

Faked, only because they need model downloads or paid network calls: the
embedding model (every text gets the same vector, so EVERY chunk is a dense
match -- the worst case for leakage) and the LLM (records every prompt it is
given). The cross-encoder reranker is switched off.
"""

from __future__ import annotations

import json
import math
import os
import re
import uuid
from contextlib import asynccontextmanager

import asyncpg
from langchain_core.messages import AIMessage
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.core.users import service as users_service
from app.database.session import set_tenant_context
from tests.database.test_roles_migration_postgres import _SUPER_URL, _dsn, _parts

EMBEDDING = [1.0 / math.sqrt(384)] * 384
_VECTOR = "[" + ",".join(f"{value:.8f}" for value in EMBEDDING) + "]"
QUERY = "checkout failure"

# name -> (organization, organization-level permissions, {project: permissions})
PEOPLE: dict[str, tuple[str, tuple[str, ...], dict[str, tuple[str, ...]]]] = {
    # organization-wide rights, no overrides
    "everyone": ("one", ("incident:read", "incident:write", "postmortem:write",
                         "postmortem:approve", "knowledge:review"), {}),
    # nothing organization-wide; one project
    "a_only": ("one", ("observability:read",), {"a": ("incident:read", "incident:write", "postmortem:write")}),
    # organization-wide rights with a DENY-ALL override on project B (a role with no permissions)
    "restricted_b": ("one", ("incident:read", "incident:write", "postmortem:write"), {"b": ()}),
    # organization-wide rights with an override on B that grants something unrelated
    "restricted_b_partial": ("one", ("incident:read",), {"b": ("observability:read",)}),
    # project-level access to two projects, nothing organization-wide
    "multi": ("one", ("observability:read",), {"a": ("incident:read",), "b": ("incident:read",)}),
    # a member with no incident permission at all
    "nobody": ("one", ("observability:read",), {}),
    # reads incidents; an administrator has removed knowledge:read from their role
    "incident_only": ("one", ("incident:read",), {}),
    # knowledge:read on project A only, nothing else anywhere
    "knows_a": ("one", ("observability:read",), {"a": ("observability:read",)}),
    "outsider": ("two", ("incident:read", "incident:write", "postmortem:write"), {}),
}

#: Roles an administrator has since narrowed (no knowledge:read).
NO_KNOWLEDGE_ROLES: frozenset[str] = frozenset({"org-incident_only", "org-knows_a"})

#: Markers that only someone allowed to read project B's incidents may ever see.
B_MARKERS = ("CANARY-B-INCIDENT", "CANARY-B-ROOTCAUSE", "CANARY-B-LINKEDDOC", "CANARY-B-TIMELINE")
A_MARKERS = ("CANARY-A-INCIDENT", "CANARY-A-ROOTCAUSE", "CANARY-A-LINKEDDOC")
ORPHAN_MARKER = "CANARY-ORPHAN"
OTHER_ORG_MARKER = "CANARY-C-INCIDENT"


class World:
    def __init__(self) -> None:
        self.org: dict[str, uuid.UUID] = {}
        self.project: dict[str, uuid.UUID] = {}
        self.user: dict[str, uuid.UUID] = {}
        self.incident: dict[str, uuid.UUID] = {}
        self.postmortem: dict[str, uuid.UUID] = {}
        self.document: dict[str, uuid.UUID] = {}


async def seed(database: str) -> World:
    world = World()
    conn = await asyncpg.connect(_dsn(database))
    try:
        for name in ("one", "two"):
            world.org[name] = await conn.fetchval(
                "INSERT INTO organizations (name, slug, status) VALUES ($1,$2,'active') RETURNING id",
                f"Org {name}", f"org-{name}",
            )
        for name, org, default in (
            ("default", "one", True), ("a", "one", False), ("b", "one", False), ("c", "two", True),
        ):
            world.project[name] = await conn.fetchval(
                "INSERT INTO projects (organization_id, name, is_default) VALUES ($1,$2,$3) RETURNING id",
                world.org[org], name, default,
            )

        async def role(org: str, name: str, permissions: tuple[str, ...]) -> uuid.UUID:
            # what migration c8e2f4a6b1d3 does to existing roles
            if permissions and name not in NO_KNOWLEDGE_ROLES:
                permissions = (*permissions, "knowledge:read")
            role_id = await conn.fetchval(
                "INSERT INTO roles (organization_id, name) VALUES ($1,$2) RETURNING id",
                world.org[org], name,
            )
            for code in permissions:
                await conn.execute(
                    "INSERT INTO permissions (code) VALUES ($1) ON CONFLICT (code) DO NOTHING", code
                )
                await conn.execute(
                    "INSERT INTO role_permissions SELECT $1, id FROM permissions WHERE code=$2",
                    role_id, code,
                )
            return role_id

        for name, (org, org_permissions, overrides) in PEOPLE.items():
            world.user[name] = await conn.fetchval(
                "INSERT INTO users (email, display_name, is_active, email_verified_at) "
                "VALUES ($1,$2,true,now()) RETURNING id",
                f"{name}@example.test", name,
            )
            await conn.execute(
                "INSERT INTO user_roles (user_id, organization_id, role_id) VALUES ($1,$2,$3)",
                world.user[name], world.org[org], await role(org, f"org-{name}", org_permissions),
            )
            for project, permissions in overrides.items():
                await conn.execute(
                    "INSERT INTO project_memberships (user_id, project_id, role_id) VALUES ($1,$2,$3)",
                    world.user[name], world.project[project],
                    await role(org, f"{name}-{project}", permissions),
                )

        async def incident(key: str, project: str, org: str, marker: str, status="closed") -> None:
            world.incident[key] = await conn.fetchval(
                "INSERT INTO incidents (organization_id, project_id, title, description, status, "
                "severity, reported_by) VALUES ($1,$2,$3,$4,$5,'high',$6) RETURNING id",
                world.org[org], world.project[project], f"{QUERY} {marker}",
                f"{QUERY} {marker}", status,
                world.user["everyone" if org == "one" else "outsider"],
            )

        await incident("current", "a", "one", "CANARY-A-CURRENT")
        await incident("a", "a", "one", "CANARY-A-INCIDENT")
        await incident("b", "b", "one", "CANARY-B-INCIDENT")
        await incident("c", "c", "two", OTHER_ORG_MARKER)

        for key, org, marker in (
            ("a", "one", "CANARY-A-ROOTCAUSE"), ("b", "one", "CANARY-B-ROOTCAUSE"),
        ):
            world.postmortem[key] = await conn.fetchval(
                "INSERT INTO postmortems (organization_id, incident_id, status, root_cause, "
                "action_items, generated_by) VALUES ($1,$2,'approved',$3,'[]'::jsonb,'user:x') RETURNING id",
                world.org[org], world.incident[key], f"{QUERY} {marker}",
            )

        async def document(key, *, org, source, external_id, project, content, collection, metadata):
            world.document[key] = await conn.fetchval(
                "INSERT INTO documents (organization_id, project_id, source, external_id, content_hash, "
                "title, status, version) VALUES ($1,$2,$3,$4,$5,$6,'published',1) RETURNING id",
                world.org[org], world.project[project], source, external_id, f"hash-{key}", f"doc {key}",
            )
            for meta_key, value in metadata.items():
                await conn.execute(
                    "INSERT INTO document_metadata (document_id, key, value) VALUES ($1,$2,$3)",
                    world.document[key], meta_key, value,
                )
            await conn.execute(
                f"INSERT INTO {collection} (organization_id, project_id, document_id, chunk_index, "
                "content, embedding, source_offset_start, source_offset_end) "
                "VALUES ($1,$2,$3,0,$4,$5::vector,0,10)",
                world.org[org], world.project[project], world.document[key], content, _VECTOR,
            )

        for key, org in (("a", "one"), ("b", "one"), ("c", "two")):
            marker = OTHER_ORG_MARKER if key == "c" else f"CANARY-{key.upper()}-INCIDENT"
            # Deliberately STALE attribution: indexed under the default project, as the
            # pre-fix connector did. Authorization must not depend on it.
            await document(
                f"incident-{key}", org=org, source="incidents", external_id=str(world.incident[key]),
                project="c" if key == "c" else "default", content=f"{QUERY} {marker}",
                collection="incidents_chunks", metadata={"incident_id": str(world.incident[key])},
            )
        for key in ("a", "b"):
            await document(
                f"runbook-{key}", org="one", source="runbooks",
                external_id=str(world.postmortem[key]), project="default",
                content=f"{QUERY} Root cause: CANARY-{key.upper()}-ROOTCAUSE",
                collection="documentation_chunks", metadata={"incident_id": str(world.incident[key])},
            )
            await document(
                f"linked-{key}", org="one", source="manual", external_id=f"manual-{key}",
                project=key, content=f"{QUERY} CANARY-{key.upper()}-LINKEDDOC",
                collection="documentation_chunks",
                metadata={"source_incident_id": str(world.incident[key])},
            )
        # an internal document whose incident cannot be found: must be hidden from everyone
        await document(
            "orphan", org="one", source="incidents", external_id=str(uuid.uuid4()), project="default",
            content=f"{QUERY} {ORPHAN_MARKER}", collection="incidents_chunks", metadata={},
        )
        # general (non-incident) content of project B: NOT covered until phase P6
        await document(
            "general-b", org="one", source="jira", external_id="B-1", project="b",
            content=f"{QUERY} CANARY-B-GENERAL", collection="documentation_chunks", metadata={},
        )

        # A timeline entry on a project-A incident written by the vulnerable code:
        # it carries project B's incident material.
        def evidence(key: str, marker: str) -> dict:
            return {
                "source": "postmortem", "reference": f"postmortem:{world.postmortem[key]}",
                "summary": marker, "retrieved_at": "2026-01-01T00:00:00Z",
                "metadata": {"incident_id": str(world.incident[key]),
                             "postmortem_id": str(world.postmortem[key])},
            }

        await conn.execute(
            "INSERT INTO incident_timeline (organization_id, incident_id, event_type, event_data, actor) "
            "VALUES ($1,$2,'investigation',$3::jsonb,'user:x')",
            world.org["one"], world.incident["current"],
            json.dumps({
                "evidence": [evidence("a", "CANARY-A-ROOTCAUSE"), evidence("b", "CANARY-B-TIMELINE")],
                "hypotheses": [{"description": "CANARY-B-TIMELINE hypothesis", "confidence": 0.9,
                                "supporting_evidence_ids": [f"postmortem:{world.postmortem['b']}"]}],
                "suggested_owner_team": "CANARY-B-TIMELINE team",
                "suggested_next_steps": ["CANARY-B-TIMELINE step"],
                "critique_issues": ["CANARY-B-TIMELINE issue"],
            }),
        )
    finally:
        await conn.close()
    return world


class FakeLLM:
    """Records every prompt. Answers just well enough for each agent stage to
    carry on, and echoes cited evidence so stored output reflects its input."""

    def __init__(self) -> None:
        self.prompts: list[str] = []

    def with_config(self, *args, **kwargs):
        return self

    async def ainvoke(self, messages, *args, **kwargs):
        text = "\n".join(str(getattr(m, "content", m)) for m in messages)
        self.prompts.append(text)
        if '"hypotheses"' in text:
            block = text.split("<retrieved_evidence>")[-1]
            references = re.findall(r"^\[([^\]]+)\] \(", block, flags=re.MULTILINE)
            hypothesis = {"description": "root cause seen in " + " ".join(references[:1]),
                          "confidence": 0.4, "supporting_evidence_ids": references[:1]}
            return AIMessage(content=json.dumps({
                "hypotheses": [hypothesis] if references else [],
                "suggested_owner_team": None, "suggested_next_steps": ["review"],
            }))
        if "JSON array" in text:
            return AIMessage(content="[]")
        return AIMessage(content="ok")

    @property
    def everything(self) -> str:
        return "\n".join(self.prompts)


class App:
    """Sessions as the application role: commit on success."""

    def __init__(self, database: str, world: World) -> None:
        parts = _parts(_SUPER_URL)
        url = (
            f"postgresql+asyncpg://ekip_app:{os.environ['EKIP_APP_ROLE_PASSWORD']}"
            f"@{parts.hostname}:{parts.port}/{database}"
        )
        self.engine = create_async_engine(url, connect_args={"ssl": False})
        self.sessions = async_sessionmaker(self.engine, expire_on_commit=False)
        self.world = world
        self.llm = FakeLLM()

    @asynccontextmanager
    async def scope(self):
        async with self.sessions() as session:
            try:
                yield session
                await session.commit()
            except BaseException:
                await session.rollback()
                raise

    def org_of(self, who: str) -> uuid.UUID:
        return self.world.org[PEOPLE[who][0]]

    async def identity(self, who: str):
        async with self.scope() as session:
            return await users_service.resolve_identity(session, self.world.user[who], self.org_of(who))

    async def call(self, who: str, function, *args, **kwargs):
        """`function(session, identity, *args)` as `who`, in one transaction."""
        async with self.scope() as session:
            await set_tenant_context(session, self.org_of(who))
            actor = await users_service.resolve_identity(
                session, self.world.user[who], self.org_of(who)
            )
            return await function(session, actor, *args, **kwargs)
