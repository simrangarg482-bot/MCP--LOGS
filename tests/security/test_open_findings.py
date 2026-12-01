"""Findings that were left open after P0-P2, now closed by later phases and kept
as ordinary tests. The data layer is faked: these are service- and SQL-level
reproductions, not database proof.

See `docs/permission-faithful-retrieval-plan.md`, section 1.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from types import SimpleNamespace as NS

import pytest
from sqlalchemy.dialects import postgresql

from app.core.graph import service as graph_service
from app.core.incidents import repository as incidents_repository
from app.core.knowledge import service as knowledge_service
from app.core.proactive import service as proactive_service
from app.ingestion import service as ingestion_service
from app.ingestion.processors.pipeline import process_document
from app.ingestion.schemas import RawDocument, ResolvedConnectorConfig
from app.retrieval.pgvector.store import PgVectorStore
from app.retrieval.schemas import AccessGrant, SearchFilters
from app.shared.config.settings import get_settings
from app.shared.schemas import ActorKind, Identity

ORG, PROJECT_B = uuid.uuid4(), uuid.uuid4()
NOW = datetime.now(UTC)


def _actor(*codes, overrides=None) -> Identity:
    user_id = uuid.uuid4()
    return Identity(
        kind=ActorKind.USER, subject=str(user_id), organization_id=ORG, user_id=user_id,
        permissions=frozenset(codes), project_permissions=overrides or {},
    )


def _returns(value):
    async def fake(*args, **kwargs):
        return value

    return fake


class _CaptureSql:
    sql = ""

    async def execute(self, statement, *args, **kwargs):
        self.sql = str(statement.compile(dialect=postgresql.dialect()))
        return NS(all=lambda: [], scalars=lambda: NS(all=lambda: []))


async def test_x13_default_search_restricts_by_project() -> None:
    """Closed in P6."""
    session = _CaptureSql()
    await PgVectorStore().lexical_search(
        session, "documentation", "x", SearchFilters(
            organization_id=ORG,
            grants=(AccessGrant(permission_code="knowledge:read", project_ids=frozenset({PROJECT_B})),),
        ), 3
    )
    assert "project_id IN" in session.sql.split("WHERE")[1]


async def test_x5_published_document_needs_project_permission(monkeypatch) -> None:
    """Closed in P7, once enforcement is on."""
    monkeypatch.setattr(get_settings(), "retrieval_access_enforcement", "enforce")
    row = NS(id=uuid.uuid4(), organization_id=ORG, project_id=PROJECT_B, status="published", deleted_at=None,
             title="t", version=1, source="jira", source_url=None, created_at=NOW, updated_at=NOW,
             acl_permission_code="knowledge:read", superseded_at=None, external_id="K-1")
    monkeypatch.setattr(knowledge_service.repository, "get_document_by_id", _returns(row))
    monkeypatch.setattr(knowledge_service.repository, "get_metadata_value", _returns(None))
    with pytest.raises(Exception, match="(?i)permission|not found"):
        await knowledge_service.get_document(None, _actor(), ORG, row.id)


async def test_x7_review_queue_honours_overrides(monkeypatch) -> None:
    """Closed in P7: the queue's query excludes the denied project (real
    PostgreSQL proof: `test_direct_reads_postgres.py`)."""
    captured: dict = {}

    async def listing(session, organization_id, **kwargs):
        captured.update(kwargs)
        return []

    monkeypatch.setattr(knowledge_service.repository, "list_proposed_documents", listing)
    monkeypatch.setattr(knowledge_service.repository, "get_metadata_values", _returns({}))
    actor = _actor("knowledge:review", overrides={PROJECT_B: frozenset()})
    assert await knowledge_service.list_proposed_documents(None, actor, ORG) == []
    sql = str(captured["readable"].compile(
        dialect=postgresql.dialect(), compile_kwargs={"literal_binds": False}
    ))
    assert "documents.project_id NOT IN" in sql


async def test_x8_graph_postmortem_needs_permission(monkeypatch) -> None:
    row = NS(id=uuid.uuid4(), organization_id=ORG, status="approved", incident_id=uuid.uuid4())
    monkeypatch.setattr(graph_service.incidents_repository, "get_postmortem_by_id", _returns(row))
    monkeypatch.setattr(
        graph_service.incidents_repository, "get_incident_by_id",
        _returns(NS(id=row.incident_id, organization_id=ORG, project_id=PROJECT_B)),
    )
    assert await graph_service._resolve_postmortem(None, _actor(), row.id) is None


async def test_x11_finding_title_matches_visible_support(monkeypatch) -> None:
    project = uuid.uuid4()
    finding = NS(id=uuid.uuid4(), organization_id=ORG, project_id=project,
                 finding_type="incident_multi_document", status="active", title="3 documents linked",
                 summary="3 documents", fingerprint="f", support_count=3, detector_name="d",
                 first_seen_at=NOW, last_seen_at=NOW, deactivated_at=None, created_at=NOW, updated_at=NOW)
    incident = NS(id=uuid.uuid4(), organization_id=ORG, project_id=project, title="x")
    statuses = {uuid.uuid4(): "published", uuid.uuid4(): "published", uuid.uuid4(): "proposed"}
    evidence = [NS(entity_type="incident", entity_id=incident.id, role="anchor_incident")] + [
        NS(entity_type="document", entity_id=i, role="supporting_document") for i in statuses
    ]

    async def document(session, document_id):
        return NS(id=document_id, organization_id=ORG, project_id=project,
                  status=statuses[document_id], deleted_at=None, title="t", superseded_at=None,
                  source="manual", external_id="m", acl_permission_code="knowledge:read")

    monkeypatch.setattr(proactive_service.repository, "get_finding", _returns(finding))
    monkeypatch.setattr(proactive_service.repository, "list_evidence", _returns(evidence))
    monkeypatch.setattr(proactive_service.incidents_repository, "get_incident_by_id", _returns(incident))
    monkeypatch.setattr(proactive_service.knowledge_repository, "get_document_by_id", document)
    monkeypatch.setattr(proactive_service.knowledge_repository, "get_metadata_value", _returns(None))
    reader = _actor("incident:read", "knowledge:read")
    detail = await proactive_service.get_finding(None, reader, finding.id)
    assert "3" not in detail.title


async def test_x12_unchanged_content_moves_to_the_right_project(monkeypatch) -> None:
    """Closed in P4 (real-PostgreSQL proof: `test_sync_postgres.py`)."""
    raw = RawDocument(source="jira", external_id="K-1", content="same text")
    connector_id = uuid.uuid4()
    existing = NS(
        id=uuid.uuid4(), content_hash=process_document(raw).content_hash, deleted_at=None,
        project_id=uuid.uuid4(), acl_permission_code=None, connector_config_id=connector_id,
    )
    corrected: dict = {}

    async def attribute(session, row, **kwargs):
        corrected.update(kwargs)

    for name, fake in (
        ("get_latest_document", _returns(existing)),
        ("lock_document_key", _returns(None)),
        ("lock_connector_status", _returns("active")),
        ("set_document_attribution", attribute),
    ):
        monkeypatch.setattr(ingestion_service.repository, name, fake)
    monkeypatch.setattr(ingestion_service.retrieval_service, "set_document_access", _returns(None))
    result = await ingestion_service._process_one_item(
        None, connector=NS(source_name="jira", normalize=lambda item: raw), raw_item={},
        resolved_config=ResolvedConnectorConfig(
            connector_config_id=connector_id, organization_id=ORG, project_id=PROJECT_B,
            source="jira", credential_ref="x",
        ),
        project_id=PROJECT_B,
    )
    assert result.documents_processed == 1 and result.chunks_embedded == 0
    assert corrected["project_id"] == PROJECT_B


async def test_x14_incremental_sync_follows_updates() -> None:
    """Closed in P4."""
    session = _CaptureSql()
    await incidents_repository.list_postmortems_for_ingestion(
        session, ORG, statuses=("approved",), since=NOW, limit=5
    )
    assert "postmortems.updated_at >=" in session.sql
