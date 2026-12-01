"""Tests for `app.ingestion.connectors.incidents` -- audit finding 6's
`IncidentsConnector`. Mirrors `tests/ingestion/connectors/test_runbooks.py`'s
style: monkeypatches `incidents_reads.list_incidents_for_ingestion` and
`session_scope` rather than hitting a real database.
"""

from __future__ import annotations

import json
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone

import pytest

from app.core.incidents.schemas import Incident
from app.ingestion.connectors import incidents as incidents_module
from app.ingestion.connectors.cursors import decode_cursor, encode_cursor
from app.ingestion.connectors.incidents import IncidentsConnector, _IncidentsClient
from app.ingestion.schemas import ResolvedConnectorConfig
from app.shared.schemas import Identity


def _incident(
    organization_id: uuid.UUID,
    *,
    status: str = "closed",
    severity: str = "high",
    title: str = "Checkout returning 500 errors",
    description: str = "Customers could not complete checkout for ~40 minutes.",
) -> Incident:
    now = datetime.now(timezone.utc)
    return Incident(
        id=uuid.uuid4(),
        organization_id=organization_id,
        project_id=uuid.uuid4(),
        title=title,
        description=description,
        status=status,
        severity=severity,
        owner_team=None,
        reported_by=uuid.uuid4(),
        resolved_at=now,
        created_at=now,
        updated_at=now,
    )


class _FakeSession:
    """Minimal stand-in for `AsyncSession`. `fetch_batch` calls
    `set_tenant_context(session, ...)` before doing anything else, which
    issues one `session.execute(...)` -- the only thing ever called on this
    fake. Every RLS-protected read past that point goes through the
    separately-monkeypatched `list_incidents_for_ingestion`, which
    ignores `session` entirely, so nothing else here needs to be real.
    """

    async def execute(self, *args, **kwargs) -> None:
        return None


def _patch_session_scope(monkeypatch) -> None:
    @asynccontextmanager
    async def fake_session_scope():
        yield _FakeSession()

    monkeypatch.setattr(incidents_module, "session_scope", fake_session_scope)


# --- authenticate --------------------------------------------------------------


@pytest.mark.asyncio
async def test_authenticate_builds_client_with_no_network_call() -> None:
    connector = IncidentsConnector()
    organization_id = uuid.uuid4()
    config = ResolvedConnectorConfig(
        connector_config_id=uuid.uuid4(),
        organization_id=organization_id,
        project_id=None,
        source="incidents",
        credential_ref="unused",
        config={},
    )

    client = await connector.authenticate(config)

    assert client.organization_id == organization_id
    assert isinstance(client.actor, Identity)
    assert client.actor.audit_tag == "agent:ingestion_worker"


# --- fetch_batch -----------------------------------------------------------------


@pytest.mark.asyncio
async def test_fetch_batch_pairs_incident_with_root_cause(monkeypatch) -> None:
    _patch_session_scope(monkeypatch)
    organization_id = uuid.uuid4()
    incident = _incident(organization_id)

    async def fake_list(session, org_id, *, since, after, limit):
        assert org_id == organization_id
        assert after is None
        return [(incident, "A null pointer in the checkout handler.", incident.updated_at)]

    monkeypatch.setattr(
        incidents_module.incidents_reads, "list_incidents_for_ingestion", fake_list
    )

    connector = IncidentsConnector()
    client = _IncidentsClient(
        organization_id=organization_id,
        actor=Identity.for_agent("ingestion_worker", organization_id),
    )

    result = await connector.fetch_batch(client, since=None, cursor=None)

    assert len(result.items) == 1
    assert result.items[0]["id"] == str(incident.id)
    assert result.items[0]["root_cause"] == "A null pointer in the checkout handler."
    assert result.has_more is False
    assert result.next_cursor is None


@pytest.mark.asyncio
async def test_fetch_batch_handles_incident_with_no_resolution(monkeypatch) -> None:
    """Requirement 8: incidents without a resolution must still be fetched
    (and, downstream, still indexed) -- `root_cause` is simply `None`.
    """
    _patch_session_scope(monkeypatch)
    organization_id = uuid.uuid4()
    incident = _incident(organization_id, status="open")

    async def fake_list(session, org_id, *, since, after, limit):
        return [(incident, None, incident.updated_at)]

    monkeypatch.setattr(
        incidents_module.incidents_reads, "list_incidents_for_ingestion", fake_list
    )

    connector = IncidentsConnector()
    client = _IncidentsClient(
        organization_id=organization_id,
        actor=Identity.for_agent("ingestion_worker", organization_id),
    )

    result = await connector.fetch_batch(client, since=None, cursor=None)

    assert result.items[0]["root_cause"] is None


@pytest.mark.asyncio
async def test_fetch_batch_full_page_advances_the_cursor(monkeypatch) -> None:
    _patch_session_scope(monkeypatch)
    organization_id = uuid.uuid4()
    pairs = [  # exactly _PAGE_SIZE
        (item, None, item.updated_at) for item in (_incident(organization_id) for _ in range(50))
    ]

    async def fake_list(session, org_id, *, since, after, limit):
        return pairs

    monkeypatch.setattr(
        incidents_module.incidents_reads, "list_incidents_for_ingestion", fake_list
    )

    connector = IncidentsConnector()
    client = _IncidentsClient(
        organization_id=organization_id,
        actor=Identity.for_agent("ingestion_worker", organization_id),
    )

    result = await connector.fetch_batch(client, since=None, cursor=None)

    assert result.has_more is True
    last, _root_cause, modified = pairs[-1]
    assert decode_cursor(result.next_cursor) == (modified, last.id)


@pytest.mark.asyncio
async def test_fetch_batch_resumes_from_cursor(monkeypatch) -> None:
    _patch_session_scope(monkeypatch)
    organization_id = uuid.uuid4()
    captured: dict[str, object] = {}

    async def fake_list(session, org_id, *, since, after, limit):
        captured["after"] = after
        return []

    monkeypatch.setattr(
        incidents_module.incidents_reads, "list_incidents_for_ingestion", fake_list
    )

    connector = IncidentsConnector()
    client = _IncidentsClient(
        organization_id=organization_id,
        actor=Identity.for_agent("ingestion_worker", organization_id),
    )
    position = (datetime(2026, 7, 1, tzinfo=timezone.utc), uuid.uuid4())
    cursor = encode_cursor(*position)

    result = await connector.fetch_batch(client, since=None, cursor=cursor)

    assert captured["after"] == position
    assert result.items == []
    assert result.has_more is False
    assert result.next_cursor is None


# --- normalize ---------------------------------------------------------------


def test_normalize_with_root_cause_includes_resolution() -> None:
    connector = IncidentsConnector()
    organization_id = uuid.uuid4()
    incident = _incident(organization_id)
    raw_item = {
        **incident.model_dump(mode="json"),
        "root_cause": "A null pointer in the checkout handler.",
    }

    doc = connector.normalize(raw_item)

    assert doc.source == "incidents"
    assert doc.external_id == str(incident.id)
    assert doc.title == incident.title
    assert incident.title in doc.content
    assert incident.description in doc.content
    assert "Resolution: A null pointer in the checkout handler." in doc.content
    assert doc.source_url == f"/incidents/{incident.id}"
    assert doc.metadata["incident_id"] == str(incident.id)
    assert doc.metadata["status"] == incident.status
    assert doc.metadata["severity"] == incident.severity


def test_normalize_without_root_cause_omits_resolution_gracefully() -> None:
    """Requirement 8: resolution is not mandatory to index/search an
    incident -- normalize() must not error, and must not fabricate a
    "Resolution:" section, when `root_cause` is `None`.
    """
    connector = IncidentsConnector()
    organization_id = uuid.uuid4()
    incident = _incident(organization_id, status="open")
    raw_item = {**incident.model_dump(mode="json"), "root_cause": None}

    doc = connector.normalize(raw_item)

    assert "Resolution:" not in doc.content
    assert incident.title in doc.content
    assert incident.description in doc.content


# --- close / cursor ---------------------------------------------------------------


@pytest.mark.asyncio
async def test_close_is_a_no_op() -> None:
    connector = IncidentsConnector()
    organization_id = uuid.uuid4()
    client = _IncidentsClient(
        organization_id=organization_id,
        actor=Identity.for_agent("ingestion_worker", organization_id),
    )
    assert await connector.close(client) is None


def test_decode_cursor_starts_from_the_beginning_without_a_keyset_position() -> None:
    assert decode_cursor(None) is None
    # a cursor written by the earlier offset-based version is replayed, not trusted
    assert decode_cursor(json.dumps({"offset": 42})) is None
    assert decode_cursor("not json") is None


def test_decode_cursor_round_trips_a_keyset_position() -> None:
    position = (datetime(2026, 7, 1, 12, 30, 0, 123456, tzinfo=timezone.utc), uuid.uuid4())
    assert decode_cursor(encode_cursor(*position)) == position
