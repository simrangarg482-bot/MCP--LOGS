"""Which project an ingested document belongs to.

The internal `incidents` and `runbooks` connectors carry their incident's
project; every other source gets the connector's (or default) project, and
cannot choose one.
"""

from __future__ import annotations

import uuid
from types import SimpleNamespace

import pytest

from app.ingestion import service
from app.ingestion.schemas import RawDocument, ResolvedConnectorConfig


@pytest.mark.parametrize(
    ("source", "claims_project", "expected"),
    [
        ("incidents", True, "own"),
        ("runbooks", True, "own"),
        ("incidents", False, "connector"),
        ("jira", True, "connector"),  # an external source never chooses its project
        ("slack", True, "connector"),
    ],
)
async def test_document_and_chunks_get_the_right_project(
    monkeypatch, source, claims_project, expected
) -> None:
    connector_project, own_project = uuid.uuid4(), uuid.uuid4()
    written: dict[str, object] = {}
    acls: list[str] = []

    class FakeConnector:
        source_name = source

        def normalize(self, raw_item):
            return RawDocument(
                source=source,
                external_id="x-1",
                content="Root cause: a missing configuration row.",
                project_id=own_project if claims_project else None,
            )

    async def nothing(*args, **kwargs):
        return None

    async def no_superseded(*args, **kwargs):
        return []

    async def insert_document(session, **kwargs):
        written["document"] = kwargs["project_id"]
        acls.append(kwargs["acl_permission_code"])
        return SimpleNamespace(id=uuid.uuid4(), acl_permission_code=kwargs["acl_permission_code"])

    async def upsert(session, chunks):
        written["chunks"] = {chunk.project_id for chunk in chunks}

    for name, fake in (
        ("get_latest_document", nothing),
        ("lock_document_key", nothing),
        ("find_document_by_content_hash", nothing),
        ("insert_document", insert_document),
        ("insert_document_metadata", nothing),
        ("supersede_other_versions", no_superseded),
        ("lock_connector_status", nothing),
    ):
        monkeypatch.setattr(service.repository, name, fake)
    monkeypatch.setattr(service.retrieval_service, "upsert", upsert)

    organization_id = uuid.uuid4()
    await service._process_one_item(
        None,
        connector=FakeConnector(),
        raw_item={},
        resolved_config=ResolvedConnectorConfig(
            connector_config_id=uuid.uuid4(),
            organization_id=organization_id,
            project_id=connector_project,
            source=source,
            credential_ref="unused",
        ),
        project_id=connector_project,
    )

    wanted = own_project if expected == "own" else connector_project
    [acl] = acls
    assert written == {"document": wanted, "chunks": {wanted}}
    # an internal record whose project is unknown is quarantined, never guessed
    internal = source in ("incidents", "runbooks")
    assert acl == (
        "system:quarantined" if internal and not claims_project
        else "incident:read" if internal
        else "knowledge:read"
    )
