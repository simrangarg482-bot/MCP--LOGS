"""`app/api/routers/action_items.py`: transport only. Authorization lives in
`core.action_items.service` and is tested against real Postgres in
`tests/core/action_items/test_ledger_postgres.py`.
"""

from __future__ import annotations

import uuid
from datetime import UTC, date, datetime

import pytest
from fastapi.testclient import TestClient

from app.api.deps import get_current_identity, get_db_session
from app.api.main import create_app
from app.api.routers import action_items as router_module
from app.core.action_items.schemas import ActionItemList, ActionItemOwner, ActionItemView
from app.core.exceptions import ConflictError, NotFoundError
from app.shared.schemas import ActorKind, Identity


def _identity() -> Identity:
    return Identity(
        kind=ActorKind.USER,
        subject=str(uuid.uuid4()),
        organization_id=uuid.uuid4(),
        user_id=uuid.uuid4(),
    )


@pytest.fixture()
def client():
    app = create_app()
    actor = _identity()

    async def fake_session():
        yield None

    app.dependency_overrides[get_current_identity] = lambda: actor
    app.dependency_overrides[get_db_session] = fake_session
    test_client = TestClient(app)
    test_client.actor = actor
    return test_client


def _view(**overrides) -> ActionItemView:
    now = datetime.now(UTC)
    values = dict(
        id=uuid.uuid4(), organization_id=uuid.uuid4(), project_id=uuid.uuid4(),
        incident_id=uuid.uuid4(), postmortem_id=uuid.uuid4(), description="Validate config",
        status="open", owner=ActionItemOwner(), due_date=date(2027, 1, 15), is_overdue=False,
        external_ticket_url=None, completed_at=None, cancelled_reason=None, tracked=True,
        version=1, created_at=now, updated_at=now, allowed_statuses=["done"], can_edit=False,
    )
    values.update(overrides)
    return ActionItemView(**values)


def test_list_passes_filters_and_the_callers_identity(client, monkeypatch) -> None:
    captured = {}

    async def fake_list(session, actor, query):
        captured.update(actor=actor, query=query)
        return ActionItemList(enabled=True, items=[_view()])

    monkeypatch.setattr(router_module.action_items_service, "list_items", fake_list)
    incident_id = uuid.uuid4()
    response = client.get(
        f"/action-items?overdue=true&owner=me&status=open&incident_id={incident_id}&limit=10"
    )

    assert response.status_code == 200
    assert response.json()["enabled"] is True
    assert response.json()["items"][0]["due_date"] == "2027-01-15"
    assert captured["actor"] is client.actor
    query = captured["query"]
    assert (query.overdue, query.owner, query.status, query.incident_id, query.limit) == (
        True, "me", "open", incident_id, 10,
    )


@pytest.mark.parametrize("params", ["limit=101", "limit=0", "offset=-1", "owner=someone", "status=blocked"])
def test_list_rejects_invalid_filters(client, params) -> None:
    assert client.get(f"/action-items?{params}").status_code == 422


@pytest.mark.parametrize(
    "body",
    [
        {"status": "done"},  # no expected_version
        {"expected_version": 1, "status": "blocked"},
        {"expected_version": 1, "description": "   "},
        {"expected_version": 1, "external_ticket_url": "javascript:alert(1)"},
        {"expected_version": 1, "external_ticket_url": "http://tickets.test/1"},
        {"expected_version": 1, "external_ticket_url": "https://user:pw@tickets.test/1"},
        {"expected_version": 1, "project_id": str(uuid.uuid4())},  # not changeable
        {"expected_version": 1, "organization_id": str(uuid.uuid4())},
    ],
)
def test_patch_rejects_invalid_bodies_before_the_service(client, monkeypatch, body) -> None:
    async def must_not_run(*args, **kwargs):
        raise AssertionError("service must not be called")

    monkeypatch.setattr(router_module.action_items_service, "update_item", must_not_run)
    assert client.patch(f"/action-items/{uuid.uuid4()}", json=body).status_code == 422


def test_patch_forwards_only_the_sent_fields(client, monkeypatch) -> None:
    captured = {}

    async def fake_update(session, actor, item_id, patch):
        captured.update(item_id=item_id, sent=patch.model_dump(exclude_unset=True))
        return _view(id=item_id)

    monkeypatch.setattr(router_module.action_items_service, "update_item", fake_update)
    item_id = uuid.uuid4()
    response = client.patch(f"/action-items/{item_id}", json={"expected_version": 3, "due_date": None})

    assert response.status_code == 200
    assert captured == {"item_id": item_id, "sent": {"expected_version": 3, "due_date": None}}


@pytest.mark.parametrize(
    ("error", "status", "code"),
    [
        (NotFoundError("x", error_code="action_item.not_found"), 404, "action_item.not_found"),
        (ConflictError("x", error_code="action_item.version_conflict"), 409, "action_item.version_conflict"),
    ],
)
def test_domain_errors_use_the_standard_envelope(client, monkeypatch, error, status, code) -> None:
    async def fail(*args, **kwargs):
        raise error

    monkeypatch.setattr(router_module.action_items_service, "get_item", fail)
    response = client.get(f"/action-items/{uuid.uuid4()}")
    assert response.status_code == status
    assert response.json()["error_code"] == code


def test_create_returns_201_and_requires_a_description(client, monkeypatch) -> None:
    async def fake_add(session, actor, postmortem_id, data):
        return _view(postmortem_id=postmortem_id, description=data.description)

    monkeypatch.setattr(router_module.action_items_service, "add_item", fake_add)
    url = f"/postmortems/{uuid.uuid4()}/action-items"
    assert client.post(url, json={}).status_code == 422
    response = client.post(url, json={"description": "  Add alert  "})
    assert response.status_code == 201
    assert response.json()["description"] == "Add alert"


def test_the_surface_has_no_delete_and_no_organization_parameter(client) -> None:
    paths = client.app.openapi()["paths"]
    operations = {
        (path, method)
        for path, entry in paths.items()
        if "action-items" in path
        for method in entry
    }
    assert operations == {
        ("/action-items", "get"),
        ("/action-items/{item_id}", "get"),
        ("/action-items/{item_id}", "patch"),
        ("/action-items/{item_id}/history", "get"),
        ("/postmortems/{postmortem_id}/action-items", "post"),
    }
    for path, method in operations:
        parameters = paths[path][method].get("parameters", [])
        assert "organization_id" not in {p["name"] for p in parameters}


def test_endpoints_require_authentication() -> None:
    anonymous = TestClient(create_app())
    assert anonymous.get("/action-items").status_code in (401, 403, 422)
