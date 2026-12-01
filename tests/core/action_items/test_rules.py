"""Pure ledger rules and the reminder task wrapper (no database)."""

from __future__ import annotations

import uuid
from datetime import date, timedelta
from types import SimpleNamespace

import pytest
from arq.worker import Retry

from app.agents.workers import tasks
from app.agents.workers.main import WorkerSettings
from app.core.action_items import reminders, service
from app.core.exceptions import OrganizationSuspendedError
from app.core.incidents.schemas import ActionItem
from app.shared.config.settings import get_settings
from app.shared.email.templates import ActionItemReminderEntry, render_action_item_reminder_email
from app.shared.schemas import ActorKind, Identity

TODAY = date(2026, 11, 28)


@pytest.mark.parametrize(
    ("status", "due", "expected"),
    [
        ("open", TODAY - timedelta(days=1), True),
        ("in_progress", TODAY - timedelta(days=1), True),
        ("open", TODAY, False),  # due today is not yet overdue
        ("open", None, False),
        ("done", TODAY - timedelta(days=9), False),
        ("cancelled", TODAY - timedelta(days=9), False),
    ],
)
def test_overdue(status, due, expected) -> None:
    assert service.is_overdue(status, due, TODAY) is expected


def _actor(*codes: str, user_id: uuid.UUID | None = None) -> Identity:
    user_id = user_id or uuid.uuid4()
    return Identity(
        kind=ActorKind.USER,
        subject=str(user_id),
        organization_id=uuid.uuid4(),
        user_id=user_id,
        permissions=frozenset(codes),
    )


@pytest.mark.parametrize(
    ("status", "codes", "is_owner", "expected"),
    [
        ("open", ("incident:read",), False, []),
        ("open", ("incident:read",), True, ["in_progress", "done"]),
        ("open", (), True, []),  # an owner who lost access can do nothing
        ("open", ("incident:read", "postmortem:write"), False, ["in_progress", "done"]),
        ("open", ("incident:read", "postmortem:approve"), False, ["cancelled"]),
        ("done", ("incident:read",), True, []),
        ("done", ("incident:read", "postmortem:write"), False, ["open"]),
        ("cancelled", ("incident:read", "postmortem:write"), True, []),
        ("cancelled", ("incident:read", "postmortem:approve"), False, ["open"]),
    ],
)
def test_allowed_status_changes(status, codes, is_owner, expected) -> None:
    actor = _actor(*codes)
    row = SimpleNamespace(
        status=status,
        project_id=uuid.uuid4(),
        owner_user_id=actor.user_id if is_owner else uuid.uuid4(),
    )
    assert service.allowed_statuses(actor, row, tracked=True) == expected
    assert service.allowed_statuses(actor, row, tracked=False) == []


@pytest.mark.parametrize(
    "raw", ["text", [1], [{"owner": "x"}], [{"description": "d", "status": "someday"}]]
)
def test_unreadable_legacy_json_is_rejected_whole(raw) -> None:
    assert service.parse_json_items(raw) is None


def test_legacy_json_is_read_and_the_stored_shape_is_stable() -> None:
    items = service.parse_json_items([{"description": "d", "owner": None, "status": "done"}])
    assert items is not None and items[0].id is None
    assert service.item_to_json(items[0]) == {"description": "d", "owner": None, "status": "done"}
    assert service.parse_json_items(None) == []
    extended = ActionItem(id=uuid.uuid4(), description="d", due_date=TODAY, version=2)
    stored = service.item_to_json(extended)
    assert stored["due_date"] == "2026-11-28" and stored["id"] == str(extended.id)


def test_the_cancelled_value_never_reaches_the_json_mirror() -> None:
    """Older application versions reject it."""
    base = dict(
        id=uuid.uuid4(), owner_label=None, due_date=None, owner_user_id=None,
        external_ticket_url=None, version=1,
    )
    rows = [
        SimpleNamespace(description="kept", status="open", **base),
        SimpleNamespace(description="dropped", status="cancelled", **base),
    ]
    assert [m["description"] for m in service.mirror_from_rows(rows)] == ["kept"]


def test_reminder_email_is_escaped_and_single_line() -> None:
    message = render_action_item_reminder_email(
        to="a@example.test",
        recipient_name="A\r\nBcc: x@example.test",
        entries=[
            ActionItemReminderEntry(
                description="<script>alert(1)</script>\nsecond line",
                due_date=TODAY,
                overdue=True,
                link="https://ekip.test/incidents/1?tab=postmortem",
            )
        ],
    )
    assert "\n" not in message.subject and "overdue" in message.subject
    assert "<script>" not in message.html
    assert "\r" not in message.text and "\nBcc:" not in message.text


@pytest.mark.parametrize(
    ("ledger", "enabled", "reason"),
    [(False, True, "ledger_disabled"), (True, False, "reminders_disabled"), (True, True, "email_not_configured")],
)
async def test_reminders_do_nothing_while_disabled(monkeypatch, ledger, enabled, reason) -> None:
    settings = get_settings()
    monkeypatch.setattr(settings, "action_ledger_enabled", ledger)
    monkeypatch.setattr(settings, "action_item_reminders_enabled", enabled)
    monkeypatch.setattr(settings, "email_provider", "none")

    def must_not_open_a_session():
        raise AssertionError("nothing may be read while reminders cannot be sent")

    result = await reminders.run_reminders(must_not_open_a_session, uuid.uuid4())
    assert result.skipped_reason == reason
    # and the scan enqueues nothing (no redis in ctx: touching it would raise)
    await tasks.scheduled_action_item_reminder_scan({})


def test_the_agents_worker_runs_the_reminder_jobs() -> None:
    assert tasks.run_action_item_reminder_task in WorkerSettings.functions
    assert tasks.scheduled_action_item_reminder_scan in [job.coroutine for job in WorkerSettings.cron_jobs]


async def test_task_retries_when_a_delivery_failed(monkeypatch) -> None:
    async def fake(session_scope, organization_id):
        return reminders.ReminderRunResult(emails_failed=1)

    monkeypatch.setattr(tasks.action_item_reminders, "run_reminders", fake)
    with pytest.raises(Retry):
        await tasks.run_action_item_reminder_task({"job_try": 1}, str(uuid.uuid4()))


async def test_task_retries_on_an_unexpected_error(monkeypatch) -> None:
    async def fake(session_scope, organization_id):
        raise RuntimeError("database unavailable")

    monkeypatch.setattr(tasks.action_item_reminders, "run_reminders", fake)
    with pytest.raises(Retry):
        await tasks.run_action_item_reminder_task({"job_try": 2}, str(uuid.uuid4()))


async def test_task_ends_cleanly_for_a_suspended_organization(monkeypatch) -> None:
    async def fake(session_scope, organization_id):
        raise OrganizationSuspendedError("suspended")

    monkeypatch.setattr(tasks.action_item_reminders, "run_reminders", fake)
    await tasks.run_action_item_reminder_task({"job_try": 1}, str(uuid.uuid4()))
