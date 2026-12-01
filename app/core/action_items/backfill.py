"""Copy legacy `postmortems.action_items` JSON into ledger rows.

Owned by: core/action_items; used by `scripts/backfill_action_items.py`.

Safety properties:
* Tenant-scoped: each postmortem is handled in its own short transaction with
  that organization's tenant context, so row-level security applies throughout.
* Never modifies or deletes a postmortem. It only inserts rows.
* Idempotent and resumable: a postmortem that already has rows is skipped, and
  the postmortem row is locked while its items are copied.
* All or nothing per postmortem: if any element cannot be read faithfully,
  nothing is created for it, it is reported, and the application keeps showing
  its JSON.
* Dry run unless `apply=True`.

It also reports (a) incidents with more than one postmortem -- each postmortem's
items are copied separately, nothing is merged or removed -- and (b) approved
postmortems whose JSON disagrees with their rows, which can happen if an older
application version edited a draft after its rows were created.
`resync_mismatched=True` re-reads those from the JSON.
"""

from __future__ import annotations

import uuid
from collections import Counter
from collections.abc import Callable
from contextlib import AbstractAsyncContextManager
from dataclasses import dataclass, field

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.action_items import repository, service
from app.core.incidents import repository as incidents_repository
from app.database.session import set_tenant_context
from app.shared.config.logging import get_logger
from app.shared.schemas import Identity

logger = get_logger(__name__)

SessionScope = Callable[[], AbstractAsyncContextManager[AsyncSession]]
_AGENT_NAME = "action_item_backfill"


@dataclass
class BackfillReport:
    applied: bool
    postmortems_seen: int = 0
    already_present: int = 0
    without_items: int = 0
    migrated: int = 0
    rows_created: int = 0
    unreadable: list[uuid.UUID] = field(default_factory=list)
    failed: list[tuple[uuid.UUID, str]] = field(default_factory=list)
    mismatched: list[uuid.UUID] = field(default_factory=list)
    resynced: int = 0
    #: incident id -> its postmortem ids, for incidents with more than one.
    duplicate_incidents: dict[uuid.UUID, list[uuid.UUID]] = field(default_factory=dict)

    @property
    def clean(self) -> bool:
        return not (self.unreadable or self.failed)


def _signature(elements) -> Counter:
    return Counter((item.description, item.status) for item in elements if item.description.strip())


async def backfill_organization(
    session_scope: SessionScope,
    organization_id: uuid.UUID,
    *,
    apply: bool,
    report: BackfillReport,
    resync_mismatched: bool = False,
) -> BackfillReport:
    actor = Identity.for_agent(_AGENT_NAME, organization_id)
    async with session_scope() as session:
        await set_tenant_context(session, organization_id)
        candidates = await repository.list_postmortems_with_item_counts(session, organization_id)

    incidents: dict[uuid.UUID, list[uuid.UUID]] = {}
    for postmortem_id, row_count in candidates:
        report.postmortems_seen += 1
        try:
            async with session_scope() as session:
                await set_tenant_context(session, organization_id)
                postmortem = await incidents_repository.lock_postmortem(session, postmortem_id)
                if postmortem is None:
                    continue
                incidents.setdefault(postmortem.incident_id, []).append(postmortem_id)
                items = service.parse_json_items(postmortem.action_items)
                if items is None:
                    report.unreadable.append(postmortem_id)
                    continue
                incident = await incidents_repository.get_incident_by_id(
                    session, postmortem.incident_id
                )
                if incident is None:
                    report.failed.append((postmortem_id, "incident not found in this organization"))
                    continue
                # Re-count under the lock: another run, or the application, may have
                # created rows since the candidate list was read.
                rows = await repository.list_for_postmortem(session, postmortem_id)
                if rows:
                    report.already_present += 1
                    if postmortem.status in repository.TRACKED_STATUSES and _signature(items) != (
                        _signature(r for r in rows if r.status != "cancelled")
                    ):
                        report.mismatched.append(postmortem_id)
                        if apply and resync_mismatched:
                            await service.sync_draft_items(
                                session,
                                actor,
                                postmortem,
                                items,
                                project_id=incident.project_id,
                                origin="backfill",
                                validate=False,
                            )
                            report.resynced += 1
                    continue
                wanted = sum(1 for item in items if item.description.strip())
                if not wanted:
                    report.without_items += 1
                    continue
                if apply:
                    created = await service.materialize_postmortem(
                        session, actor, postmortem, incident.project_id, origin="backfill"
                    )
                    report.rows_created += created or 0
                else:
                    report.rows_created += wanted
                report.migrated += 1
        except Exception as exc:  # noqa: BLE001 -- one bad record must not stop the run
            logger.warning(
                "action_item_backfill_failed",
                organization_id=str(organization_id),
                postmortem_id=str(postmortem_id),
                error_type=type(exc).__name__,
            )
            report.failed.append((postmortem_id, type(exc).__name__))

    report.duplicate_incidents.update(
        {incident: ids for incident, ids in incidents.items() if len(ids) > 1}
    )
    return report
