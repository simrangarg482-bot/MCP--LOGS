"""Managing who may do what on one project.

Owned by: core/users. No second permission system: a project override is the
existing `project_memberships` rows (one or more roles on a project), resolved
by `Identity.has_permission` exactly as before. This module only creates,
replaces and removes those rows.

How an override behaves, and why removal is guarded:

* with an override, the union of its roles REPLACES the person's
  organization-level rights on that project;
* an override granting nothing blocks the project (`deny_all` uses the
  `project-no-access` role, which has no permissions);
* removing an override restores the organization-level rights, so it can give
  more access than before.

Rules enforced here (the frontend's checks are only UX):

* every operation needs organization-level `tenancy:manage` in the caller's own
  organization. A project role never confers it;
* the target is a current member of that organization, the project belongs to it,
  and so does every role (the database triggers enforce the last again);
* the actor must hold, ON THAT PROJECT, every permission of each role they add
  and every permission the person would gain. So an administrator who is blocked
  from a project cannot lift their own block, or anyone else's;
* lifting a block, or removing an override that gives permissions back, needs
  `confirm_widening`;
* the caller states which roles they saw (`expected_role_ids`), so a stale form
  cannot silently undo someone else's change;
* every change is audited with identifiers and permission codes only.

Identity is resolved from the database on every request, so a change applies to
the person's next request. Nothing here is cached.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterable, Sequence

from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.audit.service import record_audit_event
from app.core.exceptions import ConflictError, NotFoundError, PermissionDeniedError
from app.core.users import repository, role_repository
from app.core.users.permissions import ADMIN_PERMISSION
from app.core.users.role_schemas import ProjectAccessSet, ProjectMemberAccess
from app.core.users.service import require_permission
from app.shared.schemas import Identity

DENY_ALL_ROLE_NAME = "project-no-access"
_DENY_ALL_DESCRIPTION = "No permissions. Used to block a member from a project."


def _require_manage(actor: Identity, organization_id: uuid.UUID) -> None:
    if actor.organization_id != organization_id:
        raise PermissionDeniedError(
            "Cannot access another organization's data.",
            error_code="users.cross_organization_denied",
            detail={"organization_id": str(organization_id)},
        )
    require_permission(actor, ADMIN_PERMISSION)


async def _require_project(
    session: AsyncSession, organization_id: uuid.UUID, project_id: uuid.UUID
) -> None:
    # 404 for an unknown project and for another organization's alike.
    if await role_repository.get_organization_project(session, organization_id, project_id) is None:
        raise NotFoundError(
            "Project not found.",
            error_code="project.not_found",
            detail={"project_id": str(project_id)},
        )


async def _require_member(
    session: AsyncSession, organization_id: uuid.UUID, user_id: uuid.UUID
) -> None:
    if not await repository.is_organization_member(session, user_id, organization_id):
        raise NotFoundError(
            "Member not found.", error_code="member.not_found", detail={"user_id": str(user_id)}
        )


async def _views(
    session: AsyncSession,
    organization_id: uuid.UUID,
    project_id: uuid.UUID,
) -> list[ProjectMemberAccess]:
    members = await repository.list_organization_members(session, organization_id)
    if not members:
        return []
    organization = await role_repository.organization_permissions_by_user(session, organization_id)
    overrides = await role_repository.project_role_ids_by_user(session, organization_id, project_id)
    used = {role_id for ids in overrides.values() for role_id in ids}
    names = {
        row.id: row.name
        for row in await role_repository.get_visible_roles_by_ids(session, organization_id, used)
    }
    codes = await role_repository.permission_codes_by_role(session, used)
    summaries = await repository.list_member_summaries(
        session, organization_id, [user.id for user, _ in members]
    )

    result = []
    for user, _role_names in members:
        role_ids = overrides.get(user.id, ())
        held = organization.get(user.id, frozenset())
        # The replacement rule of `Identity.has_permission`: an override wins.
        effective = {c for r in role_ids for c in codes.get(r, ())} if role_ids else held
        ordered = sorted(role_ids, key=lambda r: names.get(r, "").lower())
        result.append(
            ProjectMemberAccess(
                user_id=user.id,
                display_name=user.display_name,
                email=user.email,
                is_active=summaries.get(user.id, ("", False))[1],
                has_override=bool(role_ids),
                role_ids=tuple(ordered),
                roles=tuple(names.get(r, "") for r in ordered),
                organization_permissions=tuple(sorted(held)),
                effective_permissions=tuple(sorted(effective)),
                blocked=bool(role_ids) and not effective,
            )
        )
    return result


async def _view(
    session: AsyncSession, organization_id: uuid.UUID, project_id: uuid.UUID, user_id: uuid.UUID
) -> ProjectMemberAccess:
    for view in await _views(session, organization_id, project_id):
        if view.user_id == user_id:
            return view
    raise NotFoundError(
        "Member not found.", error_code="member.not_found", detail={"user_id": str(user_id)}
    )


async def list_project_access(
    session: AsyncSession, actor: Identity, organization_id: uuid.UUID, project_id: uuid.UUID
) -> list[ProjectMemberAccess]:
    _require_manage(actor, organization_id)
    await _require_project(session, organization_id, project_id)
    return await _views(session, organization_id, project_id)


async def get_project_access(
    session: AsyncSession,
    actor: Identity,
    organization_id: uuid.UUID,
    project_id: uuid.UUID,
    user_id: uuid.UUID,
) -> ProjectMemberAccess:
    _require_manage(actor, organization_id)
    await _require_project(session, organization_id, project_id)
    await _require_member(session, organization_id, user_id)
    return await _view(session, organization_id, project_id, user_id)


async def _lock_and_read(
    session: AsyncSession,
    organization_id: uuid.UUID,
    project_id: uuid.UUID,
    user_id: uuid.UUID,
    expected_role_ids: Iterable[uuid.UUID],
    wanted_role_ids: Iterable[uuid.UUID],
) -> ProjectMemberAccess:
    """The person's current access, held still for the rest of the transaction."""
    await role_repository.acquire_project_access_lock(session, organization_id, user_id)
    current = await role_repository.project_role_ids_by_user(session, organization_id, project_id)
    held = current.get(user_id, ())
    await role_repository.share_lock_custom_roles(
        session, organization_id, {*held, *wanted_role_ids}
    )
    before = await _view(session, organization_id, project_id, user_id)
    if set(before.role_ids) != set(expected_role_ids):
        raise ConflictError(
            "This member's access changed while you were editing it. Reload and try again.",
            error_code="project_access.changed",
            detail={"role_ids": [str(r) for r in before.role_ids]},
        )
    return before


def _assert_actor_holds_on_project(
    actor: Identity, project_id: uuid.UUID, codes: Iterable[str]
) -> None:
    missing = sorted(c for c in set(codes) if not actor.has_permission(c, project_id=project_id))
    if missing:
        raise PermissionDeniedError(
            "You cannot grant permissions you do not hold yourself on this project.",
            error_code="role.permission_escalation",
            detail={"permissions": missing},
        )


def _require_confirmation(gained: Sequence[str], confirmed: bool) -> None:
    if gained and not confirmed:
        raise ConflictError(
            "This change gives this member more access to the project. Confirm it to continue.",
            error_code="project_access.widening_unconfirmed",
            detail={"permissions_gained": list(gained)},
        )


async def _deny_all_role(
    session: AsyncSession, actor: Identity, organization_id: uuid.UUID
) -> uuid.UUID:
    """The organization's empty role, created on first use."""
    row = await role_repository.find_role_by_name(session, organization_id, DENY_ALL_ROLE_NAME)
    if row is None:
        try:
            async with session.begin_nested():
                row = await role_repository.insert_role(
                    session,
                    organization_id=organization_id,
                    name=DENY_ALL_ROLE_NAME,
                    description=_DENY_ALL_DESCRIPTION,
                )
        except IntegrityError:  # created concurrently
            row = await role_repository.find_role_by_name(
                session, organization_id, DENY_ALL_ROLE_NAME
            )
            if row is None:
                raise
        else:
            await record_audit_event(
                session,
                actor,
                action="role.create",
                resource_type="role",
                resource_id=row.id,
                metadata={"name": DENY_ALL_ROLE_NAME, "permissions": []},
            )
    await role_repository.share_lock_custom_roles(session, organization_id, [row.id])
    codes = await role_repository.permission_codes_by_role(session, [row.id])
    if codes.get(row.id):
        # Never turn "block" into a grant because somebody reused the name.
        raise ConflictError(
            f"The role '{DENY_ALL_ROLE_NAME}' has permissions, so it cannot block access. "
            "Remove its permissions or rename it.",
            error_code="project_access.block_role_unavailable",
            detail={"role_id": str(row.id)},
        )
    return row.id


async def _audit_change(
    session: AsyncSession,
    actor: Identity,
    action: str,
    project_id: uuid.UUID,
    before: ProjectMemberAccess,
    after: ProjectMemberAccess,
) -> None:
    old, new = set(before.effective_permissions), set(after.effective_permissions)
    await record_audit_event(
        session,
        actor,
        action=action,
        resource_type="user",
        resource_id=after.user_id,
        metadata={
            "project_id": str(project_id),
            "roles_added": sorted(str(r) for r in set(after.role_ids) - set(before.role_ids)),
            "roles_removed": sorted(str(r) for r in set(before.role_ids) - set(after.role_ids)),
            "blocked": after.blocked,
            "permissions_gained": sorted(new - old),
            "permissions_lost": sorted(old - new),
        },
    )


async def set_project_access(
    session: AsyncSession,
    actor: Identity,
    organization_id: uuid.UUID,
    project_id: uuid.UUID,
    user_id: uuid.UUID,
    data: ProjectAccessSet,
) -> ProjectMemberAccess:
    """Replace the person's override on this project (creating it if needed)."""
    _require_manage(actor, organization_id)
    await _require_project(session, organization_id, project_id)
    await _require_member(session, organization_id, user_id)

    wanted = set(data.role_ids)
    before = await _lock_and_read(
        session, organization_id, project_id, user_id, data.expected_role_ids, wanted
    )
    if data.deny_all:
        wanted = {await _deny_all_role(session, actor, organization_id)}

    rows = await role_repository.get_visible_roles_by_ids(session, organization_id, wanted)
    if len(rows) != len(wanted):
        raise NotFoundError("Role not found.", error_code="role.not_found")
    if wanted == set(before.role_ids):
        return before

    codes = await role_repository.permission_codes_by_role(session, wanted)
    after_codes = {c for role_id in wanted for c in codes.get(role_id, ())}
    added_roles = wanted - set(before.role_ids)
    gained = sorted(after_codes - set(before.effective_permissions))
    _assert_actor_holds_on_project(
        actor,
        project_id,
        {c for role_id in added_roles for c in codes.get(role_id, ())} | set(gained),
    )
    if before.blocked:
        _require_confirmation(gained, data.confirm_widening)

    await role_repository.replace_project_roles(
        session, organization_id, project_id, user_id, wanted
    )
    after = await _view(session, organization_id, project_id, user_id)
    await _audit_change(session, actor, "project_access.set", project_id, before, after)
    return after


async def remove_project_access(
    session: AsyncSession,
    actor: Identity,
    organization_id: uuid.UUID,
    project_id: uuid.UUID,
    user_id: uuid.UUID,
    *,
    expected_role_ids: Sequence[uuid.UUID],
    confirm_widening: bool = False,
) -> ProjectMemberAccess:
    """Remove the override, so the organization-level rights apply again."""
    _require_manage(actor, organization_id)
    await _require_project(session, organization_id, project_id)
    await _require_member(session, organization_id, user_id)

    before = await _lock_and_read(
        session, organization_id, project_id, user_id, expected_role_ids, ()
    )
    if not before.has_override:
        raise NotFoundError(
            "This member has no access override on this project.",
            error_code="project_access.not_set",
            detail={"user_id": str(user_id), "project_id": str(project_id)},
        )
    gained = sorted(set(before.organization_permissions) - set(before.effective_permissions))
    _assert_actor_holds_on_project(actor, project_id, gained)
    _require_confirmation(gained, confirm_widening)

    await role_repository.replace_project_roles(session, organization_id, project_id, user_id, ())
    after = await _view(session, organization_id, project_id, user_id)
    await _audit_change(session, actor, "project_access.remove", project_id, before, after)
    return after


__all__ = [
    "DENY_ALL_ROLE_NAME",
    "get_project_access",
    "list_project_access",
    "remove_project_access",
    "set_project_access",
]
