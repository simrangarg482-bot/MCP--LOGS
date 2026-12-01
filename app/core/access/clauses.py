"""SQL form of `Identity.has_permission` for a project column, so that a listing
can be restricted inside its own query (pagination stays exact). Derived from
the resolved identity alone.
"""

from __future__ import annotations

from sqlalchemy import false, true
from sqlalchemy.sql.elements import ColumnElement

from app.shared.schemas import Identity


def permitted_projects_clause(column, actor: Identity, code: str) -> ColumnElement[bool]:
    """`column` names a project on which `actor` holds `code`."""
    if code in actor.permissions:
        # Organization-wide, minus the projects whose override withholds it.
        denied = [p for p, codes in actor.project_permissions.items() if code not in codes]
        return column.not_in(denied) if denied else true()
    granted = [p for p, codes in actor.project_permissions.items() if code in codes]
    return column.in_(granted) if granted else false()
