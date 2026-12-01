"""Unit tests (no database) for the pure access rules, plus a guard that
user-facing paths cannot build unrestricted search filters. These support the
real-PostgreSQL tests in this directory; they do not replace them.
"""

from __future__ import annotations

import re
import uuid
from pathlib import Path

import pytest

from app.core.incidents import evidence_access

A, B, PM_B = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
APP = Path(__file__).resolve().parents[2] / "app"


def _item(**kwargs) -> dict:
    return {"source": "runbook", "reference": "chunk:x", "metadata": {}, **kwargs}


def _entry(*items) -> dict:
    return {
        "evidence": list(items), "hypotheses": [{"description": "h"}], "suggested_owner_team": "t",
        "suggested_next_steps": ["s"], "critique_issues": ["i"], "review_status": "reviewed",
    }


@pytest.mark.parametrize(
    "item",
    [
        _item(metadata={"incident_id": str(B)}),
        _item(metadata={"source_incident_id": str(B)}),
        _item(reference=f"/incidents/{B}"),
        _item(source="postmortem", reference=f"postmortem:{PM_B}"),
        _item(source="postmortem", reference="postmortem:unknown"),  # which incident? unknown
        _item(metadata={"incident_id": "not-a-uuid"}),
        _item(reference=f"postmortem:{uuid.uuid4()}"),  # no such postmortem
    ],
)
def test_foreign_or_unattributable_evidence_removes_itself_and_derived_text(item) -> None:
    own = _item(metadata={"incident_id": str(A)})
    result = evidence_access.restrict(
        _entry(own, item), allowed_incident_ids={A}, postmortem_incidents={PM_B: B}
    )
    assert result["evidence"] == [own]
    assert result["hypotheses"] == [] and result["suggested_next_steps"] == []
    assert result["critique_issues"] == [] and result["suggested_owner_team"] is None
    assert result["review_status"] == "reviewed"


@pytest.mark.parametrize(
    "item",
    [
        _item(metadata={"incident_id": str(A)}),
        _item(source="slack", reference="https://slack.example/archives/C1/p1"),
        # another product's incident link is not one of ours
        _item(source="issue", reference=f"https://tracker.example/incidents/{B}"),
    ],
)
def test_permitted_and_general_evidence_is_untouched(item) -> None:
    entry = _entry(item)
    assert evidence_access.restrict(entry, allowed_incident_ids={A}, postmortem_incidents={}) == entry


def test_user_facing_agent_paths_build_filters_only_through_the_access_factory() -> None:
    """Allowed to construct `SearchFilters` directly: the factory itself and the
    offline evaluation adapter.
    """
    allowed = {
        "agents/access.py",
        "evaluation/adapters/retrieval.py",
        "retrieval/schemas.py",
    }
    found = {
        path.relative_to(APP).as_posix()
        for path in APP.rglob("*.py")
        if re.search(r"(?<!class )\bSearchFilters\(", path.read_text(encoding="utf-8"))
    }
    assert found <= allowed, f"unrestricted search filters built in {sorted(found - allowed)}"
