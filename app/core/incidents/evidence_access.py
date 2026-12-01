"""Which incidents a piece of investigation evidence quotes, and what remains of
a stored investigation when some of it may not be shown. Whether a reader may
see an item's source document is decided in `evidence_sources`.

Owned by: core/incidents (the timeline's owner). Applied where an investigation
is written, where the timeline is read, and where it feeds a postmortem. Pure
functions over the stored JSON shape; the caller supplies the permission rule.

If any evidence item is removed, the generated text is removed with it
(hypotheses, suggested team, next steps, critique issues): the model saw that
item while writing them, so they may restate it. So are the live-lookup
details, which count and name connectors. The entry is marked `restricted`.

Limit: evidence is recognized by its references. Free text with no evidence
behind it -- a human note, or a root cause someone already saved -- is not
detected.
"""

from __future__ import annotations

import re
import uuid
from collections.abc import Callable, Collection, Mapping
from dataclasses import dataclass
from typing import Any

_UUID = r"[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}"
# Only EKIP's own relative link: a third-party URL containing "/incidents/<id>"
# refers to someone else's incident.
_INCIDENT_PATH = re.compile(rf"^/incidents/({_UUID})")
_POSTMORTEM_REFERENCE = re.compile(rf"^postmortem:({_UUID})$")
_METADATA_KEYS = ("incident_id", "source_incident_id")
_DERIVED_LISTS = ("hypotheses", "suggested_next_steps", "critique_issues")


@dataclass(frozen=True)
class EvidenceReferences:
    incident_ids: frozenset[uuid.UUID] = frozenset()
    postmortem_ids: frozenset[uuid.UUID] = frozenset()
    #: Claims to come from an incident, but not which one: never showable.
    unresolvable: bool = False

    @property
    def is_incident_derived(self) -> bool:
        return bool(self.incident_ids or self.postmortem_ids or self.unresolvable)


def _as_uuid(value: object) -> uuid.UUID | None:
    try:
        return uuid.UUID(str(value))
    except ValueError:
        return None


def references_of(item: Mapping[str, Any]) -> EvidenceReferences:
    """The incidents and postmortems one stored evidence item points at."""
    incidents: set[uuid.UUID] = set()
    postmortems: set[uuid.UUID] = set()
    unresolvable = False

    metadata = item.get("metadata") or {}
    for key in _METADATA_KEYS:
        if metadata.get(key):
            parsed = _as_uuid(metadata[key])
            if parsed is None:
                unresolvable = True
            else:
                incidents.add(parsed)

    reference = str(item.get("reference") or "")
    link = _INCIDENT_PATH.match(reference)
    if link:
        incidents.add(uuid.UUID(link.group(1)))
    match = _POSTMORTEM_REFERENCE.match(reference)
    if match:
        postmortems.add(uuid.UUID(match.group(1)))
    if metadata.get("postmortem_id"):
        parsed = _as_uuid(metadata["postmortem_id"])
        if parsed is not None:
            postmortems.add(parsed)

    if item.get("source") == "postmortem" and not (incidents or postmortems):
        unresolvable = True
    return EvidenceReferences(frozenset(incidents), frozenset(postmortems), unresolvable)


def referenced_ids(
    event_data: Mapping[str, Any],
) -> tuple[set[uuid.UUID], set[uuid.UUID]]:
    """`(incident_ids, postmortem_ids)` referenced anywhere in one entry."""
    incidents: set[uuid.UUID] = set()
    postmortems: set[uuid.UUID] = set()
    for item in event_data.get("evidence") or []:
        found = references_of(item)
        incidents |= found.incident_ids
        postmortems |= found.postmortem_ids
    return incidents, postmortems


def restrict(
    event_data: Mapping[str, Any],
    *,
    allowed_incident_ids: Collection[uuid.UUID],
    postmortem_incidents: Mapping[uuid.UUID, uuid.UUID],
    item_allowed: Callable[[Mapping[str, Any]], bool] = lambda _item: True,
) -> dict[str, Any]:
    """`event_data` with only the evidence whose every referenced incident is in
    `allowed_incident_ids`. A postmortem that cannot be mapped to an incident is
    not allowed. Returns an unchanged copy when nothing has to go.
    """
    evidence = list(event_data.get("evidence") or [])
    kept = []
    for item in evidence:
        found = references_of(item)
        incidents = set(found.incident_ids)
        unmapped = False
        for postmortem_id in found.postmortem_ids:
            incident_id = postmortem_incidents.get(postmortem_id)
            if incident_id is None:
                unmapped = True
            else:
                incidents.add(incident_id)
        if found.unresolvable or unmapped or not incidents <= set(allowed_incident_ids):
            continue
        if not item_allowed(item):
            continue
        kept.append(item)

    result = dict(event_data)
    if len(kept) == len(evidence):
        return result
    result["evidence"] = kept
    for key in _DERIVED_LISTS:
        if key in result:
            result[key] = []
    for key in ("suggested_owner_team", "live_evidence"):
        if key in result:
            result[key] = None
    # Says only that something is missing -- never how much.
    result["restricted"] = True
    return result
