"""The keyset cursor of the two internal connectors: `(last modification, id)`
of the last item returned.
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime


def encode_cursor(modified: datetime, item_id: uuid.UUID) -> str:
    return json.dumps({"after": modified.isoformat(), "id": str(item_id)})


def decode_cursor(cursor: str | None) -> tuple[datetime, uuid.UUID] | None:
    """None -- start from the beginning -- for no cursor, and for a cursor in the
    earlier offset format: replaying items is harmless, skipping them is not.
    """
    if cursor is None:
        return None
    try:
        state = json.loads(cursor)
        return datetime.fromisoformat(state["after"]), uuid.UUID(state["id"])
    except (KeyError, TypeError, ValueError):
        return None
