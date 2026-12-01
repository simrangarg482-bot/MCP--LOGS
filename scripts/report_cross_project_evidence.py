"""List postmortems that may quote material from outside their incident's project.

Read-only: every query runs in a READ ONLY transaction and nothing is rewritten.
See `app/core/incidents/evidence_report.py` for the rule. Identifiers and counts
only. Like reconciliation, it is restricted to a LOCAL database for now.

    python scripts/report_cross_project_evidence.py --all-orgs
    python scripts/report_cross_project_evidence.py --org <uuid> --json report.json

Exit status: 0 report produced; 2 refused.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
import uuid
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from sqlalchemy import text  # noqa: E402
from sqlalchemy.engine import make_url  # noqa: E402

from app.core.incidents import evidence_report  # noqa: E402
from app.core.tenancy import service as tenancy_service  # noqa: E402
from app.database.session import session_scope, set_tenant_context  # noqa: E402
from app.shared.config.settings import get_settings  # noqa: E402

LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawTextHelpFormatter
    )
    scope = parser.add_mutually_exclusive_group(required=True)
    scope.add_argument("--org", type=uuid.UUID, action="append")
    scope.add_argument("--all-orgs", action="store_true")
    parser.add_argument("--json", type=Path)
    return parser.parse_args(argv)


async def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    url = make_url(str(get_settings().database_url))
    print(f"Target: host={url.host} port={url.port} database={url.database} user={url.username}")
    if url.host not in LOCAL_HOSTS:
        print(f"REFUSED: only a local database is allowed; the target host is {url.host!r}.")
        return 2

    organization_ids = args.org
    if args.all_orgs:
        async with session_scope() as session:
            organization_ids = [o.id for o in await tenancy_service.list_organizations(session)]

    output: dict[str, list] = {}
    for organization_id in organization_ids:
        async with session_scope() as session:
            await session.execute(text("SET TRANSACTION READ ONLY"))
            await set_tenant_context(session, organization_id)
            entries = await evidence_report.cross_project_postmortems(session, organization_id)
            await session.rollback()
        output[str(organization_id)] = entries
        print(f"\nOrganization {organization_id}: {len(entries)} postmortem(s) to review")
        for entry in entries:
            print(
                f"  {entry['postmortem_id']} ({entry['status']}, incident {entry['incident_id']}): "
                f"{entry['other_project_items']} item(s) from another project, "
                f"{entry['unverifiable_items']} unverifiable"
            )
    if args.json:
        args.json.write_text(json.dumps(output, indent=2), encoding="utf-8")
        print(f"\nReport written to {args.json}")
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
