"""Report what project-level access rules affect in existing data. READ-ONLY.

See `app/core/access/preflight.py`: every organization is inspected inside a
read-only transaction that is rolled back. Output is identifiers and counts
only. Nothing is changed.

Usage::

    python scripts/access_preflight.py --all-orgs
    python scripts/access_preflight.py --org <uuid> --details
    python scripts/access_preflight.py --all-orgs --json report.json

The target database host and name are printed first, so a wrong DATABASE_URL is
visible before anything is read. Exit status: 0 report produced; 2 bad usage.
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

from sqlalchemy.engine import make_url  # noqa: E402

from app.core.access.preflight import CHECKS, inspect_organization  # noqa: E402
from app.core.tenancy import service as tenancy_service  # noqa: E402
from app.database.session import session_scope  # noqa: E402
from app.shared.config.settings import get_settings  # noqa: E402


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawTextHelpFormatter
    )
    scope = parser.add_mutually_exclusive_group(required=True)
    scope.add_argument("--org", type=uuid.UUID, action="append", help="organization id (repeatable)")
    scope.add_argument("--all-orgs", action="store_true", help="every organization")
    parser.add_argument("--details", action="store_true", help="print the affected identifiers")
    parser.add_argument("--json", type=Path, help="also write the full report to this file")
    return parser.parse_args(argv)


async def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    url = make_url(str(get_settings().database_url))
    print(f"Target: host={url.host} port={url.port} database={url.database} user={url.username}")
    print("Mode:   READ ONLY")

    if args.all_orgs:
        async with session_scope() as session:
            organizations = await tenancy_service.list_organizations(session)
        organization_ids = [organization.id for organization in organizations]
    else:
        organization_ids = list(args.org)

    full: dict[str, dict] = {}
    for organization_id in organization_ids:
        report = await inspect_organization(session_scope, organization_id)
        full[str(organization_id)] = report
        print(f"\nOrganization {organization_id}")
        findings = {key: rows for key, rows in report.items() if rows}
        if not findings:
            print("  nothing found")
        for key, rows in findings.items():
            print(f"  [{len(rows)}] {key}")
            print(f"      {CHECKS[key][0]}")
            if args.details:
                for row in rows:
                    print("      - " + ", ".join(f"{name}={value}" for name, value in row.items()))

    if args.json:
        args.json.write_text(json.dumps(full, indent=2), encoding="utf-8")
        print(f"\nFull report written to {args.json}")
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
