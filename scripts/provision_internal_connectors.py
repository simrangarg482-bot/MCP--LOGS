"""Register the internal `incidents` and `runbooks` connectors for organizations
that lack them, so their incidents and postmortems get indexed.

New organizations get them automatically; this covers existing ones. A source
that already has a connector in any status (including disconnected) is left
alone. Dry run by default.

    python scripts/provision_internal_connectors.py --all-orgs
    python scripts/provision_internal_connectors.py --all-orgs --apply
    python scripts/provision_internal_connectors.py --org <uuid> --apply

A new connector is `active`, so the next scheduled reconciliation performs its
first full sync. Needs the same key-management settings as the API.
"""

from __future__ import annotations

import argparse
import asyncio
import sys
import uuid
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from sqlalchemy.engine import make_url  # noqa: E402

from app.core.tenancy import service as tenancy_service  # noqa: E402
from app.database.session import session_scope, set_tenant_context  # noqa: E402
from app.shared.config.settings import get_settings  # noqa: E402


async def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawTextHelpFormatter
    )
    scope = parser.add_mutually_exclusive_group(required=True)
    scope.add_argument("--org", type=uuid.UUID, action="append")
    scope.add_argument("--all-orgs", action="store_true")
    parser.add_argument("--apply", action="store_true", help="write (default: report only)")
    args = parser.parse_args(argv)

    url = make_url(str(get_settings().database_url))
    print(f"Target: host={url.host} port={url.port} database={url.database} user={url.username}")
    print("Mode:  ", "APPLY" if args.apply else "DRY RUN (nothing is saved)")

    organization_ids = args.org
    if args.all_orgs:
        async with session_scope() as session:
            organization_ids = [o.id for o in await tenancy_service.list_organizations(session)]

    for organization_id in organization_ids:
        async with session_scope() as session:
            await set_tenant_context(session, organization_id)
            created = await tenancy_service.provision_internal_connectors(session, organization_id)
            if not args.apply:
                await session.rollback()
        verb = "created" if args.apply else "would create"
        print(f"{organization_id}: {verb} {', '.join(created) if created else 'nothing'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
