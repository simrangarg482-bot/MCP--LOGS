"""Copy postmortem action items from `postmortems.action_items` (JSON) into the
`action_items` ledger table.

Run AFTER migration `a9d3c6e1f4b7` and the new application version are deployed,
and BEFORE setting `ACTION_LEDGER_ENABLED=true`. It is not run by any
migration, worker or CI job. See `app/core/action_items/backfill.py` for the
full contract and `docs/operations/action-item-ledger.md` for the rollout.

Safe by default
---------------
* DRY RUN unless `--apply` is given: it only reports what it would do.
* The scope must be named: `--org <uuid>` (repeatable) or `--all-orgs`.
* `--apply` additionally requires `--yes`, and the target database host/name is
  printed first.
* Only inserts rows; postmortems are never modified or deleted. Re-running is a
  no-op for anything already copied.

Exit status: 0 clean; 1 if any postmortem could not be copied; 2 bad arguments.

Usage::

    python scripts/backfill_action_items.py --all-orgs                  # report only
    python scripts/backfill_action_items.py --org <uuid> --apply --yes
    python scripts/backfill_action_items.py --all-orgs --apply --yes
    # after running an OLDER application version for a while:
    python scripts/backfill_action_items.py --all-orgs --resync-mismatched --apply --yes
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

from app.core.action_items.backfill import BackfillReport, backfill_organization  # noqa: E402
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
    parser.add_argument("--apply", action="store_true", help="perform writes (default: dry run)")
    parser.add_argument("--yes", action="store_true", help="required together with --apply")
    parser.add_argument(
        "--resync-mismatched",
        action="store_true",
        help="re-read approved postmortems whose JSON disagrees with their rows",
    )
    return parser.parse_args(argv)


def _describe_target() -> str:
    url = make_url(str(get_settings().database_url))
    return f"host={url.host} port={url.port} database={url.database} user={url.username}"


def _print_report(report: BackfillReport) -> None:
    verb = "copied" if report.applied else "would copy"
    print(f"\nPostmortems examined:        {report.postmortems_seen}")
    print(f"  already have rows:         {report.already_present}")
    print(f"  no action items:           {report.without_items}")
    print(f"  {verb + ':':<27}{report.migrated} ({report.rows_created} item(s))")
    print(f"  unreadable JSON (skipped): {len(report.unreadable)}")
    for postmortem_id in report.unreadable:
        print(f"    postmortem {postmortem_id}")
    print(f"  failed:                    {len(report.failed)}")
    for postmortem_id, reason in report.failed:
        print(f"    postmortem {postmortem_id}: {reason}")
    print(f"  JSON/row mismatches:       {len(report.mismatched)} (resynced {report.resynced})")
    for postmortem_id in report.mismatched:
        print(f"    postmortem {postmortem_id}")
    print(f"Incidents with more than one postmortem: {len(report.duplicate_incidents)}")
    for incident_id, ids in report.duplicate_incidents.items():
        print(f"    incident {incident_id}: {', '.join(str(i) for i in ids)}")


async def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    if args.apply and not args.yes:
        print("--apply requires --yes (this will modify the database).", file=sys.stderr)
        return 2

    print(f"Target: {_describe_target()}")
    print("Mode:   " + ("APPLY" if args.apply else "DRY RUN (no writes)"))

    if args.all_orgs:
        async with session_scope() as session:
            organizations = await tenancy_service.list_organizations(session)
        organization_ids = [organization.id for organization in organizations]
    else:
        organization_ids = list(args.org)
    print(f"Organizations in scope: {len(organization_ids)}")

    report = BackfillReport(applied=args.apply)
    for organization_id in organization_ids:
        await backfill_organization(
            session_scope,
            organization_id,
            apply=args.apply,
            report=report,
            resync_mismatched=args.resync_mismatched,
        )
    _print_report(report)
    return 0 if report.clean else 1


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
