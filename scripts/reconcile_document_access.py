"""Reconcile existing indexed documents with the project access rules.

See `app/ingestion/reconcile.py` for the rules. DRY RUN BY DEFAULT: it reads in
READ ONLY transactions and prints, per organization, how many documents fall in
each category, why, and what still violates the rules.

    python scripts/reconcile_document_access.py --all-orgs
    python scripts/reconcile_document_access.py --org <uuid> --details --json report.json

Applying needs two flags and, for now, a LOCAL database:

    python scripts/reconcile_document_access.py --all-orgs --apply --yes
    python scripts/reconcile_document_access.py --org <uuid> --apply --yes \\
        --assign jira=<connector uuid>
    python scripts/reconcile_document_access.py --org <uuid> --apply --yes --resync-runbooks

`--resync-runbooks` first runs a full sync of each connected runbooks
connector, so current postmortem text replaces stale versions (this embeds
text and so needs the embedding model).

Nothing is deleted from `documents`. Quarantine is reversible: fix the cause and
run again. Safe to interrupt and repeat.

Exit status: 0 verification clean (or dry run); 1 violations remain after
applying; 2 refused.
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

from app.core.tenancy import service as tenancy_service  # noqa: E402
from app.database.session import session_scope, set_tenant_context  # noqa: E402
from app.ingestion import lifecycle, reconcile  # noqa: E402
from app.ingestion import service as ingestion_service  # noqa: E402
from app.shared.config.settings import get_settings  # noqa: E402

LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})


def _assignment(value: str) -> tuple[str, uuid.UUID]:
    source, _, connector = value.partition("=")
    return source, uuid.UUID(connector)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawTextHelpFormatter
    )
    scope = parser.add_mutually_exclusive_group(required=True)
    scope.add_argument("--org", type=uuid.UUID, action="append")
    scope.add_argument("--all-orgs", action="store_true")
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--yes", action="store_true", help="required together with --apply")
    parser.add_argument("--assign", type=_assignment, action="append", default=[],
                        help="source=connector_uuid, for one organization")
    parser.add_argument("--resync-runbooks", action="store_true")
    parser.add_argument("--batch-size", type=int, default=200)
    parser.add_argument("--details", action="store_true", help="list affected document ids")
    parser.add_argument("--json", type=Path)
    args = parser.parse_args(argv)
    if args.assign and (args.all_orgs or len(args.org) != 1):
        parser.error("--assign needs exactly one --org")
    if args.resync_runbooks and not args.apply:
        parser.error("--resync-runbooks writes, so it needs --apply")
    return args


def refusal(args: argparse.Namespace, host: str | None) -> str | None:
    """Why this run must not write, or None."""
    if not args.apply:
        return None
    if not args.yes:
        return "--apply also needs --yes."
    if host not in LOCAL_HOSTS:
        return (
            f"--apply is only allowed against a local database; the target host is {host!r}. "
            "Applying to a hosted database has not been approved."
        )
    return None


async def _resync_runbooks(organization_id: uuid.UUID) -> None:
    async with session_scope() as session:
        await set_tenant_context(session, organization_id)
        ids = (
            await session.execute(
                text(
                    "SELECT id FROM connector_configs WHERE organization_id = :o "
                    "AND source = 'runbooks' AND status <> 'disconnected'"
                ),
                {"o": organization_id},
            )
        ).scalars().all()
    for connector_id in ids:
        async with session_scope() as session:
            job = await ingestion_service._execute_ingestion_job(
                session, connector_id, force_full_sync=True
            )
        print(f"  runbooks resync {connector_id}: {job.status}, {job.documents_processed} updated")


async def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    url = make_url(str(get_settings().database_url))
    print(f"Target: host={url.host} port={url.port} database={url.database} user={url.username}")
    reason = refusal(args, url.host)
    if reason:
        print(f"REFUSED: {reason}")
        return 2
    print("Mode:  ", "APPLY" if args.apply else "DRY RUN (read-only; nothing is changed)")

    organization_ids = args.org
    if args.all_orgs:
        async with session_scope() as session:
            organization_ids = [o.id for o in await tenancy_service.list_organizations(session)]

    output: dict[str, dict] = {}
    violations = 0
    for organization_id in organization_ids:
        print(f"\nOrganization {organization_id}")
        if args.resync_runbooks:
            await _resync_runbooks(organization_id)
        report = await reconcile.reconcile_organization(
            session_scope, organization_id, apply=args.apply, batch_size=args.batch_size,
            assignments=dict(args.assign),
        )
        if args.apply:
            await lifecycle.run_backfill(
                session_scope, organization_ids=[organization_id], apply=True, phase="all",
                batch_size=args.batch_size, sleep_seconds=0, include_soft_deleted=False,
                log=lambda message: None,
            )
        verification = await reconcile.verify_organization(session_scope, organization_id)
        for category, count in sorted(report.counts.items()):
            print(f"  [{count}] {category}")
            print(f"      {reconcile.CATEGORIES[category]}")
            if args.details:
                for document_id in report.documents.get(category, []):
                    print(f"      - {document_id}")
        print(f"  current documents examined: {sum(report.counts.values())}; "
              f"{'changed' if args.apply else 'would change'}: {report.changed}")
        print("  verification (all must be 0 before enforcement):")
        for name, count in verification.items():
            print(f"      {count}  {name}")
        violations += sum(verification.values())
        output[str(organization_id)] = {
            "counts": dict(report.counts), "documents": report.documents,
            "changed": report.changed, "verification": verification,
        }

    if args.json:
        args.json.write_text(json.dumps(output, indent=2), encoding="utf-8")
        print(f"\nFull report written to {args.json}")
    if args.apply:
        print("\nVERIFICATION CLEAN" if not violations else f"\n{violations} violation(s) remain")
        return 1 if violations else 0
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
