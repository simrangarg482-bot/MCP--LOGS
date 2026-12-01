# Cleanup quarantine

Files removed from the active project but kept so they can be recovered. Nothing here is used by the application, tests, CI or Docker. To restore a file, move it back to its original path.

**Warning:** do not run anything in `root_scripts/` without reading it first. Some scripts delete Redis keys, write to the database or enqueue jobs, against whatever the active settings point at. Most hardcode connector, organization or job IDs from past incidents.

## root_scripts/

| Original path | New path | Reason | References found | Checked after the move | Permanent deletion |
|---|---|---|---|---|---|
| `check_ai_job_connector.py` | `cleanup_quarantine/root_scripts/check_ai_job_connector.py` | One-off diagnostic from a past incident | Listed in git-ignored learning notes | Backend suite and import contracts (see Validation) | Yes, after your review |
| `check_connector_06a5.py` | `cleanup_quarantine/root_scripts/check_connector_06a5.py` | Copy of `check_ai_job_connector.py` with a different ID | Listed in git-ignored learning notes | Backend suite and import contracts (see Validation) | Yes, after your review |
| `check_connector_1ce2.py` | `cleanup_quarantine/root_scripts/check_connector_1ce2.py` | Copy of `check_ai_job_connector.py` with a different ID | Listed in git-ignored learning notes | Backend suite and import contracts (see Validation) | Yes, after your review |
| `check_connector_2896.py` | `cleanup_quarantine/root_scripts/check_connector_2896.py` | Copy of `check_ai_job_connector.py` with a different ID | Listed in git-ignored learning notes | Backend suite and import contracts (see Validation) | Yes, after your review |
| `check_connector_8ce5.py` | `cleanup_quarantine/root_scripts/check_connector_8ce5.py` | Copy of `check_ai_job_connector.py` with a different ID | Listed in git-ignored learning notes | Backend suite and import contracts (see Validation) | Yes, after your review |
| `check_connector_incidents.py` | `cleanup_quarantine/root_scripts/check_connector_incidents.py` | Copy of `check_ai_job_connector.py` with a different ID | Listed in git-ignored learning notes | Backend suite and import contracts (see Validation) | Yes, after your review |
| `check_connector_repo_map.py` | `cleanup_quarantine/root_scripts/check_connector_repo_map.py` | One-off diagnostic from a past incident | Listed in git-ignored learning notes | Backend suite and import contracts (see Validation) | Yes, after your review |
| `check_docs_by_repo.py` | `cleanup_quarantine/root_scripts/check_docs_by_repo.py` | One-off diagnostic from a past incident | Listed in git-ignored learning notes | Backend suite and import contracts (see Validation) | Yes, after your review |
| `check_ingested_documents.py` | `cleanup_quarantine/root_scripts/check_ingested_documents.py` | One-off diagnostic from a past incident | Listed in git-ignored learning notes | Backend suite and import contracts (see Validation) | Yes, after your review |
| `check_ingestion_job_status.py` | `cleanup_quarantine/root_scripts/check_ingestion_job_status.py` | One-off diagnostic from a past incident | Developer guide (updated); listed in git-ignored learning notes | Backend suite and import contracts (see Validation) | Yes, after your review |
| `check_internal_connectors.py` | `cleanup_quarantine/root_scripts/check_internal_connectors.py` | One-off diagnostic from a past incident | Listed in git-ignored learning notes | Backend suite and import contracts (see Validation) | Yes, after your review |
| `check_job_e867.py` | `cleanup_quarantine/root_scripts/check_job_e867.py` | One-off diagnostic from a past incident | Listed in git-ignored learning notes | Backend suite and import contracts (see Validation) | Yes, after your review |
| `check_mcp_logs_checkpoint.py` | `cleanup_quarantine/root_scripts/check_mcp_logs_checkpoint.py` | One-off diagnostic from a past incident | Listed in git-ignored learning notes | Backend suite and import contracts (see Validation) | Yes, after your review |
| `check_mcp_logs_connector.py` | `cleanup_quarantine/root_scripts/check_mcp_logs_connector.py` | Copy of `check_ai_job_connector.py` with a different ID | Developer guide (updated); listed in git-ignored learning notes | Backend suite and import contracts (see Validation) | Yes, after your review |
| `check_recent_ingestion_runs.py` | `cleanup_quarantine/root_scripts/check_recent_ingestion_runs.py` | One-off diagnostic from a past incident | Listed in git-ignored learning notes | Backend suite and import contracts (see Validation) | Yes, after your review |
| `check_two_connectors.py` | `cleanup_quarantine/root_scripts/check_two_connectors.py` | One-off diagnostic from a past incident | Listed in git-ignored learning notes | Backend suite and import contracts (see Validation) | Yes, after your review |
| `clear_all_stuck_locks.py` | `cleanup_quarantine/root_scripts/clear_all_stuck_locks.py` | Past-incident repair; **deletes Redis keys** | Listed in git-ignored learning notes | Backend suite and import contracts (see Validation) | Yes, after your review |
| `clear_stuck_ekip_repo_lock.py` | `cleanup_quarantine/root_scripts/clear_stuck_ekip_repo_lock.py` | Past-incident repair; **deletes Redis keys** | Listed in git-ignored learning notes | Backend suite and import contracts (see Validation) | Yes, after your review |
| `clear_stuck_ingestion_job.py` | `cleanup_quarantine/root_scripts/clear_stuck_ingestion_job.py` | Past-incident repair; **deletes Redis keys** | Listed in git-ignored learning notes | Backend suite and import contracts (see Validation) | Yes, after your review |
| `clear_stuck_locks.py` | `cleanup_quarantine/root_scripts/clear_stuck_locks.py` | Past-incident repair; **deletes Redis keys** | Developer guide (updated); listed in git-ignored learning notes | Backend suite and import contracts (see Validation) | Yes, after your review |
| `clear_stuck_mcp_logs_lock.py` | `cleanup_quarantine/root_scripts/clear_stuck_mcp_logs_lock.py` | Past-incident repair; **deletes Redis keys** | Developer guide (updated); listed in git-ignored learning notes | Backend suite and import contracts (see Validation) | Yes, after your review |
| `clear_stuck_ragflow_lock.py` | `cleanup_quarantine/root_scripts/clear_stuck_ragflow_lock.py` | Past-incident repair; **deletes Redis keys** | Listed in git-ignored learning notes | Backend suite and import contracts (see Validation) | Yes, after your review |
| `create_incidents_connector.py` | `cleanup_quarantine/root_scripts/create_incidents_connector.py` | One-off connector registration (**writes to the database**); `scripts/provision_internal_connectors.py` covers this | Listed in git-ignored learning notes | Backend suite and import contracts (see Validation) | Yes, after your review |
| `find_ragflow_connectors.py` | `cleanup_quarantine/root_scripts/find_ragflow_connectors.py` | One-off diagnostic from a past incident | Listed in git-ignored learning notes | Backend suite and import contracts (see Validation) | Yes, after your review |
| `get_arq_job_info.py` | `cleanup_quarantine/root_scripts/get_arq_job_info.py` | One-off diagnostic from a past incident | Developer guide (updated); listed in git-ignored learning notes | Backend suite and import contracts (see Validation) | Yes, after your review |
| `get_arq_job_results.py` | `cleanup_quarantine/root_scripts/get_arq_job_results.py` | One-off diagnostic from a past incident | Developer guide (updated); listed in git-ignored learning notes | Backend suite and import contracts (see Validation) | Yes, after your review |
| `list_connectors_for_new_org.py` | `cleanup_quarantine/root_scripts/list_connectors_for_new_org.py` | One-off diagnostic from a past incident | Listed in git-ignored learning notes | Backend suite and import contracts (see Validation) | Yes, after your review |
| `list_github_connectors.py` | `cleanup_quarantine/root_scripts/list_github_connectors.py` | One-off diagnostic from a past incident | Listed in git-ignored learning notes | Backend suite and import contracts (see Validation) | Yes, after your review |
| `test_direct_enqueue.py` | `cleanup_quarantine/root_scripts/test_direct_enqueue.py` | One-off debugging; **enqueues a real job** | Developer guide (updated); listed in git-ignored learning notes | Backend suite and import contracts (see Validation) | Yes, after your review |

## frontend_orphans/

| Original path | New path | Reason | References found | Checked after the move | Permanent deletion |
|---|---|---|---|---|---|
| `frontend/src/components/data/Pagination.tsx` | `cleanup_quarantine/frontend_orphans/Pagination.tsx` | Not imported anywhere | None | Typecheck, lint and build passed | Yes, if not planned for use |
| `frontend/src/components/ui/Tooltip.tsx` | `cleanup_quarantine/frontend_orphans/Tooltip.tsx` | Not imported anywhere | None (the dashboard `Tooltip` comes from Recharts) | Typecheck, lint and build passed | Yes, if not planned for use |
| `frontend/src/hooks/useMediaQuery.ts` | `cleanup_quarantine/frontend_orphans/useMediaQuery.ts` | Not imported anywhere | One comment in `useFocusTrap.ts` (updated) | Typecheck, lint and build passed | Yes, if not planned for use |

## unused_experiments/

| Original path | New path | Reason | References found | Checked after the move | Permanent deletion |
|---|---|---|---|---|---|
| `Claude outputs/get_arq_job_results.py` | `cleanup_quarantine/unused_experiments/get_arq_job_results.py` | Older copy that imports a module that no longer exists | Developer guide (updated) | Backend suite and import contracts (see Validation) | Yes |
| `scripts/test_milestone6.py` | `cleanup_quarantine/unused_experiments/test_milestone6.py` | Bootstrap smoke test from before signup existed | Comments in `app/core/tenancy/service.py` line 132 and `tests/core/tenancy/test_service.py` line 579 (**not updated**: both files have uncommitted work); developer guide | Backend suite and import contracts (see Validation) | Yes, after those comments are updated |
| `package-lock.json` | `cleanup_quarantine/unused_experiments/package-lock.json` | Empty lockfile; there is no root `package.json` | None (`frontend/package-lock.json` is separate) | Frontend build passed | Yes |

## old_documents/

| Original path | New path | Reason | References found | Checked after the move | Permanent deletion |
|---|---|---|---|---|---|
| `EKIP_CODE_READING_ROADMAP.md` | `cleanup_quarantine/old_documents/EKIP_CODE_READING_ROADMAP.md` | Reading guide that mostly describes Milestones 8-9 | Developer guide and `docs/USER_TESTING_GUIDE.md` (updated); git-ignored learning notes | Reference search | No; historical record |
| `docs/new.md` | `cleanup_quarantine/old_documents/new.md` | Empty file | Listed in git-ignored learning notes | Reference search | Yes |

## Related changes outside this folder

**Moved to `scripts/ops/`** (read-only diagnostics; only docstring usage notes changed): `check_arq_queue.py`, `check_connector_locks.py`, `check_db_activity.py`, `check_db_size.py`. `check_db_activity.py` prefers the owner credential (`MIGRATION_DATABASE_URL`).

**Moved out of the repository:** `Claude outputs/AUTOGRAM_INTERVIEW_QUESTIONS_PARTIAL.md` belongs to a different project. It is now in `Documents/moved-out-of-ekip/`. Earlier commits still contain it.

**Deleted as generated output** (recoverable from Git history, now ignored by `frontend/.gitignore`):

- `frontend/vite.config.ts.timestamp-1788778735056-69492ce7ac21c.mjs`
- `frontend/.vite/deps_temp_9b20f084/package.json`
- `frontend/tsconfig.tsbuildinfo`
- `frontend/tsconfig.node.tsbuildinfo`
- `frontend/e2e-report/index.html`

## Validation

Run on 2026-12-01 on branch `ekip-testing`, with dummy local database and Redis URLs.

| Check | Before | After |
|---|---|---|
| Backend tests (`tests/` except `tests/ingestion_retrieval`) | 2490 passed, 919 skipped, 3 failed | Same |
| Import contracts (`lint-imports`) | 7 kept | 7 kept |
| Frontend typecheck, lint, build | Passed | Passed |
| Import of application entrypoints and main scripts | Not run | Passed |

The 3 failures are in `tests/performance/test_p0_benchmarks.py`, which needs a live PostgreSQL server. Not run: `tests/ingestion_retrieval` (can call live services), Postgres-gated tests (skipped), Playwright tests, the evaluation gate, and a Docker build.
