# Phase 4 completion summary

**Status:** Phase 4 controlled response, case/workflow response state, API
lifecycle, local auth/RBAC, and response security tests are implemented and
verified. The only enabled action remains the deterministic
`sandbox_noop` against `stub-sandbox`; no real lab state is changed.

## 1. Delivered slices

| Area | Implementation | Record |
| --- | --- | --- |
| Proposal validation and hashing | Canonical proposal SHA-256, allow-list policy, strict field/parameter checks, explicit rejection of unsupported actions/targets | `src/noxalyt/response/policy.py` |
| Approval gate and executor | `PolicyApprovalGate`, `AllowListedSandboxExecutor`, fail-closed adapter handling, verification references | `src/noxalyt/response/fake.py` (historical module name kept; aliases point to real implementations) |
| Response orchestration | Separate decision/execution flow, stale/mutated proposal invalidation, atomic execution claims, idempotent receipt replay | `src/noxalyt/response/service.py` |
| State schema migration 3 | Proposal hash/version, approval/receipt hashes, unique receipt idempotency key, execution claims, migration backfill | `src/noxalyt/state/store.py` |
| Workflow/proposal API | Separate `POST /decision` and `POST /execute`, receipt read route, proposal hash/version metadata, hash/version in audit payloads | `apps/api/foundation_routes.py` |
| Local auth/RBAC | Bearer-token auth with `viewer`/`analyst`/`admin` roles, actor derivation, explicit no-auth dev mode | `apps/api/auth.py`, route dependencies in `apps/api/main.py` |
| Documentation | API/auth/RBAC, lifecycle, validation, persistence, error behavior, scope limits | [`docs/api.md`](api.md) |
| Tests | Policy/hash/auth/store unit tests plus API lifecycle/RBAC/tamper/idempotency tests | `tests/test_response_security.py`, `apps/api/tests/test_response_api.py` |

## 2. Lifecycle and invariants

```text
proposed
  ├─ rejected ───────────────────────────────► never executes
  └─ approved (exact proposal_sha256)
       └─ admin POST /execute ───────────────► executed (succeeded) | failed
            └─ retry returns same receipt, idempotent=true
```

- `POST /api/proposals/{id}/decision` only records a decision; approval does not
  execute.
- `POST /api/proposals/{id}/execute` is a separate admin action, checks the
  exact approved hash, revalidates policy, and persists a receipt.
- Proposal revisions increment `proposal_version`, return status to `proposed`,
  and leave old approvals with a stale hash. Direct DB tampering is detected by
  the stored-vs-computed hash integrity check or approval-hash mismatch.
- Duplicate/concurrent execution returns the existing receipt or `409` while a
  claim is held; an executor is never invoked twice for one proposal hash.
- Rejections never authorize execution.
- Failed execution is persisted with `receipt.status: "failed"` and
  `execution.failed` audit event, distinct from success.
- Execution receipts include status, sanitized outcome, verification
  references, proposal hash, and idempotency key.

## 3. State persistence

`SqliteStateStore` migrates from schema 2 to 3:

- `action_proposals`: `proposal_sha256`, `proposal_version`
- `approval_decisions`: `proposal_sha256`
- `execution_receipts`: `proposal_sha256`, unique `idempotency_key`
- `execution_claims`: atomic per-proposal execution claim

Existing rows are backfilled with canonical proposal hashes. Existing cases,
workflow runs, checkpoints, and findings/evidence links in run `result_json`
remain compatible. Audit events record workflow/proposal/decision/execution
transitions with hashes and references, not raw parameters, bodies, or
credentials.

## 4. Auth and RBAC

- Auth is enabled when `NOXALYT_AUTH_TOKENS` is configured (JSON token map to
  unique actor/role entries). Local development without it remains usable;
  `NOXALYT_AUTH_MODE=disabled` explicitly opts out, and
  `NOXALYT_AUTH_MODE=required` (or `NOXALYT_AUTH_REQUIRED=1`) fails startup if
  tokens are missing.
- `viewer` reads; `analyst` also opens cases, starts/resumes workflows, starts
  SLM investigations, and approves/rejects proposals; `admin` also executes.
- When auth is enabled the decision actor is derived from the bearer token and
  a mismatched caller-supplied `actor` is rejected. When disabled, the legacy
  required `actor` field remains for local compatibility.
- Invalid tokens return `401`; insufficient roles return `403`.

## 5. Exit-gate status

| Exit gate | Status | Evidence |
| --- | --- | --- |
| Approved action executes at most once | Met | Atomic claim + unique receipt idempotency index; four-way concurrent API test asserts exactly one adapter call |
| Rejected action never executes | Met | Foundation rejection test and response API out-of-scope/rejection tests; execute returns `409` |
| Proposal mutation invalidates prior approval | Met | Store revision test, API revision, direct content tamper, and tamper-content+stored-hash stale-approval tests |
| Execution produces persisted receipt and verification reference | Met | Default `sandbox:noop` receipt persisted with hash/idempotency key; reloaded via proposal/receipt route; audit persisted |
| Existing API tests pass | Met | API suite `Ran 20 tests — OK` (including 15 pre-existing tests updated for separated execution) |
| Unauthorized roles blocked | Met | Auth API test covers no/invalid token `401`, viewer write `403`, analyst execute `403`, admin execute `200`, actor spoof `422` |

## 6. Verification commands and results

Run from the repository root:

```sh
PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m unittest discover -s tests
# Ran 147 tests in 2.432s — OK (skipped=2)

PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m unittest discover -s apps/api/tests
# Ran 20 tests in 5.302s — OK

PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m unittest tests.test_response_security
# Ran 7 tests in 0.017s — OK

PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m unittest apps.api.tests.test_response_api
# Ran 5 tests in 2.662s — OK

PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m unittest \
  tests.test_agent_security tests.test_tools tests.test_agents
# Ran 26 tests in 0.636s — OK
```

The two skipped core tests are the optional real FastEmbed and Neo4j
integration tests requiring their documented environments. The API suite emits
an expected logged traceback from the existing bad-batch test; the test passes.

## 7. Scope limits and deferred work

- Only `sandbox_noop` / `stub-sandbox` is enabled. No real reversible lab
  mutation adapter or post-action lab telemetry link is implemented, so the
  receipt's `sandbox:noop` verification reference proves the no-op path only,
  not a lab state change.
- Authentication is local opaque-token RBAC, not production SSO/JWT/mTLS;
  disabled auth is only for localhost development.
- Proposal/approval/receipt UI, LLMOps read APIs/views, and audit/experiment
  monitoring remain Phase 5.
- Live-lab readiness/monitoring beyond the existing web shadow feed is a
  separate follow-up slice; Phase 4 does not claim new live monitoring.
- No code was committed or pushed as part of this work; repository owners keep
  commit/branch/push control.
