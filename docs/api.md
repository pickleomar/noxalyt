# Noxalyt analyst API, controlled response, and RBAC (Phase 4)

**Status:** Phase 4 controlled-response, state migration, API, local auth/RBAC,
and security tests are implemented. The default response action remains the
allow-listed deterministic `sandbox_noop` on `stub-sandbox`; no real lab state
is changed.

## 1. What changed from the walking skeleton

The Phase 1 walking skeleton executed an approved proposal inside the decision
endpoint. Phase 4 separates the lifecycle into two explicit permissions:

```text
proposal (proposed)
   ├── POST /decision {decision: "rejected"} -> rejected (terminal; never executes)
   └── POST /decision {decision: "approved"} -> approved
          └── POST /execute (admin) -> executed (succeeded) | failed (terminal)
```

Key invariants:

- Approving a proposal does **not** execute it.
- Execution requires a separate `POST /api/proposals/{proposal_id}/execute`
  request and the `admin` role when authentication is enabled.
- Approval and rejection bind to the exact canonical proposal SHA-256 hash.
  Changing proposal content invalidates old approvals.
- Validation is allow-list-first. Unknown actions, targets, parameters, or
  malformed evidence/rationale/risk fields are rejected before approval.
- Receipts are persisted with status, verification references, proposal hash,
  and an idempotency key; retries return the existing receipt and do not invoke
  the executor again.
- Every state change writes a redacted `audit_events` row.

## 2. Authentication and roles

### Local development configuration

Authentication is disabled when `NOXALYT_AUTH_TOKENS` is not configured. This
keeps the localhost console usable for development and existing API tests.
`NOXALYT_AUTH_MODE=disabled` makes that choice explicit.

For authenticated local runs, set `NOXALYT_AUTH_TOKENS` to a JSON object mapping
opaque bearer tokens to unique actor names and roles:

```sh
export NOXALYT_AUTH_TOKENS='{
  "dev-viewer-token": {"actor": "viewer-1", "role": "viewer"},
  "dev-analyst-token": {"actor": "analyst-1", "role": "analyst"},
  "dev-admin-token": {"actor": "admin-1", "role": "admin"}
}'
export NOXALYT_AUTH_MODE=required
python -m uvicorn apps.api.main:create_app --factory --host 127.0.0.1 --port 8001
```

| Variable | Behavior |
| --- | --- |
| `NOXALYT_AUTH_TOKENS` | Optional JSON token map. When non-empty, authentication is enabled. |
| `NOXALYT_AUTH_MODE` | `auto` (default; enabled if tokens exist), `disabled` (explicit local no-auth escape hatch), or `required` (refuse startup without tokens). |
| `NOXALYT_AUTH_REQUIRED` | Backward-compatible boolean alias (`1`/`true`/`yes`) for requiring configured tokens. |

Invalid JSON, duplicate actor names, unknown roles, empty tokens, or an invalid
mode fail startup. Clients send `Authorization: Bearer <token>`. Tokens are
compared in constant time, are never written to the database or logs, and are
not a replacement for production SSO/IAM.

### Role hierarchy

| Role | Permissions |
| --- | --- |
| `viewer` | Read routes: status, saved alerts/observations/cases, evidence, saved SLM investigations, workflow runs/checkpoints, proposals, receipts, and audit events. |
| `analyst` | `viewer` plus open case, start SLM investigation, start/resume workflow runs, and approve/reject proposals. |
| `admin` | `analyst` plus execute approved proposals. |

Missing or invalid credentials return `401`. An authenticated role below the
required role returns `403`.

Decision actor handling:

- **Auth enabled:** the actor is derived from the authenticated principal. If a
  caller supplies `actor`, it must exactly match the authenticated actor or the
  request returns `422`. Omitting `actor` is valid.
- **Auth disabled (local dev):** `actor` remains required in the decision body
  for compatibility with the local walking skeleton.

## 3. Endpoints

### Existing analyst routes (auth-checked when enabled)

| Method | Path | Minimum role | Purpose |
| --- | --- | --- | --- |
| `GET` | `/api/status` | `viewer` | Review/shadow feed state. |
| `GET` | `/api/alerts`, `/api/alerts/{alert_id}` | `viewer` | List/detail saved alerts. |
| `GET` | `/api/observations`, `/api/observations/{item_id}` | `viewer` | List/detail observations. |
| `GET` | `/api/alerts/{alert_id}/evidence/{event_id}` | `viewer` | Verify and read cited alert evidence. |
| `GET` | `/api/observations/{item_id}/evidence/{event_id}` | `viewer` | Verify and read cited observation evidence. |
| `POST` | `/api/alerts/{alert_id}/case` | `analyst` | Open or reuse a saved case. Read-only (`409`) in shadow mode. |
| `GET` | `/api/cases`, `/api/cases/{case_id}` | `viewer` | List/detail saved cases. |
| `GET` | `/api/cases/{case_id}/evidence/{event_id}` | `viewer` | Verify and read cited case evidence. |
| `GET` | `/api/cases/{case_id}/slm-investigations` | `viewer` | List saved SLM investigations. |
| `POST` | `/api/cases/{case_id}/slm-investigations` | `analyst` | Start an asynchronous local investigation; read-only (`409`) in shadow mode. |

### Workflow, proposal, execution, and audit routes

| Method | Path | Minimum role | Purpose |
| --- | --- | --- | --- |
| `POST` | `/api/cases/{case_id}/workflow-runs` | `analyst` | Start a workflow run and persist run/proposals. |
| `POST` | `/api/workflow-runs/{run_id}/resume` | `analyst` | Resume from the latest valid checkpoint. |
| `GET` | `/api/workflow-runs/{run_id}/checkpoints` | `viewer` | List checkpoint summaries (no state payloads). |
| `GET` | `/api/cases/{case_id}/workflow-runs` | `viewer` | List persisted runs for a case. |
| `GET` | `/api/workflow-runs/{run_id}` | `viewer` | Read one workflow run/result. |
| `GET` | `/api/cases/{case_id}/proposals` | `viewer` | List action proposals and lifecycle state. |
| `GET` | `/api/proposals/{proposal_id}` | `viewer` | Read proposal, hash/version, approvals, and receipts. |
| `GET` | `/api/proposals/{proposal_id}/receipts` | `viewer` | List execution receipts. |
| `POST` | `/api/proposals/{proposal_id}/decision` | `analyst` | Record approval or rejection. Never executes. |
| `POST` | `/api/proposals/{proposal_id}/execute` | `admin` | Execute one approved exact proposal; idempotent. |
| `GET` | `/api/cases/{case_id}/audit-events` | `viewer` | List case audit events. |

### Decision request

```json
{
  "decision": "approved",
  "reason": "Reviewed evidence and scope."
}
```

With authentication disabled, include `"actor": "analyst-1"`. Unknown fields
return `422`; `reason` is optional and bounded to 1000 characters. A proposal
not in `proposed` status returns `409`.

Successful decision response shape:

```json
{
  "proposal": {"proposal_id": "…", "status": "approved", "proposal_sha256": "…", "proposal_version": 1, "…": "…"},
  "decision": {"proposal_id": "…", "decision": "approved", "actor": "analyst-1", "proposal_sha256": "…", "…": "…"},
  "receipt": null
}
```

A rejected decision returns a rejected proposal and `receipt: null`; calling
`/execute` later returns `409`.

### Execute request

```sh
curl -s -X POST \
  -H "Authorization: Bearer $NOXALYT_ADMIN_TOKEN" \
  http://127.0.0.1:8001/api/proposals/<proposal_id>/execute
```

Successful first execution returns:

```json
{
  "proposal": {"proposal_id": "…", "status": "executed", "…": "…"},
  "decision": {"decision": "approved", "actor": "analyst-1", "proposal_sha256": "…", "…": "…"},
  "receipt": {
    "proposal_id": "…",
    "status": "succeeded",
    "outcome": "Allow-listed sandbox no-op completed; no lab state changed.",
    "verification_refs": ["sandbox:noop"],
    "timestamp": "…",
    "proposal_sha256": "…",
    "idempotency_key": "<proposal_id>:<proposal_sha256>"
  },
  "idempotent": false
}
```

A retry returns `200` with the same receipt and `"idempotent": true`. Failed
execution is recorded distinctly with `status: "failed"`, proposal status
`failed`, and an `execution.failed` audit event. At most once execution is
enforced by an in-process lock, an atomic SQLite execution claim, and a unique
receipt idempotency index; a concurrent attempt while another process holds
the claim returns `409` rather than invoking the executor twice.

## 4. Proposal validation and canonical binding

`src/noxalyt/response/policy.py` defines the allow-list and canonical hash:

- Required fields: `proposal_id`, `case_id`, `action_type`, `target`,
  `parameters` (JSON object), `evidence_ids` (non-empty unique list), `rationale`
  (1–1000 characters), and `risk` (`low|medium|high|unknown`).
- Canonical hash: SHA-256 over sorted, compact JSON of
  `proposal_id`, `case_id`, `action_type`, `target`, `parameters`,
  `evidence_ids`, `rationale`, and `risk`. Lifecycle fields such as status do
  not change the hash.
- Allowed action/target: `sandbox_noop` / `stub-sandbox` only.
- Allowed parameters for `sandbox_noop`: optional short printable-string keys
  `case_id` (must equal the proposal case), `mode`, and `agent_mode`
  (`single|multi`). Any other key or value type is rejected.
- `shell`, HTTP write, arbitrary host targets, path/command arguments, and
  unknown action types are not representable in the allow-list.

The store persists `proposal_sha256` and `proposal_version` on each proposal.
A content change through the store revision path increments the version,
returns the proposal to `proposed`, and leaves prior approval rows with the old
hash, making them stale. Direct database tampering without updating the stored
hash is detected by the `proposal_hash_valid` integrity check; tampering with
both content and stored hash is detected because the recorded approval hash no
longer matches the current content.

`ApprovalDecision` and `ExecutionReceipt` include `proposal_sha256`; receipts
also include `idempotency_key`. The executor revalidates the proposal and
rejects missing/mismatched approval hashes, rejections, unsupported actions, or
out-of-scope targets before invoking any adapter. Adapter failures are
sanitized and fail closed (`status: "failed"`, no verification reference).

## 5. State persistence

`SqliteStateStore` schema migration 3 adds:

- `action_proposals.proposal_sha256` and `proposal_version`;
- `approval_decisions.proposal_sha256`;
- `execution_receipts.proposal_sha256` and unique `idempotency_key`;
- `execution_claims` for atomic at-most-once claims.

Migration backfills hashes for existing proposal/approval/receipt rows. Existing
case snapshots, workflow runs, checkpoints, and the `cases` table stay
compatible. Findings and evidence links remain persisted in the workflow run
`result_json` and checkpoint state, with audit events recording lifecycle
transitions. Audit payloads contain hashes, actor, decision/status,
idempotency keys, and verification references, not raw parameters or secrets.

## 6. Error behavior

| Status | When |
| --- | --- |
| `401` | Missing or invalid bearer token when auth is enabled. |
| `403` | Authenticated role is lower than the route requirement. |
| `404` | Case, run, or proposal does not exist. |
| `409` | Not awaiting decision; not approved; rejection; stale approval; tampered proposal; already completed/failed state; shadow-mode write; execution in progress. |
| `422` | Malformed request fields, invalid decision/actor, or proposal fails action/target/parameter policy validation. |

## 7. Verification and scope limits

Phase 4 tests:

```sh
.venv/bin/python -m unittest tests.test_response_security -v
.venv/bin/python -m unittest discover -s tests
.venv/bin/python -m unittest discover -s apps/api/tests -v
```

Coverage includes authorization/RBAC, actor derivation, rejection isolation,
approval/execution separation, content mutation and DB tampering invalidation,
allow-list rejection, idempotent duplicate execution, failed receipts, audit
persistence, and all existing analyst/foundation API tests.

Limitations: `sandbox_noop` is the only enabled action, so there is no real
reversible lab mutation or post-action lab telemetry link yet; lab adapters can
be supplied to `AllowListedSandboxExecutor` later without changing contracts.
Authentication is local opaque-token auth, not SSO/JWT/mTLS, and no-auth mode
is intended only for localhost development. The dashboard proposal/approval UI
and LLMOps read views are Phase 5 work.
