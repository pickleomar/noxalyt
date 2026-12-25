---
{
  "document_id": "runbook-web-request-triage",
  "title": "Web request triage guide",
  "source_type": "runbook",
  "source_id": "noxalyt-runbooks",
  "source_version": "1",
  "retrieved_at": "2026-12-24T00:00:00+00:00",
  "review_status": "approved",
  "allowed_scopes": ["generic", "web", "triage"],
  "source_refs": ["internal:runbooks/web-request-triage"],
  "license": "Project-authored",
  "attribution": "Noxalyt project"
}
---
# Web request triage guide

For public-facing web alerts, use normalized request metadata and application
audit events rather than raw request or response bodies. Compare status codes,
timing, actor/session changes, and related evidence windows before deciding
whether an event needs review or more evidence.

Keep unknown or incomplete observations explicit. A single anomalous request
does not establish exploitation; correlate within the same capture and note
unavailable evidence.

Prefer typed observations and evidence IDs over raw payloads, file contents,
tokens, or credentials.
