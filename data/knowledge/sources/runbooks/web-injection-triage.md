---
{
  "document_id": "runbook-web-injection-triage",
  "title": "Injection triage guide",
  "source_type": "runbook",
  "source_id": "noxalyt-runbooks",
  "source_version": "1",
  "retrieved_at": "2027-01-01T00:00:00+00:00",
  "review_status": "approved",
  "allowed_scopes": [
    "generic",
    "web",
    "injection",
    "triage"
  ],
  "source_refs": [
    "internal:runbooks/web-injection-triage"
  ],
  "license": "Project-authored",
  "attribution": "Noxalyt project"
}
---
# Injection triage guide

Correlate typed database statement events, application errors, validation results, and file write indicators within the same capture. A statement event or error burst is a review signal, not proof of successful injection. Check whether database metadata such as statement type, row count, query length, or duration changed around the event.

Do not include raw SQL text, result rows, database errors, file contents, or credentials in model packets or checkpoints. State missing or incomplete telemetry explicitly.
