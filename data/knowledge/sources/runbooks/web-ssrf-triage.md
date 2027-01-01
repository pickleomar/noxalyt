---
{
  "document_id": "runbook-web-ssrf-triage",
  "title": "SSRF triage guide",
  "source_type": "runbook",
  "source_id": "noxalyt-runbooks",
  "source_version": "1",
  "retrieved_at": "2027-01-01T00:00:00+00:00",
  "review_status": "approved",
  "allowed_scopes": [
    "generic",
    "web",
    "ssrf",
    "triage"
  ],
  "source_refs": [
    "internal:runbooks/web-ssrf-triage"
  ],
  "license": "Project-authored",
  "attribution": "Noxalyt project"
}
---
# SSRF triage guide

When a server-side fetch event is observed, classify the destination scope such as loopback, private, link-local, or external, the outcome, and the surrounding request context. SSRF risk depends on whether untrusted input controlled the destination and what internal resources were reachable.

Do not replay captured URLs or store internal responses or credentials. Keep only allow-listed scope and outcome fields, and state when destination or network telemetry is missing.
