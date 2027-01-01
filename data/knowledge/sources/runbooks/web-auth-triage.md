---
{
  "document_id": "runbook-web-auth-triage",
  "title": "Web authentication triage guide",
  "source_type": "runbook",
  "source_id": "noxalyt-runbooks",
  "source_version": "1",
  "retrieved_at": "2027-01-01T00:00:00+00:00",
  "review_status": "approved",
  "allowed_scopes": [
    "generic",
    "web",
    "auth",
    "jwt",
    "session",
    "triage"
  ],
  "source_refs": [
    "internal:runbooks/web-auth-triage"
  ],
  "license": "Project-authored",
  "attribution": "Noxalyt project"
}
---
# Web authentication triage guide

Correlate login failures and successes, token rejections or acceptances, session creation, session adoption, rotation flags, and password reset events within a bounded capture. Algorithm mismatch or unexpected token-role changes are review signals that warrant checking decoder configuration and session provenance; rejected tokens alone do not prove compromise.

Do not store JWT values, signing secrets, passwords, reset tokens, or cookie values. Note missing authentication or session telemetry as a limitation.
