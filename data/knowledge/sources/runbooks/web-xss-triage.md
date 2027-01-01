---
{
  "document_id": "runbook-web-xss-triage",
  "title": "Cross-site scripting triage guide",
  "source_type": "runbook",
  "source_id": "noxalyt-runbooks",
  "source_version": "1",
  "retrieved_at": "2027-01-01T00:00:00+00:00",
  "review_status": "approved",
  "allowed_scopes": [
    "generic",
    "web",
    "xss",
    "triage"
  ],
  "source_refs": [
    "internal:runbooks/web-xss-triage"
  ],
  "license": "Project-authored",
  "attribution": "Noxalyt project"
}
---
# Cross-site scripting triage guide

Review stored-content, moderation, and browser follow-up events together. Indicators such as script or HTML markup flags and later client data receipt can support review when corroborated by actor and session context; they do not by themselves confirm compromise.

Keep rendered content out of investigation packets and cite only evidence IDs and normalized event fields. Note whether moderation or review occurred and whether admin or bot activity is visible.
