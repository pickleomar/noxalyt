---
{
  "document_id": "runbook-web-access-control-triage",
  "title": "Access-control triage guide",
  "source_type": "runbook",
  "source_id": "noxalyt-runbooks",
  "source_version": "1",
  "retrieved_at": "2027-01-01T00:00:00+00:00",
  "review_status": "approved",
  "allowed_scopes": [
    "generic",
    "web",
    "access-control",
    "csrf",
    "triage"
  ],
  "source_refs": [
    "internal:runbooks/web-access-control-triage"
  ],
  "license": "Project-authored",
  "attribution": "Noxalyt project"
}
---
# Access-control triage guide

Examine authorization decisions using actor identity, owner relationship, object-access outcome, section, and role or permission changes. Distinguish denied attempts, successful privileged access, and state-changing cross-actor actions.

Use normalized event metadata and evidence IDs; avoid storing raw request parameters, unnecessary object identifiers, or session values. Confirm authorization expectations before labeling activity unauthorized.
