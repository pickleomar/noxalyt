---
{
  "document_id": "runbook-file-access-triage",
  "title": "File-access triage guide",
  "source_type": "runbook",
  "source_id": "noxalyt-runbooks",
  "source_version": "1",
  "retrieved_at": "2027-01-01T00:00:00+00:00",
  "review_status": "approved",
  "allowed_scopes": [
    "generic",
    "web",
    "filesystem",
    "triage"
  ],
  "source_refs": [
    "internal:runbooks/file-access-triage"
  ],
  "license": "Project-authored",
  "attribution": "Noxalyt project"
}
---
# File-access triage guide

Review file read or write events together with path-scope indicators, SQL statement events if present, and surrounding application activity. A path-scope escape or unexpected write location is a signal requiring validation against application policy; it does not establish what file contents were read or written.

Never store raw paths, SQL queries, file contents, or flags in investigation packets or checkpoints. Record only normalized scopes, outcomes, and evidence references.
