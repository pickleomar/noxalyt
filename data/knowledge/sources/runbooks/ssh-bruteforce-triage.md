---
{
  "document_id": "runbook-ssh-bruteforce-triage",
  "title": "SSH brute-force triage guide",
  "source_type": "runbook",
  "source_id": "noxalyt-runbooks",
  "source_version": "1",
  "retrieved_at": "2026-12-24T00:00:00+00:00",
  "review_status": "approved",
  "allowed_scopes": ["generic", "ssh", "triage"],
  "source_refs": ["internal:runbooks/ssh-bruteforce-triage"],
  "license": "Project-authored",
  "attribution": "Noxalyt project"
}
---
# SSH brute-force triage guide

Repeated failed SSH password attempts followed by a successful login are a
triage signal, not proof of compromise. Check the source, affected account,
time window, and any later activity for context.

When source metadata is missing or logs are incomplete, state the limitation
instead of inferring compromise. Distinguish observed authentication events
from hypotheses about account misuse.

Do not store or include passwords, keys, or raw authentication payloads in
investigation packets.
