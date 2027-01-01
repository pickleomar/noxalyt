---
{
  "document_id": "runbook-web-business-logic-triage",
  "title": "Business-logic and client-configuration triage guide",
  "source_type": "runbook",
  "source_id": "noxalyt-runbooks",
  "source_version": "1",
  "retrieved_at": "2027-01-01T00:00:00+00:00",
  "review_status": "approved",
  "allowed_scopes": [
    "generic",
    "web",
    "prototype",
    "race",
    "triage"
  ],
  "source_refs": [
    "internal:runbooks/web-business-logic-triage"
  ],
  "license": "Project-authored",
  "attribution": "Noxalyt project"
}
---
# Business-logic and client-configuration triage guide

For client configuration override events, check prototype-key indicators and validation outcomes. For repeated purchase or inventory actions, compare timing flags, balances, and item metadata for race-condition signs. One anomalous action is not proof of exploitation.

Use allow-listed numeric and boolean fields plus evidence IDs. Never store raw request payloads, object prototypes, account balances beyond the needed bounded projection, or file contents.
