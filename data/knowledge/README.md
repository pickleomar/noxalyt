# Noxalyt knowledge sources

`data/knowledge/sources/` holds small, approved, shareable knowledge snapshots
used by Phase 2 ingestion and retrieval tests. Generated indexes belong under
ignored `data/local/knowledge/`, not here.

## Current snapshots

- `runbooks/` — project-authored SOC triage runbooks in Markdown with JSON
  front matter.
- `mitre-attack/` — a small curated ATT&CK technique subset.
- `cwe/` — a small curated weakness subset.
- `owasp/` — curated OWASP Top 10 and cheat-sheet guidance records.
- `cve/` — curated vulnerability/advisory records grouped by product
  (Log4j, PyJWT/JWT libraries, Flask, cryptography, OpenSSH, NGINX).
- `threat-intel/` — a safe synthetic fixture; not a live feed and not proof of
  compromise.

Current snapshot totals: 68 approved documents/chunks (10 runbooks, 6 ATT&CK,
15 CWE, 9 OWASP guidance, 27 CVE/advisory, 1 threat-intel), zero redactions.

## Source format

Markdown files start with JSON front matter between `---` lines and contain
the document body after the closing delimiter.

JSONL files hold one JSON document object per line. A JSON file may hold one
object or an array of objects. Every document needs:

- `document_id`, `title`
- `source_type`: `runbook`, `mitre_attack`, `cwe`, `cve`, `owasp`, or `threat_intel`
- `source_id`, `source_version`, `retrieved_at` (UTC ISO-8601)
- `review_status` (`approved` is required for ingestion)
- `allowed_scopes`, `source_refs`
- `content`

Optional fields are `license`, `attribution`, and `evidence_ids`. The loader
redacts known secret forms before computing `content_sha256` and never indexes
unapproved documents.

Do not add raw payloads, request/response bodies, SQL text, file contents,
flag values, credentials, tokens, private keys, or held-out evaluation labels
to these sources.
