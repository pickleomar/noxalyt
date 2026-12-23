# SLM investigation pilot

The manifest uses the existing public SSH reference capture and a redacted
excerpt of a Market session already collected in the lab. The web excerpt
keeps observed event kinds, order, request relationships, and HTTP status.
It substitutes fixture values for account, session, client, source network
and request identifiers. Its evidence IDs refer to that sanitized fixture.

The routine and client-change web cases share a capture group. The SSH
missing-evidence case deliberately withholds one cited failure and stays in
the same group as its source sequence. None of these cases are a held-out
set. Keep capture groups together when adding new evaluation splits.

`labels.json` contains the reviewed verdicts used by the evaluator. It is
never passed to the model.
