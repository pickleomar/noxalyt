# Noxalyt data

- `data/local/` holds private working data and is ignored by Git. A web run
  lives under `data/local/web/runs/<run-id>/`, with original logs in `raw/`
  and derived `web-events.jsonl` and `web-evidence.json` in `normalized/`.
  Detection artifacts go in the run's `detection/` directory. The CSV is a
  review sheet, and the report records the input hashes and rule settings.
  The lab writes raw records and the pipeline writes derived files. SSH
  collections use the same structure under `data/local/ssh/runs/<run-id>/`.
  The live collector keeps a SQLite journal under
  `live/<tenant>/<deployment>/` within a web run. Published evidence files are
  append-only at their stable paths. Exported batches under `snapshots/` point
  back to those files and are not rewritten by later exports.
- `data/samples/` holds curated, shareable fixtures. The bundled SSH
  reference uses `data/samples/ssh/raw/` and `normalized/`. A web fixture can use
  `data/samples/web/<fixture-id>/raw/` and `normalized/`. Review records
  for sensitive content before promotion. If a raw record is redacted,
  normalize the redacted copy to regenerate its ID, hash and references.

For a curated capture, normalize from its final raw location and pass
`--output-dir data/samples/web/<fixture-id>/normalized`. The evidence index
stores repository-relative paths, so copying just the normalized files does
not make a self-contained fixture.

Capture and normalization produce observations, without suspicion scores or
training labels. When assembling training and evaluation datasets, version the
labels separately, record the source runs and split by complete run or scenario
family so copies of the same evidence stay in the same split.
