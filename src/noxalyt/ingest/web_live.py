"""Checkpointed ingestion of local web JSONL streams."""

from collections import Counter
from contextlib import closing
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
from tempfile import mkdtemp

from noxalyt.ingest.web import normalize_record
from noxalyt.paths import ROOT, atomic_binary_writer

STREAMS = {"nginx.jsonl": "web-nginx", "application.jsonl": "web-app"}
SCOPE_PART = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}")
CHECKPOINT_BYTES = 256
MAX_RECORD_BYTES = 1024 * 1024
RECORDS_PER_POLL = 1000

SCHEMA = """
CREATE TABLE IF NOT EXISTS scope (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    tenant TEXT NOT NULL,
    deployment TEXT NOT NULL,
    source TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS checkpoints (
    generation INTEGER PRIMARY KEY,
    stream TEXT NOT NULL,
    device INTEGER NOT NULL,
    inode INTEGER NOT NULL,
    offset INTEGER NOT NULL DEFAULT 0,
    line INTEGER NOT NULL DEFAULT 0,
    anchor BLOB NOT NULL DEFAULT X'',
    state TEXT NOT NULL DEFAULT 'current'
);
CREATE UNIQUE INDEX IF NOT EXISTS current_stream
ON checkpoints(stream) WHERE state = 'current';
CREATE TABLE IF NOT EXISTS records (
    stream TEXT NOT NULL,
    archive_line INTEGER NOT NULL,
    raw BLOB NOT NULL,
    event_id TEXT,
    event TEXT,
    error TEXT,
    PRIMARY KEY (stream, archive_line)
);
CREATE INDEX IF NOT EXISTS event_ids ON records(event_id);
CREATE TABLE IF NOT EXISTS notices (
    id INTEGER PRIMARY KEY, stream TEXT NOT NULL, message TEXT NOT NULL
);
"""


class WebJournal:
    """One durable journal per run, tenant and deployment."""

    def __init__(self, run_dir, tenant, deployment, *, evidence_root=ROOT):
        for part in (tenant, deployment):
            if not SCOPE_PART.fullmatch(part):
                raise ValueError("tenant and deployment must use 1–64 letters, digits, underscores or hyphens")
        self.root = Path(evidence_root).resolve()
        self.source = (Path(run_dir).resolve() / "raw").resolve()
        self.source.relative_to(self.root)
        if not self.source.is_dir():
            raise ValueError(f"web raw directory does not exist: {self.source}")
        self.tenant = tenant
        self.deployment = deployment
        self.directory = (self.source.parent / "live" / tenant / deployment).resolve()
        self.directory.relative_to(self.root)
        if self.directory.is_relative_to(self.source):
            raise ValueError("live journal must be outside the input directory")
        self.directory.mkdir(parents=True, mode=0o700, exist_ok=True)
        self.archive = (self.directory / "evidence").resolve()
        if self.archive.parent != self.directory:
            raise ValueError("evidence archive must be inside the live journal directory")
        self.archive.mkdir(mode=0o700, exist_ok=True)
        self.database = self.directory / "journal.sqlite3"
        with closing(self._connect()) as db, db:
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript(SCHEMA)
            db.execute("INSERT OR IGNORE INTO scope VALUES (1, ?, ?, ?)",
                       (tenant, deployment, str(self.source)))
            registered = db.execute("SELECT tenant, deployment, source FROM scope").fetchone()
            if tuple(registered) != (tenant, deployment, str(self.source)):
                raise ValueError("live journal is already bound to a different source or scope")

    def _connect(self):
        db = sqlite3.connect(self.database, timeout=15)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA synchronous=FULL")
        return db

    def _notice(self, db, stream, message, *, new_checkpoint=None, state=None):
        db.execute("INSERT INTO notices(stream, message) VALUES (?, ?)", (stream, message))
        if new_checkpoint is not None:
            db.execute("UPDATE checkpoints SET state=? WHERE generation=?", (state, new_checkpoint))

    def _sources(self, stream):
        """Locate the active log plus renamed siblings that may still receive writes."""
        paths = {}
        for path in sorted(self.source.glob(stream + "*"), key=lambda path: (path.name != stream, path.name)):
            if path.name != stream and not path.name.startswith((stream + ".", stream + "-")):
                continue
            try:
                metadata = path.lstat()
            except FileNotFoundError:
                continue
            if stat.S_ISREG(metadata.st_mode):
                paths.setdefault((metadata.st_dev, metadata.st_ino), path)
        return paths

    def _drain(self, db, checkpoint, path, counts):
        generation = checkpoint["generation"]
        stream = checkpoint["stream"]
        offset, line, anchor = checkpoint["offset"], checkpoint["line"], checkpoint["anchor"]
        try:
            handle = path.open("rb")
        except FileNotFoundError:
            return
        with handle:
            file_stat = os.fstat(handle.fileno())
            if (file_stat.st_dev, file_stat.st_ino) != (checkpoint["device"], checkpoint["inode"]):
                return
            handle.seek(offset - len(anchor))
            if file_stat.st_size < offset or handle.read(len(anchor)) != anchor:
                self._notice(db, stream, "Source was truncated or rewritten; unread bytes may be unavailable.",
                             new_checkpoint=generation, state="closed")
                counts["notices"] += 1
                return

            archive_line = db.execute(
                "SELECT coalesce(max(archive_line), 0) FROM records WHERE stream=?", (stream,)
            ).fetchone()[0]
            for _ in range(RECORDS_PER_POLL):
                raw = handle.readline(MAX_RECORD_BYTES + 1)
                if len(raw) > MAX_RECORD_BYTES:
                    # Save progress before this record. Do not skip bytes we cannot journal.
                    message = f"Record exceeds {MAX_RECORD_BYTES} bytes at source offset {offset}; checkpoint paused."
                    counts.setdefault("oversized", message)
                    break
                if not raw.endswith(b"\n"):
                    break
                line += 1
                archive_line += 1
                reference = {"path": (self.archive / stream).relative_to(self.root).as_posix(),
                             "line": archive_line}
                error = None
                event = None
                try:
                    event = normalize_record(raw.decode("utf-8"), reference, STREAMS[stream])
                except (TypeError, ValueError) as exc:
                    error = str(exc)
                    counts["rejected"] += 1
                if event is not None:
                    event.update(tenant_id=self.tenant, deployment_id=self.deployment,
                                 source_ref={"stream": stream, "generation": generation,
                                             "line": line, "byte_offset": offset})
                    counts["normalized"] += 1
                db.execute("INSERT INTO records VALUES (?, ?, ?, ?, ?, ?)",
                           (stream, archive_line, raw, event["event_id"] if event else None,
                            json.dumps(event) if event else None, error))
                counts["read"] += 1
                offset += len(raw)
                anchor = (anchor + raw)[-CHECKPOINT_BYTES:]
            db.execute("UPDATE checkpoints SET offset=?, line=?, anchor=? WHERE generation=?",
                       (offset, line, anchor, generation))

    def poll(self):
        counts = Counter()
        for stream in STREAMS:
            with closing(self._connect()) as db, db:
                db.execute("BEGIN IMMEDIATE")
                paths = self._sources(stream)
                active = next((key for key, path in paths.items() if path.name == stream), None)
                checkpoints = db.execute(
                    "SELECT * FROM checkpoints WHERE stream=? AND state != 'closed' ORDER BY generation",
                    (stream,),
                ).fetchall()
                for cursor in checkpoints:
                    key = (cursor["device"], cursor["inode"])
                    if cursor["state"] == "current" and active is not None and key != active:
                        db.execute("UPDATE checkpoints SET state='retired' WHERE generation=?",
                                   (cursor["generation"],))
                    if key in paths:
                        self._drain(db, cursor, paths[key], counts)
                    elif active is not None:
                        self._notice(db, stream, "Rotated source is no longer available; unread bytes cannot be recovered.",
                                     new_checkpoint=cursor["generation"], state="closed")
                        counts["notices"] += 1
                if active is not None and not db.execute(
                    "SELECT 1 FROM checkpoints WHERE stream=? AND state='current'", (stream,)
                ).fetchone():
                    retired = db.execute(
                        """SELECT generation FROM checkpoints
                           WHERE stream=? AND device=? AND inode=? AND state='retired'
                           ORDER BY generation DESC LIMIT 1""", (stream, *active)
                    ).fetchone()
                    if retired:
                        db.execute("UPDATE checkpoints SET state='current' WHERE generation=?", (retired[0],))
                    else:
                        cursor = db.execute("INSERT INTO checkpoints(stream, device, inode) VALUES (?, ?, ?)",
                                            (stream, *active))
                        checkpoint = db.execute("SELECT * FROM checkpoints WHERE generation=?",
                                                (cursor.lastrowid,)).fetchone()
                        self._drain(db, checkpoint, paths[active], counts)
        return dict(counts)

    @staticmethod
    def _revision(db):
        return {stream: db.execute(
            "SELECT coalesce(max(archive_line), 0) FROM records WHERE stream=?", (stream,)
        ).fetchone()[0] for stream in STREAMS}

    def revision(self):
        """A cheap high-water mark for both streams, read in one transaction."""
        with closing(self._connect()) as db, db:
            db.execute("BEGIN")
            return self._revision(db)

    def snapshot(self):
        """Publish a coherent batch and preserve stable, append-only evidence paths."""
        snapshots = self.directory / "snapshots"
        snapshots.mkdir(mode=0o700, exist_ok=True)
        with closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            snapshot = Path(mkdtemp(prefix="batch-", dir=snapshots))
            unique, evidence = {}, {}
            for stream in STREAMS:
                with atomic_binary_writer(self.archive / stream) as archive:
                    for row in db.execute(
                        "SELECT raw, event_id, event FROM records WHERE stream=? ORDER BY archive_line", (stream,)
                    ):
                        archive.write(row["raw"])
                        if row["event_id"] is None:
                            continue
                        event = json.loads(row["event"])
                        event_id = row["event_id"]
                        unique.setdefault(event_id, event)
                        entry = evidence.setdefault(event_id, {"raw_sha256": event["raw_sha256"], "raw_refs": []})
                        entry["raw_refs"].append(event["raw_ref"])
            (snapshot / "web-events.jsonl").write_text(
                "".join(json.dumps(event) + "\n" for event in unique.values()), encoding="utf-8")
            (snapshot / "web-evidence.json").write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")
            manifest = {
                "tenant_id": self.tenant, "deployment_id": self.deployment, "events": len(unique),
                "revision": self._revision(db),
                "records": db.execute("SELECT count(*) FROM records").fetchone()[0],
                "duplicate_events": db.execute(
                    "SELECT count(event_id) - count(DISTINCT event_id) FROM records"
                ).fetchone()[0],
                "rejected_records": db.execute("SELECT count(*) FROM records WHERE error IS NOT NULL").fetchone()[0],
                "checkpoints": [
                    dict(row) for row in db.execute(
                        "SELECT stream, generation, offset, line, state FROM checkpoints ORDER BY generation"
                    )
                ],
                "rejected_refs": [
                    {"path": (self.archive / row["stream"]).relative_to(self.root).as_posix(),
                     "line": row["archive_line"]}
                    for row in db.execute("SELECT stream, archive_line FROM records WHERE error IS NOT NULL")
                ],
                "notices": [dict(row) for row in db.execute("SELECT stream, message FROM notices ORDER BY id")],
            }
            (snapshot / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
            with atomic_binary_writer(self.directory / ".latest-snapshot") as marker:
                marker.write((snapshot.name + "\n").encode("utf-8"))
        return snapshot, manifest
