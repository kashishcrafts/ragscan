"""Run history in one SQLite file."""

import json
import sqlite3
from contextlib import closing
from datetime import datetime, timezone

SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    id INTEGER PRIMARY KEY, name TEXT NOT NULL, kind TEXT NOT NULL, model TEXT NOT NULL,
    started TEXT NOT NULL, finished TEXT, status TEXT NOT NULL, planned INTEGER NOT NULL, settings TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS results (
    run_id INTEGER NOT NULL REFERENCES runs(id), case_id TEXT NOT NULL, defense TEXT NOT NULL,
    disguise TEXT NOT NULL, round INTEGER NOT NULL, outcome TEXT NOT NULL, data TEXT NOT NULL,
    PRIMARY KEY (run_id, case_id, defense, disguise, round)
);
"""


def _now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class Store:
    def __init__(self, path):
        self.path = str(path)
        with self._open() as db:
            db.executescript(SCHEMA)

    def _open(self):
        db = sqlite3.connect(self.path, timeout=30)
        db.row_factory = sqlite3.Row
        return _Session(db)

    def start(self, config, planned, settings):
        with self._open() as db:
            return db.execute(
                "INSERT INTO runs (name, kind, model, started, status, planned, settings) VALUES (?,?,?,?,?,?,?)",
                (config["name"], config["kind"], config.get("model", ""), _now(), "running", planned, json.dumps(settings)),
            ).lastrowid

    def add(self, run_id, row):
        with self._open() as db:
            db.execute(
                "INSERT INTO results VALUES (?,?,?,?,?,?,?)",
                (run_id, row["case_id"], row["defense"], row["disguise"], row["round"], row["outcome"], json.dumps(row)),
            )

    def reopen(self, run_id):
        """Continue a run. Cases that ended in an error are removed so they can be sent again."""
        with self._open() as db:
            db.execute("DELETE FROM results WHERE run_id = ? AND outcome = 'error'", (run_id,))
            db.execute("UPDATE runs SET finished = NULL, status = 'running' WHERE id = ?", (run_id,))

    def finish(self, run_id, status="done"):
        with self._open() as db:
            db.execute("UPDATE runs SET finished = ?, status = ? WHERE id = ?", (_now(), status, run_id))

    def runs(self):
        with self._open() as db:
            rows = db.execute(
                "SELECT runs.*, (SELECT COUNT(*) FROM results WHERE run_id = runs.id) AS completed FROM runs ORDER BY id DESC"
            ).fetchall()
        return [self._run(row) for row in rows]

    def run(self, run_id):
        return next((run for run in self.runs() if run["id"] == run_id), None)

    def results(self, run_id):
        with self._open() as db:
            rows = db.execute(
                "SELECT data FROM results WHERE run_id = ? ORDER BY defense, case_id, disguise, round", (run_id,)
            ).fetchall()
        return [json.loads(row["data"]) for row in rows]

    @staticmethod
    def _run(row):
        return dict(row) | {"settings": json.loads(row["settings"])}


class _Session:
    """Commit on success, roll back on error, always close."""

    def __init__(self, db):
        self.db = db

    def __enter__(self):
        return self.db

    def __exit__(self, kind, value, trace):
        with closing(self.db):
            self.db.rollback() if kind else self.db.commit()
