"""
db.py - SQLite history of every scan (free, zero setup, one file).

Gives sourcematch memory:
  * which packages/versions were checked and their verdicts
  * per-file features for every flagged file  -> ML training data later
  * per-package baseline: "has this package EVER shipped files not in source?"
"""
from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id        INTEGER PRIMARY KEY,
    package   TEXT NOT NULL,
    version   TEXT NOT NULL,
    wheel     TEXT,
    repo      TEXT,
    tag       TEXT,
    verdict   TEXT NOT NULL,
    error     TEXT,
    scanned_at REAL NOT NULL,
    UNIQUE(package, version, wheel)
);
CREATE TABLE IF NOT EXISTS files (
    id        INTEGER PRIMARY KEY,
    scan_id   INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    path      TEXT NOT NULL,
    status    TEXT NOT NULL,
    risk      TEXT NOT NULL,
    score     REAL,
    features  TEXT,          -- JSON dict from features.extract()
    label     TEXT           -- 'benign' / 'malicious' / NULL (filled in for training)
);
CREATE INDEX IF NOT EXISTS idx_scans_pkg ON scans(package);
CREATE INDEX IF NOT EXISTS idx_files_status ON files(status);
"""


class History:
    _conns: dict[str, sqlite3.Connection] = {}
    _lock = threading.Lock()  # MCP runs tool calls in parallel threads

    def __init__(self, path: str | Path | None = None):
        if path is None:
            from .rules import home
            path = home() / "history.db"
        key = str(path)
        if key not in History._conns:  # one shared connection per file per process
            conn = sqlite3.connect(key, check_same_thread=False)
            conn.execute("PRAGMA foreign_keys = ON")
            conn.executescript(SCHEMA)
            History._conns[key] = conn
        self.conn = History._conns[key]

    def save(self, report) -> int:
        with History._lock:
            return self._save(report)

    def _save(self, report) -> int:
        cur = self.conn.cursor()
        cur.execute("DELETE FROM scans WHERE package=? AND version=? AND wheel IS ?",
                    (report.package.lower(), report.version, report.wheel))
        cur.execute(
            "INSERT INTO scans (package, version, wheel, repo, tag, verdict, error, scanned_at) "
            "VALUES (?,?,?,?,?,?,?,?)",
            (report.package.lower(), report.version, report.wheel, report.repo, report.tag,
             report.verdict, report.error, time.time()))
        scan_id = cur.lastrowid
        for f in report.files:
            if f.status == "MATCH":
                continue  # store only what differs; keeps the DB small
            cur.execute(
                "INSERT INTO files (scan_id, path, status, risk, score, features) VALUES (?,?,?,?,?,?)",
                (scan_id, f.path, f.status, f.risk, f.score,
                 json.dumps(f.features) if f.features else None))
        self.conn.commit()
        return scan_id

    def baseline(self, package: str, path: str, exclude_version: str) -> int:
        """How many earlier versions of this package shipped this same non-source file?"""
        row = self.conn.execute(
            "SELECT COUNT(DISTINCT s.version) FROM files f JOIN scans s ON s.id=f.scan_id "
            "WHERE s.package=? AND f.path=? AND s.version<>?",
            (package.lower(), path, exclude_version)).fetchone()
        return row[0] if row else 0

    def stats(self) -> dict:
        q = self.conn.execute
        return {
            "scans": q("SELECT COUNT(*) FROM scans").fetchone()[0],
            "packages": q("SELECT COUNT(DISTINCT package) FROM scans").fetchone()[0],
            "by_verdict": dict(q("SELECT verdict, COUNT(*) FROM scans GROUP BY verdict").fetchall()),
            "flagged_files": q("SELECT COUNT(*) FROM files").fetchone()[0],
            "labeled_files": q("SELECT COUNT(*) FROM files WHERE label IS NOT NULL").fetchone()[0],
        }

    def recent(self, package: str | None = None, limit: int = 20) -> list[dict]:
        sql = "SELECT package, version, verdict, error, datetime(scanned_at,'unixepoch','localtime') FROM scans"
        args: tuple = ()
        if package:
            sql += " WHERE package=?"
            args = (package.lower(),)
        rows = self.conn.execute(sql + " ORDER BY scanned_at DESC LIMIT ?", (*args, limit)).fetchall()
        return [dict(zip(("package", "version", "verdict", "error", "scanned_at"), r)) for r in rows]
