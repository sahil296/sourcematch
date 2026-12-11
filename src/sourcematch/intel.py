"""
intel.py - live threat-intel sources (all free, no API keys), with a local cache.

  * OSV.dev          known MALICIOUS packages (MAL-* ids, fed by OpenSSF
                     malicious-packages) + known vulnerabilities, per version
  * PyPI integrity   PEP 740 attestations: was this exact file published from
                     CI, and from WHICH GitHub repo?

Failures never break a scan: you get {"ok": False, "error": ...} and the
release-vs-source check still runs.
"""
from __future__ import annotations

import json
import re
import sqlite3
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

from .rules import home
from . import net

UA = {"User-Agent": "sourcematch (+https://github.com/sahil296/sourcematch)"}
OSV_URL = "https://api.osv.dev/v1/query"
PROVENANCE_URL = "https://pypi.org/integrity/{name}/{version}/{filename}/provenance"
OSV_TTL = 6 * 3600              # advisories change: refresh every 6h
PROVENANCE_TTL = 30 * 24 * 3600  # attestations for a file never change


def thread_connection(path: str, schema: str) -> sqlite3.Connection:
    """One SQLite connection per thread. Some Python builds (sqlite3.threadsafety < 3, seen
    on macOS) break with 'bad parameter or other API misuse' if threads share a connection."""
    local = _local.__dict__.setdefault("conns", {})
    if path not in local:
        conn = sqlite3.connect(path, timeout=15)  # wait for other writers instead of failing
        try:
            conn.execute("PRAGMA journal_mode=WAL")  # readers don't block the writer
        except sqlite3.Error:
            pass
        conn.executescript(schema)
        local[path] = conn
    return local[path]


_local = threading.local()


class Cache:
    """Local cache of threat-intel lookups. Purely an optimisation: any cache failure is
    treated as a miss, so it can never turn a malware verdict into 'unverified'."""
    SCHEMA = "CREATE TABLE IF NOT EXISTS cache (key TEXT PRIMARY KEY, value TEXT, fetched_at REAL);"

    def __init__(self):
        self.path = str(home() / "cache.db")

    @property
    def db(self) -> sqlite3.Connection:
        return thread_connection(self.path, self.SCHEMA)

    def get(self, key: str, ttl: float):
        try:
            row = self.db.execute("SELECT value, fetched_at FROM cache WHERE key=?", (key,)).fetchone()
        except sqlite3.Error:
            return None
        if row and time.time() - row[1] < ttl:
            return json.loads(row[0])
        return None

    def put(self, key: str, value) -> None:
        try:
            self.db.execute("INSERT OR REPLACE INTO cache VALUES (?,?,?)", (key, json.dumps(value), time.time()))
            self.db.commit()
        except sqlite3.Error:
            pass

    def clear(self, prefix: str = "") -> int:
        try:
            n = self.db.execute("DELETE FROM cache WHERE key LIKE ?", (prefix + "%",)).rowcount
            self.db.commit()
            return n
        except sqlite3.Error:
            return 0

    def stats(self) -> dict:
        rows = self.db.execute("SELECT substr(key,1,instr(key,':')-1), COUNT(*), MAX(fetched_at) "
                               "FROM cache GROUP BY 1").fetchall()
        return {k: {"entries": n, "newest": time.strftime("%Y-%m-%d %H:%M", time.localtime(t))}
                for k, n, t in rows}


def _post_json(url: str, body: dict, timeout: int = 20) -> dict:
    req = urllib.request.Request(url, data=json.dumps(body).encode(),
                                 headers={**UA, "Content-Type": "application/json"})
    with net.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read())


MALWARE_TEXT = re.compile(r"\bmalware\b|\bmalicious (code|package|version|release)\b|"
                          r"\b(account|project) (was )?(compromise|taken over|takeover)", re.I)


def is_malware(v: dict) -> bool:
    """OSV marks malware three ways: MAL-* ids (OpenSSF), CWE-506 'Embedded Malicious Code'
    on GitHub advisories, or only in the text (older PYSEC entries, e.g. the 2022 ctx hijack)."""
    ids = [v.get("id", "")] + list(v.get("aliases") or [])
    if any(i.startswith("MAL-") for i in ids):
        return True
    db = v.get("database_specific") or {}
    if "CWE-506" in (db.get("cwe_ids") or []):
        return True
    return bool(MALWARE_TEXT.search(f"{v.get('summary', '')} {(v.get('details') or '')[:500]}"))


def parse_osv(vulns: list[dict]) -> dict:
    malicious, other = [], []
    for v in vulns:
        entry = {"id": v.get("id"), "summary": (v.get("summary") or v.get("details") or "")[:200]}
        if is_malware(v):
            entry["versions"] = sorted({ver for a in v.get("affected") or [] for ver in a.get("versions") or []})
            malicious.append(entry)
        else:
            other.append(entry)
    return {"ok": True, "malicious": malicious, "vulnerabilities": other}


def osv(name: str, version: str | None, cache: Cache | None = None, refresh: bool = False) -> dict:
    cache = cache or Cache()
    key = f"osv:{name.lower()}=={version or '*'}"
    if not refresh and (hit := cache.get(key, OSV_TTL)) is not None:
        return {**hit, "cached": True}
    body: dict = {"package": {"name": name, "ecosystem": "PyPI"}}
    if version:
        body["version"] = version
    try:
        vulns, token = [], None
        for _ in range(10):  # pagination guard
            data = _post_json(OSV_URL, {**body, **({"page_token": token} if token else {})})
            vulns += data.get("vulns", [])
            token = data.get("next_page_token")
            if not token:
                break
    except Exception as e:
        return {"ok": False, "error": f"OSV unavailable: {e}"}
    result = parse_osv(vulns)
    cache.put(key, result)
    return result


def provenance(name: str, version: str, filename: str, cache: Cache | None = None) -> dict:
    cache = cache or Cache()
    key = f"prov:{filename}"
    if (hit := cache.get(key, PROVENANCE_TTL)) is not None:
        return {**hit, "cached": True}
    url = PROVENANCE_URL.format(name=urllib.parse.quote(name), version=urllib.parse.quote(version),
                                filename=urllib.parse.quote(filename))
    req = urllib.request.Request(url, headers={**UA, "Accept": "application/vnd.pypi.integrity.v1+json"})
    try:
        with net.urlopen(req, timeout=20) as r:
            data = json.loads(r.read())
    except urllib.error.HTTPError as e:
        if e.code == 404:
            result = {"ok": True, "attested": False, "publishers": []}
            cache.put(key, result)
            return result
        return {"ok": False, "error": f"PyPI provenance unavailable: HTTP {e.code}"}
    except Exception as e:
        return {"ok": False, "error": f"PyPI provenance unavailable: {e}"}
    pubs = []
    for b in data.get("attestation_bundles", []):
        p = b.get("publisher") or {}
        pubs.append({"kind": p.get("kind"), "repository": p.get("repository"), "workflow": p.get("workflow")})
    result = {"ok": True, "attested": bool(pubs), "publishers": pubs}
    cache.put(key, result)
    return result


def repo_slug(url: str | None) -> str | None:
    """https://github.com/Owner/Repo(.git) -> owner/repo"""
    if not url or "github.com/" not in url:
        return None
    parts = url.split("github.com/", 1)[1].strip("/").split("/")
    return f"{parts[0]}/{parts[1].removesuffix('.git')}".lower() if len(parts) >= 2 else None
