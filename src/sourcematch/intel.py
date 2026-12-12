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

import base64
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
        raw = r.read(MAX_JSON + 1)
    if len(raw) > MAX_JSON:
        raise ValueError("response too large")
    return json.loads(raw)


MAX_JSON = 20_000_000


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


_tuf_offline = False  # set after the first failed online trust-root refresh in this process


def verify_attestations(raw: bytes, filename: str, sha256: str | None) -> tuple[bool | None, str]:
    """Independently verify PyPI's PEP 740 attestations with Sigstore (via pypi-attestations, the
    library PyPI itself uses): certificate chain to the Sigstore root, transparency-log inclusion,
    DSSE signature, the signing identity matching the Trusted Publisher, and the signed subject
    matching this exact file's sha256.
    Returns (True, how) when every attestation verifies, (False, why) when one fails - a forgery or
    mismatch - and (None, why) when verification couldn't run (library missing, no digest)."""
    global _tuf_offline
    if not sha256:
        return None, "no sha256 to verify against"
    try:
        import logging
        logging.getLogger("sigstore").setLevel(logging.ERROR)  # keep its notices off the user's terminal
        from pypi_attestations import Distribution, Provenance
    except Exception as e:  # noqa: BLE001 - optional at runtime; never break the scan
        return None, f"Sigstore verification unavailable ({type(e).__name__})"
    try:
        prov = Provenance.model_validate_json(raw)
    except Exception as e:  # noqa: BLE001
        return False, f"malformed attestation: {type(e).__name__}"
    dist = Distribution(name=filename, digest=sha256)
    n = 0
    for bundle in prov.attestation_bundles:
        for att in bundle.attestations:
            for attempt in (False, True):
                offline = _tuf_offline or attempt
                try:
                    att.verify(bundle.publisher, dist, offline=offline)
                    n += 1
                    break
                except Exception as e:  # noqa: BLE001
                    name = type(e).__name__
                    if "TUF" in name or "Network" in name or "Connection" in name or "URLError" in name:
                        if offline:
                            return None, f"Sigstore trust root unavailable ({name})"
                        _tuf_offline = True  # use the trust root that ships with sigstore
                        continue
                    return False, f"{name}: {str(e)[:160]}"
    if not n:
        return False, "attestation bundle contains no attestations"
    return True, f"{n} attestation(s) verified with Sigstore" + (" (bundled trust root)" if _tuf_offline else "")


def provenance(name: str, version: str, filename: str, cache: Cache | None = None,
               sha256: str | None = None) -> dict:
    cache = cache or Cache()
    key = f"prov:{filename}:{sha256 or ''}"
    if (hit := cache.get(key, PROVENANCE_TTL)) is not None:
        return {**hit, "cached": True}
    url = PROVENANCE_URL.format(name=urllib.parse.quote(name), version=urllib.parse.quote(version),
                                filename=urllib.parse.quote(filename))
    req = urllib.request.Request(url, headers={**UA, "Accept": "application/vnd.pypi.integrity.v1+json"})
    try:
        with net.urlopen(req, timeout=20) as r:
            raw = r.read(5_000_000)
            data = json.loads(raw)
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
        pub = {"kind": p.get("kind"), "repository": p.get("repository"), "workflow": p.get("workflow")}
        for a in b.get("attestations", []):
            pub.update(attestation_source(a))
            break
        pubs.append(pub)
    result = {"ok": True, "attested": bool(pubs), "publishers": pubs}
    if pubs:
        result["verified"], result["verification"] = verify_attestations(raw, filename, sha256)
    if result.get("verified") is not None:  # don't cache "couldn't verify": try again next time
        cache.put(key, result)
    elif not pubs:
        cache.put(key, result)
    return result


# ---------------------------------------------------------------- attested source commit
# Every PEP 740 attestation is signed with a short-lived Sigstore (Fulcio) certificate whose
# extensions name the exact repository and commit the CI job ran on. PyPI verifies the signature
# and the Trusted Publisher before accepting the upload, so we read these fields from the cert
# PyPI serves instead of guessing a git tag. (We rely on PyPI's verification; we don't re-verify
# the Sigstore chain ourselves.)
FULCIO = {"1.3.6.1.4.1.57264.1.12": "source_repo",     # Source Repository URI
          "1.3.6.1.4.1.57264.1.13": "source_commit",   # Source Repository Digest
          "1.3.6.1.4.1.57264.1.14": "source_ref"}      # Source Repository Ref


def _tlv(buf: bytes, i: int) -> tuple[int, int, int]:
    """DER tag-length-value at i -> (tag, value start, value end)."""
    tag = buf[i]
    n = buf[i + 1]
    j = i + 2
    if n & 0x80:
        k = n & 0x7F
        if not 0 < k <= 4:
            raise ValueError("bad DER length")
        n = int.from_bytes(buf[j:j + k], "big")
        j += k
    if j + n > len(buf):
        raise ValueError("DER overruns buffer")
    return tag, j, j + n


def _oid(b: bytes) -> str:
    parts = [b[0] // 40, b[0] % 40]
    v = 0
    for c in b[1:]:
        v = (v << 7) | (c & 0x7F)
        if not c & 0x80:
            parts.append(v)
            v = 0
    return ".".join(map(str, parts))


def cert_source(der: bytes) -> dict:
    """Pull the Fulcio source-repo extensions out of a DER certificate (no crypto library needed)."""
    out: dict = {}

    def walk(lo: int, hi: int, depth: int) -> None:
        i = lo
        while i < hi and depth < 12:
            tag, a, b = _tlv(der, i)
            if tag == 0x30 and b - a > 2 and der[a] == 0x06:           # SEQUENCE starting with an OID
                _, oa, ob = _tlv(der, a)
                name = FULCIO.get(_oid(der[oa:ob]))
                if name:
                    j = ob
                    t, va, vb = _tlv(der, j)
                    if t == 0x01:                                       # optional `critical` BOOLEAN
                        t, va, vb = _tlv(der, vb)
                    raw = der[va:vb]
                    try:                                                # value is a DER UTF8String
                        it, ia, ib = _tlv(raw, 0)
                        raw = raw[ia:ib] if it == 0x0C and ib == len(raw) else raw
                    except (ValueError, IndexError):
                        pass
                    out[name] = raw.decode("utf-8", "replace")
            if tag & 0x20 or tag in (0xA0, 0xA3):                       # constructed: descend
                walk(a, b, depth + 1)
            i = b

    try:
        walk(0, len(der), 0)
    except (ValueError, IndexError):
        pass
    if not re.fullmatch(r"[0-9a-f]{40}", out.get("source_commit", "")):
        out.pop("source_commit", None)
    return out


def attestation_source(att: dict) -> dict:
    """Source repo/commit from the attestation cert, plus the sha256 digests it was signed for."""
    out: dict = {}
    try:
        out.update(cert_source(base64.b64decode(att["verification_material"]["certificate"])))
    except (KeyError, TypeError, ValueError):
        pass
    try:
        stmt = json.loads(base64.b64decode(att["envelope"]["statement"]))
        out["subject_sha256"] = [s.get("digest", {}).get("sha256") for s in stmt.get("subject", [])]
    except (KeyError, TypeError, ValueError):
        pass
    return out


REPO_HOSTS = ("github.com", "gitlab.com", "codeberg.org", "bitbucket.org")


def repo_id(url: str | None) -> str | None:
    """Host-qualified, lower-case repo id: https://GitLab.com/Grp/Sub/Proj.git -> gitlab.com/grp/sub/proj"""
    if not url:
        return None
    m = re.match(r"(?:https?://|git\+https://)?(?:www\.)?([\w.-]+)/(.+)", url.strip())
    if not m or m.group(1).lower() not in REPO_HOSTS:
        return None
    path = re.split(r"/-/|/tree/|/blob/|/src/|/issues|/releases|[?#]", m.group(2))[0]
    segs = [p for p in path.strip("/").split("/") if p]
    if len(segs) < 2:
        return None
    if m.group(1).lower() != "gitlab.com":
        segs = segs[:2]                                    # only GitLab has nested groups
    segs[-1] = segs[-1].removesuffix(".git")
    return f"{m.group(1).lower()}/{'/'.join(segs).lower()}"


def repo_slug(url: str | None) -> str | None:
    """https://github.com/Owner/Repo(.git) -> owner/repo"""
    if not url or "github.com/" not in url:
        return None
    parts = url.split("github.com/", 1)[1].strip("/").split("/")
    return f"{parts[0]}/{parts[1].removesuffix('.git')}".lower() if len(parts) >= 2 else None
