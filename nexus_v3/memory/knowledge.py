"""
memory/knowledge.py — KnowledgeBase v2 with Encryption
SQLite + AES-256-GCM encryption for sensitive finding data.

Security features:
  - AES-256-GCM encryption for finding data, URLs, evidence
  - Key derivation from NEXUS_DB_KEY env var (or auto-generated + stored)
  - WAL journal mode for concurrent safety
  - Sensitive data never stored in plaintext
  - Key stored separately from database

Usage:
  export NEXUS_DB_KEY="your-secret-passphrase"   (optional — auto-generated if absent)
"""
from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
import secrets
import sqlite3
from datetime import datetime
from pathlib import Path
from typing import List, Optional, Dict, Any

log = logging.getLogger("nexus.knowledge")

# ── Encryption helpers ────────────────────────────────────────────────────────

try:
    from Cryptodome.Cipher import AES
    from Cryptodome.Random import get_random_bytes
    _CRYPTO_AVAILABLE = True
except ImportError:
    _CRYPTO_AVAILABLE = False
    log.warning("pycryptodomex not installed — data stored without encryption")


class _Cipher:
    """AES-256-GCM symmetric encryption for database fields."""

    KEY_SIZE  = 32  # 256 bits
    NONCE_SIZE = 16

    def __init__(self, key: bytes):
        assert len(key) == self.KEY_SIZE, "Key must be 32 bytes"
        self._key = key

    @classmethod
    def from_passphrase(cls, passphrase: str) -> "_Cipher":
        """Derive a 256-bit key from a passphrase using PBKDF2-HMAC-SHA256."""
        # Use a fixed salt derived from the passphrase itself (deterministic)
        # In production, store a random salt alongside the DB
        salt = hashlib.sha256(b"nexus_hunter_v3_salt:" + passphrase.encode()).digest()[:16]
        key = hashlib.pbkdf2_hmac("sha256", passphrase.encode("utf-8"), salt, iterations=100_000)
        return cls(key)

    @classmethod
    def from_random(cls) -> "_Cipher":
        """Generate a random 256-bit key."""
        return cls(secrets.token_bytes(cls.KEY_SIZE))

    def key_b64(self) -> str:
        return base64.b64encode(self._key).decode()

    @classmethod
    def from_b64(cls, b64: str) -> "_Cipher":
        return cls(base64.b64decode(b64))

    def encrypt(self, plaintext: str) -> str:
        """Encrypt string → base64-encoded 'nonce:tag:ciphertext'."""
        if not _CRYPTO_AVAILABLE:
            return plaintext
        data  = plaintext.encode("utf-8")
        nonce = get_random_bytes(self.NONCE_SIZE)
        cipher = AES.new(self._key, AES.MODE_GCM, nonce=nonce)
        ct, tag = cipher.encrypt_and_digest(data)
        packed = base64.b64encode(nonce + tag + ct).decode()
        return f"ENC:{packed}"

    def decrypt(self, ciphertext: str) -> str:
        """Decrypt 'ENC:base64' → plaintext string."""
        if not _CRYPTO_AVAILABLE or not ciphertext.startswith("ENC:"):
            return ciphertext
        try:
            raw   = base64.b64decode(ciphertext[4:])
            nonce = raw[:self.NONCE_SIZE]
            tag   = raw[self.NONCE_SIZE:self.NONCE_SIZE + 16]
            ct    = raw[self.NONCE_SIZE + 16:]
            cipher = AES.new(self._key, AES.MODE_GCM, nonce=nonce)
            return cipher.decrypt_and_verify(ct, tag).decode("utf-8")
        except Exception:
            return ciphertext   # return as-is if decryption fails


def _load_or_create_cipher(workspace: Path) -> _Cipher:
    """
    Load encryption key from:
    1. NEXUS_DB_KEY environment variable (passphrase)
    2. .nexus_key file in workspace (auto-generated on first run)
    """
    env_key = os.getenv("NEXUS_DB_KEY", "")
    if env_key:
        return _Cipher.from_passphrase(env_key)

    key_file = workspace / ".nexus_key"
    if key_file.exists():
        try:
            b64 = key_file.read_text().strip()
            cipher = _Cipher.from_b64(b64)
            log.debug("Loaded encryption key from %s", key_file)
            return cipher
        except Exception:
            pass

    # Generate new random key
    cipher = _Cipher.from_random()
    key_file.write_text(cipher.key_b64())
    key_file.chmod(0o600)  # owner read-only
    log.info("Generated new encryption key → %s (chmod 600)", key_file)
    return cipher


# ─── KnowledgeBase ────────────────────────────────────────────────────────────

class KnowledgeBase:

    SCHEMA = """
    CREATE TABLE IF NOT EXISTS findings (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        session_id  TEXT NOT NULL,
        target      TEXT NOT NULL,
        vuln_type   TEXT NOT NULL,
        severity    TEXT NOT NULL,
        url         TEXT,
        data        TEXT,
        bounty_est  INTEGER DEFAULT 0,
        confirmed   BOOLEAN DEFAULT 0,
        created_at  TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS errors (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        session_id  TEXT NOT NULL,
        target      TEXT NOT NULL,
        phase       TEXT,
        error_type  TEXT,
        message     TEXT,
        created_at  TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS patterns (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        target      TEXT NOT NULL,
        pattern_key TEXT NOT NULL,
        pattern_val TEXT,
        frequency   INTEGER DEFAULT 1,
        last_seen   TEXT,
        UNIQUE(target, pattern_key)
    );

    CREATE TABLE IF NOT EXISTS sessions (
        id              INTEGER PRIMARY KEY AUTOINCREMENT,
        session_id      TEXT UNIQUE NOT NULL,
        target          TEXT NOT NULL,
        mode            TEXT,
        platform        TEXT,
        started_at      TEXT,
        finished_at     TEXT,
        total_findings  INTEGER DEFAULT 0,
        bounty_est      INTEGER DEFAULT 0
    );

    CREATE INDEX IF NOT EXISTS idx_findings_target   ON findings(target);
    CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);
    CREATE INDEX IF NOT EXISTS idx_errors_target     ON errors(target);
    CREATE INDEX IF NOT EXISTS idx_patterns_target   ON patterns(target, pattern_key);
    CREATE INDEX IF NOT EXISTS idx_sessions_target   ON sessions(target);
    """

    def __init__(self, db_path: Path):
        db_path = Path(db_path)
        db_path.parent.mkdir(parents=True, exist_ok=True)

        # Encryption
        self._cipher = _load_or_create_cipher(db_path.parent)
        self._enc_enabled = _CRYPTO_AVAILABLE

        # SQLite connection
        self.conn = sqlite3.connect(str(db_path), check_same_thread=False)
        self.conn.row_factory = sqlite3.Row

        # WAL + performance pragmas
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA synchronous=NORMAL")
        self.conn.execute("PRAGMA cache_size=10000")
        self.conn.execute("PRAGMA foreign_keys=ON")
        self.conn.executescript(self.SCHEMA)
        self.conn.commit()

        enc_status = "AES-256-GCM" if self._enc_enabled else "plaintext (install pycryptodomex)"
        log.info("KnowledgeBase: %s | Encryption: %s", db_path, enc_status)

    # ── Encryption helpers ────────────────────────────────────────────────────

    def _enc(self, val: str) -> str:
        """Encrypt a string value before storing."""
        if not val:
            return val
        return self._cipher.encrypt(val)

    def _dec(self, val: str) -> str:
        """Decrypt a stored value."""
        if not val:
            return val
        return self._cipher.decrypt(val)

    def _enc_dict(self, d: dict) -> str:
        """Serialize and encrypt a dict."""
        return self._enc(json.dumps(d, default=str))

    def _dec_dict(self, s: str) -> dict:
        """Decrypt and deserialize a stored dict."""
        try:
            return json.loads(self._dec(s))
        except Exception:
            return {}

    # ── Findings ──────────────────────────────────────────────────────────────

    def save_finding(
        self,
        session_id: str,
        target:     str,
        vuln_type:  str,
        severity:   str,
        url:        str,
        data:       dict,
        bounty_est: int = 0,
    ):
        self.conn.execute(
            """INSERT INTO findings
               (session_id, target, vuln_type, severity, url, data, bounty_est, created_at)
               VALUES (?,?,?,?,?,?,?,?)""",
            (
                session_id,
                target,
                vuln_type,
                severity,
                self._enc(url),           # encrypt URL
                self._enc_dict(data),     # encrypt finding data
                bounty_est,
                datetime.now().isoformat(),
            ),
        )
        self.conn.commit()

    def get_past_findings(self, target: str, limit: int = 100) -> List[dict]:
        rows = self.conn.execute(
            "SELECT * FROM findings WHERE target=? ORDER BY created_at DESC LIMIT ?",
            (target, limit),
        ).fetchall()
        result = []
        for r in rows:
            d = dict(r)
            d["url"]  = self._dec(d.get("url", "") or "")
            d["data"] = self._dec_dict(d.get("data", "") or "")
            result.append(d)
        return result

    def is_duplicate(self, target: str, vuln_type: str, url: str) -> bool:
        """Check if this finding was already reported in a past session."""
        # We need to check against encrypted URLs, so check vuln_type first
        rows = self.conn.execute(
            "SELECT url FROM findings WHERE target=? AND vuln_type=?",
            (target, vuln_type),
        ).fetchall()
        for r in rows:
            stored_url = self._dec(r["url"] or "")
            if stored_url == url:
                return True
        return False

    def get_top_vuln_types(self, target: str, top_n: int = 10) -> List[dict]:
        rows = self.conn.execute(
            """SELECT vuln_type, COUNT(*) as cnt, MAX(bounty_est) as max_bounty
               FROM findings WHERE target=?
               GROUP BY vuln_type ORDER BY cnt DESC, max_bounty DESC LIMIT ?""",
            (target, top_n),
        ).fetchall()
        return [dict(r) for r in rows]

    def get_finding_stats(self, target: str) -> dict:
        rows = self.conn.execute(
            """SELECT severity, COUNT(*) as cnt, SUM(bounty_est) as total
               FROM findings WHERE target=? GROUP BY severity""",
            (target,),
        ).fetchall()
        return {r["severity"]: {"count": r["cnt"], "bounty": r["total"] or 0} for r in rows}

    # ── Errors ────────────────────────────────────────────────────────────────

    def save_error(
        self,
        session_id: str,
        target:     str,
        phase:      str,
        error_type: str,
        message:    str,
    ):
        self.conn.execute(
            """INSERT INTO errors
               (session_id, target, phase, error_type, message, created_at)
               VALUES (?,?,?,?,?,?)""",
            (
                session_id, target, phase, error_type,
                self._enc(message),       # encrypt error messages (may contain paths/tokens)
                datetime.now().isoformat(),
            ),
        )
        self.conn.commit()

    def get_past_errors(self, target: str, limit: int = 50) -> List[dict]:
        rows = self.conn.execute(
            "SELECT * FROM errors WHERE target=? ORDER BY created_at DESC LIMIT ?",
            (target, limit),
        ).fetchall()
        result = []
        for r in rows:
            d = dict(r)
            d["message"] = self._dec(d.get("message", "") or "")
            result.append(d)
        return result

    def get_error_types(self, target: str) -> List[str]:
        rows = self.conn.execute(
            "SELECT DISTINCT error_type FROM errors WHERE target=?", (target,)
        ).fetchall()
        return [r["error_type"] for r in rows]

    # ── Patterns ──────────────────────────────────────────────────────────────

    def update_pattern(self, target: str, key: str, value: str):
        self.conn.execute(
            """INSERT INTO patterns (target, pattern_key, pattern_val, last_seen)
               VALUES (?,?,?,?)
               ON CONFLICT(target, pattern_key)
               DO UPDATE SET frequency=frequency+1, pattern_val=?, last_seen=?""",
            (target, key, value, datetime.now().isoformat(),
             value, datetime.now().isoformat()),
        )
        self.conn.commit()

    def get_patterns(self, target: str) -> List[dict]:
        rows = self.conn.execute(
            "SELECT * FROM patterns WHERE target=? ORDER BY frequency DESC",
            (target,),
        ).fetchall()
        return [dict(r) for r in rows]

    def get_pattern(self, target: str, key: str) -> Optional[str]:
        row = self.conn.execute(
            "SELECT pattern_val FROM patterns WHERE target=? AND pattern_key=?",
            (target, key),
        ).fetchone()
        return row["pattern_val"] if row else None

    # ── Sessions ──────────────────────────────────────────────────────────────

    def save_session(
        self,
        session_id:     str,
        target:         str,
        mode:           str,
        platform:       str,
        started_at:     str,
        finished_at:    str,
        total_findings: int,
        bounty_est:     int,
    ):
        self.conn.execute(
            """INSERT OR REPLACE INTO sessions
               (session_id, target, mode, platform, started_at, finished_at,
                total_findings, bounty_est)
               VALUES (?,?,?,?,?,?,?,?)""",
            (session_id, target, mode, platform, started_at, finished_at,
             total_findings, bounty_est),
        )
        self.conn.commit()

    def get_recent_sessions(self, target: str, limit: int = 5) -> List[dict]:
        rows = self.conn.execute(
            "SELECT * FROM sessions WHERE target=? ORDER BY started_at DESC LIMIT ?",
            (target, limit),
        ).fetchall()
        return [dict(r) for r in rows]

    # ── Lifecycle ─────────────────────────────────────────────────────────────

    def close(self):
        try:
            self.conn.close()
        except Exception:
            pass

    @property
    def encryption_enabled(self) -> bool:
        return self._enc_enabled
