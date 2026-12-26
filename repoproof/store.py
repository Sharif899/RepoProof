"""SQLite run store with a tamper evident hash chain.

Every record stores the hash of the previous record. Recomputing the
chain detects edits, deletions and reordering of stored runs. Payloads
are redacted before storage so secrets in a result never land on disk.
"""
from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path

from .scoring import canonical_json, fingerprint, redact

__all__ = ["Store", "StoreError", "GENESIS_HASH"]

GENESIS_HASH = "0" * 64


class StoreError(RuntimeError):
    """Raised when the store cannot complete an operation."""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _record_hash(prev_hash: str, kind: str, created_at: str, payload) -> str:
    return fingerprint({
        "prev_hash": prev_hash, "kind": kind,
        "created_at": created_at, "payload": payload,
    })


class Store:
    """Append only hash chained record store backed by one SQLite file."""

    def __init__(self, path: str | Path):
        self.path = Path(path)
        if str(path) != ":memory:":
            self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._connection = sqlite3.connect(str(path), check_same_thread=False)
        self._connection.row_factory = sqlite3.Row
        with self._lock:
            self._connection.execute(
                """
                CREATE TABLE IF NOT EXISTS runs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    kind TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    hash TEXT NOT NULL UNIQUE
                )
                """
            )
            self._connection.execute(
                "CREATE INDEX IF NOT EXISTS idx_runs_kind ON runs(kind)")
            self._connection.commit()

    def __enter__(self) -> "Store":
        return self

    def __exit__(self, *_exc) -> None:
        self.close()

    def close(self) -> None:
        with self._lock:
            self._connection.close()

    def append(self, kind: str, payload, *, created_at: str | None = None) -> dict:
        """Append a redacted payload and return the stored record."""
        if not kind or not str(kind).strip():
            raise StoreError("kind must not be empty")
        clean = redact(payload)
        stamp = created_at or _now()
        with self._lock:
            row = self._connection.execute(
                "SELECT hash FROM runs ORDER BY id DESC LIMIT 1").fetchone()
            prev_hash = row["hash"] if row else GENESIS_HASH
            digest = _record_hash(prev_hash, str(kind), stamp, clean)
            cursor = self._connection.execute(
                "INSERT INTO runs (kind, created_at, payload_json, prev_hash, hash)"
                " VALUES (?, ?, ?, ?, ?)",
                (str(kind), stamp, canonical_json(clean), prev_hash, digest),
            )
            self._connection.commit()
            record_id = cursor.lastrowid
        return {"id": record_id, "kind": str(kind), "created_at": stamp,
                "payload": clean, "prev_hash": prev_hash, "hash": digest}

    # Friendly alias used by CLI and reporting code.
    def record(self, kind: str, payload, **kwargs) -> dict:
        return self.append(kind, payload, **kwargs)

    def get(self, record_id: int) -> dict | None:
        with self._lock:
            row = self._connection.execute(
                "SELECT * FROM runs WHERE id = ?", (record_id,)).fetchone()
        return self._row_to_dict(row) if row else None

    def list(self, *, kind: str | None = None, limit: int = 100,
             offset: int = 0) -> list[dict]:
        if limit <= 0:
            raise StoreError("limit must be positive")
        query = "SELECT * FROM runs"
        params: list = []
        if kind is not None:
            query += " WHERE kind = ?"
            params.append(kind)
        query += " ORDER BY id ASC LIMIT ? OFFSET ?"
        params.extend([limit, offset])
        with self._lock:
            rows = self._connection.execute(query, params).fetchall()
        return [self._row_to_dict(row) for row in rows]

    def count(self, *, kind: str | None = None) -> int:
        with self._lock:
            if kind is None:
                row = self._connection.execute("SELECT COUNT(*) AS n FROM runs").fetchone()
            else:
                row = self._connection.execute(
                    "SELECT COUNT(*) AS n FROM runs WHERE kind = ?", (kind,)).fetchone()
        return int(row["n"])

    def verify_chain(self) -> dict:
        """Recompute every hash and linkage; report the first break."""
        records = self.list(limit=10_000_000)
        prev_hash = GENESIS_HASH
        for record in records:
            if record["prev_hash"] != prev_hash:
                return {"valid": False, "records": len(records),
                        "broken_at": record["id"],
                        "reason": "prev_hash does not match previous record"}
            expected = _record_hash(record["prev_hash"], record["kind"],
                                    record["created_at"], record["payload"])
            if expected != record["hash"]:
                return {"valid": False, "records": len(records),
                        "broken_at": record["id"],
                        "reason": "hash does not match record content"}
            prev_hash = record["hash"]
        return {"valid": True, "records": len(records), "broken_at": None,
                "reason": None, "head_hash": prev_hash}

    def export_json(self, path: str | Path) -> Path:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(
            json.dumps({"records": self.list(limit=10_000_000),
                        "chain": self.verify_chain()}, indent=2),
            encoding="utf-8",
        )
        return target

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict:
        return {
            "id": row["id"], "kind": row["kind"],
            "created_at": row["created_at"],
            "payload": json.loads(row["payload_json"]),
            "prev_hash": row["prev_hash"], "hash": row["hash"],
        }
