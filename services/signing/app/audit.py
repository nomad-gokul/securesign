"""Append-only, hash-chained audit trail.

Every entry stores the hash of the entry before it. Changing, deleting or
re-ordering any past entry breaks the chain from that point on, which
`verify_chain` detects.
"""

from __future__ import annotations

import hashlib
import json
import threading

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from .crypto import canonical_json
from .db import AuditEntry, utcnow

GENESIS = "0" * 64
_lock = threading.Lock()


def _entry_hash(prev_hash: str, ts: str, actor: str, action: str, details: str) -> str:
    material = canonical_json(
        {"prev": prev_hash, "ts": ts, "actor": actor, "action": action, "details": details}
    )
    return hashlib.sha256(material).hexdigest()


def append(db: Session, actor: str, action: str, details: dict) -> AuditEntry:
    """Add an entry and commit. Serialised so two writers never share a parent."""
    with _lock:
        if db.get_bind().dialect.name == "postgresql":
            # Also serialise across processes/replicas.
            db.execute(text("SELECT pg_advisory_xact_lock(7243001)"))
        last = db.scalar(select(AuditEntry).order_by(AuditEntry.seq.desc()).limit(1))
        prev_hash = last.entry_hash if last else GENESIS
        ts = utcnow()
        details_json = json.dumps(details, sort_keys=True, separators=(",", ":"))
        entry = AuditEntry(
            ts=ts,
            actor=actor,
            action=action,
            details=details_json,
            prev_hash=prev_hash,
            entry_hash=_entry_hash(prev_hash, ts.isoformat(), actor, action, details_json),
        )
        db.add(entry)
        db.commit()
        return entry


def verify_chain(db: Session) -> dict:
    expected_prev = GENESIS
    count = 0
    for entry in db.scalars(select(AuditEntry).order_by(AuditEntry.seq)):
        count += 1
        recomputed = _entry_hash(
            entry.prev_hash, entry.ts.isoformat(), entry.actor, entry.action, entry.details
        )
        if entry.prev_hash != expected_prev or recomputed != entry.entry_hash:
            return {"valid": False, "entries": count, "broken_at_seq": entry.seq}
        expected_prev = entry.entry_hash
    return {"valid": True, "entries": count, "head": expected_prev}


def to_dict(entry: AuditEntry) -> dict:
    return {
        "seq": entry.seq,
        "ts": entry.ts.isoformat() + "Z",
        "actor": entry.actor,
        "action": entry.action,
        "details": json.loads(entry.details),
        "prev_hash": entry.prev_hash,
        "entry_hash": entry.entry_hash,
    }
