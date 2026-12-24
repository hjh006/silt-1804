"""Shared v1 event adapter. Synthetic producer and local receiver only."""

from hmac import compare_digest, digest
from uuid import UUID, uuid4

from .storage import as_bytes

EVENTS = (
    "candidate.created",
    "candidate.updated",
    "candidate.completed",
    "booking.created",
    "booking.cancelled",
    "handoff.requested",
)


def enqueue(store, event, subject):
    if event not in EVENTS:
        raise ValueError("unsupported event")
    eid = str(uuid4())
    raw = as_bytes({"id": eid, "type": event, "entity_id": str(UUID(str(subject))), "at": store.now()})
    sig = digest(store.keys.fetch("webhook"), raw, "sha256").hex()
    store.sql("INSERT INTO outbox VALUES(?,?,?,?,0)", [eid, event, raw.decode(), sig])
    return eid


def verify(keys, raw, signature):
    return compare_digest(digest(keys.fetch("webhook"), raw, "sha256").hex(), signature)


def drain(store, receiver):
    """At-least-once delivery; receiver must deduplicate by event id."""
    sent = 0
    with store.tx():
        for entry in store.sql("SELECT * FROM outbox WHERE delivered=0 ORDER BY eid LIMIT 100"):
            raw = entry["payload"].encode()
            sig = entry["signature"]
            if not verify(store.keys, raw, sig):
                raise ValueError("signature mismatch")
            if receiver(raw, sig):
                store.sql("UPDATE outbox SET delivered=1 WHERE eid=?", [entry["eid"]])
                sent += 1
    return sent
