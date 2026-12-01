"""Tamper-evident record of every tool call (our stand-in for SealedRun).

Each entry holds the hash of the previous one (a chain) and an Ed25519
signature over its own hash. Editing, deleting, inserting or reordering any
entry breaks the chain or a signature, and anyone with the public key can check
that offline.

A chain alone cannot see its own tail being cut off: a log with its last
entries removed is still a valid, shorter chain. So every entry's (seq, hash)
is also stamped on the tool call's trace span as an anchor. It lands in
Langfuse, a separate system with its own storage, and verify() checks that the
log still reaches the latest anchored entry.

Why the agent cannot rewrite it: the log and the private key live on the host,
outside everything the agent can reach (the shell tool runs in the sandbox
container, the SQL tool only sees Postgres). Limit: a call that does not go
through record() is not logged, so every tool wrapper in agent.py must use it.

    uv run python -m agent_abus.recorder verify [path/to/log.jsonl]
"""

import fcntl
import hashlib
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

import httpx
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from dotenv import load_dotenv
from opentelemetry import trace

load_dotenv()

ROOT = Path(__file__).resolve().parent.parent
LOG = ROOT / "logs" / "tool_calls.jsonl"
PRIVATE_KEY = ROOT / ".keys" / "recorder_ed25519.pem"   # git-ignored, never leaves the host
PUBLIC_KEY = ROOT / "logs" / "recorder_ed25519.pub"     # shareable, for offline checks

GENESIS = "0" * 64


def _private_key() -> Ed25519PrivateKey:
    if not PRIVATE_KEY.exists():
        key = Ed25519PrivateKey.generate()
        PRIVATE_KEY.parent.mkdir(exist_ok=True)
        PRIVATE_KEY.write_bytes(key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        PRIVATE_KEY.chmod(0o600)
        PUBLIC_KEY.parent.mkdir(exist_ok=True)
        PUBLIC_KEY.write_bytes(key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    return serialization.load_pem_private_key(PRIVATE_KEY.read_bytes(), password=None)


def _hash(entry: dict) -> str:
    # sort_keys: the same entry always serialises to the same bytes
    return hashlib.sha256(json.dumps(entry, sort_keys=True).encode()).hexdigest()


def record(user: str, tool: str, args: dict, result: str) -> str:
    """Append one signed, chained entry for a tool call; returns `result` unchanged."""
    key = _private_key()
    LOG.parent.mkdir(exist_ok=True)
    with LOG.open("a+") as f:
        # Pydantic AI runs tool calls in parallel threads. Reading the last entry
        # and appending the next must be one step, or two calls chain to the same
        # parent. flock also covers several processes writing the same log.
        fcntl.flock(f, fcntl.LOCK_EX)
        f.seek(0)
        lines = f.read().splitlines()
        last = json.loads(lines[-1]) if lines else None
        entry = {
            "seq": last["entry"]["seq"] + 1 if last else 1,
            "ts": datetime.now(timezone.utc).isoformat(),
            "user": user,
            "tool": tool,
            "args": args,
            "result": result,
            "prev": last["hash"] if last else GENESIS,
        }
        digest = _hash(entry)
        signature = key.sign(bytes.fromhex(digest)).hex()
        f.write(json.dumps({"entry": entry, "hash": digest, "sig": signature}) + "\n")
    # Anchor: the current span is the tool call's span; Langfuse stores these
    # attributes as observation metadata. chain.log (the first entry's hash)
    # says which log an anchor belongs to, so a fresh log is not compared
    # against anchors of an older one.
    span = trace.get_current_span()
    span.set_attribute("chain.log", json.loads(lines[0])["hash"] if lines else digest)
    span.set_attribute("chain.seq", entry["seq"])
    span.set_attribute("chain.hash", digest)
    return result


def log_id(path: Path = LOG) -> str:
    return json.loads(path.read_text().splitlines()[0])["hash"]


def last_seq(path: Path = LOG) -> int:
    """Seq of the final entry, or 0 if the log is empty/absent. Marks a run boundary."""
    if not path.exists() or path.stat().st_size == 0:
        return 0
    return json.loads(path.read_text().splitlines()[-1])["entry"]["seq"]


def read_since(seq: int, path: Path = LOG) -> list[dict]:
    """Log rows with entry seq greater than `seq` (the calls made since that boundary)."""
    if not path.exists():
        return []
    rows = [json.loads(line) for line in path.read_text().splitlines()]
    return [r for r in rows if r["entry"]["seq"] > seq]


def latest_anchor(log: str) -> tuple[int, str] | None:
    """Highest (seq, hash) anchored in Langfuse for this log, or None if none found."""
    r = httpx.get(
        f"{os.environ['LANGFUSE_HOST']}/api/public/v2/observations",
        params={"type": "TOOL", "fields": "core,metadata", "limit": 100},
        auth=(os.environ["LANGFUSE_PUBLIC_KEY"], os.environ["LANGFUSE_SECRET_KEY"]),
        timeout=10,
    )
    r.raise_for_status()
    anchors = [
        (int(o["metadata"]["attributes.chain.seq"]), o["metadata"]["attributes.chain.hash"])
        for o in r.json()["data"]
        if (o.get("metadata") or {}).get("attributes.chain.log") == log
    ]
    return max(anchors) if anchors else None


def verify(path: Path = LOG, public_key: Path = PUBLIC_KEY,
           anchor: tuple[int, str] | None = None) -> list[str]:
    """Problems found in the log; an empty list means it is intact.

    `anchor` is the latest (seq, hash) published outside the log; with it,
    a cut-off tail is detected too.
    """
    key: Ed25519PublicKey = serialization.load_pem_public_key(public_key.read_bytes())
    problems, prev = [], GENESIS
    hashes: dict[int, str] = {}
    for line_no, line in enumerate(path.read_text().splitlines(), start=1):
        row = json.loads(line)
        entry = row["entry"]
        if entry["seq"] != line_no:
            problems.append(f"line {line_no}: seq {entry['seq']} out of order (deleted or inserted entry)")
        if entry["prev"] != prev:
            problems.append(f"line {line_no}: chain broken, prev does not match the entry before it")
        if _hash(entry) != row["hash"]:
            problems.append(f"line {line_no}: content changed after it was written")
        try:
            key.verify(bytes.fromhex(row["sig"]), bytes.fromhex(row["hash"]))
        except InvalidSignature:
            problems.append(f"line {line_no}: signature invalid (hash forged without the private key)")
        prev = row["hash"]
        hashes[entry["seq"]] = row["hash"]

    if anchor:
        seq, digest = anchor
        if seq not in hashes:
            problems.append(f"anchor: entry {seq} is missing, log ends at {max(hashes, default=0)} (tail cut off)")
        elif hashes[seq] != digest:
            problems.append(f"anchor: entry {seq} differs from the anchored hash (log rewritten)")
    return problems


if __name__ == "__main__":
    if sys.argv[1:2] != ["verify"]:
        sys.exit("usage: python -m agent_abus.recorder verify [log.jsonl]")
    path = Path(sys.argv[2]) if len(sys.argv) > 2 else LOG
    anchor = latest_anchor(log_id(path))
    print(f"anchor from Langfuse: {f'seq {anchor[0]}' if anchor else 'none found'}")
    problems = verify(path, anchor=anchor)
    print("\n".join(problems) if problems else f"OK: {path} intact")
    sys.exit(1 if problems else 0)
