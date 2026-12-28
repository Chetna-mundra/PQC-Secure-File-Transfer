import json
import re
from datetime import timedelta
from pathlib import Path
from typing import NamedTuple, Optional

from network import auth, keystore

ENTRY_VERSION = 1
DEFAULT_OVERLAP_DAYS = 7

_ENTRY_FIELDS = {"version", "key_id", "name", "role", "algorithm", "public_key", "created",
                 "expires", "status", "approved_at", "revoked_at", "revoke_reason",
                 "supersedes", "record", "record_signature"}
_HEX_RE = re.compile(r"^[0-9a-f]+$")


class TrustError(Exception):
    """Problem adding, finding or revoking a trusted key."""


class Evaluation(NamedTuple):
    record: dict
    created: object
    expires: object
    rollover_verified: bool
    old_entry: Optional[dict]


class AddResult(NamedTuple):
    entry: dict
    rollover_verified: bool
    old_entry: Optional[dict]          # predecessor, with its shortened expiry, if any


class TrustStore:
    def __init__(self, directory, role: str):
        if role not in keystore.ROLES:
            raise ValueError("role must be 'server' or 'client'")
        self.directory = Path(directory)
        self.role = role

    # ------------------------------------------------------------------ reading
    def _path(self, key_id: str) -> Path:
        return self.directory / f"{key_id[:16]}.json"

    def _load(self, path: Path) -> Optional[dict]:
        """Reads and sanity-checks one entry. Returns None if it is missing or malformed."""
        try:
            entry = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(entry, dict) or set(entry.keys()) != _ENTRY_FIELDS:
                return None
            pk = bytes.fromhex(entry["public_key"])
            if (entry["version"] != ENTRY_VERSION or entry["role"] != self.role
                    or len(pk) != auth.DSA.p.pk_len or entry["key_id"] != auth.key_id(pk)
                    or entry["status"] not in ("active", "revoked")):
                return None
            keystore.from_iso(entry["created"])
            keystore.from_iso(entry["expires"])
            return entry
        except (OSError, ValueError, KeyError, TypeError, UnicodeDecodeError, keystore.IdentityError):
            return None

    def get(self, key_id: str) -> Optional[dict]:
        """The entry for exactly this key id (64 hex characters), or None."""
        if not isinstance(key_id, str) or not re.fullmatch(r"[0-9a-f]{64}", key_id):
            return None
        entry = self._load(self._path(key_id))
        return entry if entry is not None and entry["key_id"] == key_id else None

    def entries(self) -> list:
        if not self.directory.is_dir():
            return []
        found = [e for e in (self._load(p) for p in sorted(self.directory.glob("*.json"))) if e]
        found.sort(key=lambda e: e["created"], reverse=True)
        return found

    @staticmethod
    def status(entry: dict, now=None) -> str:
        """'active', 'revoked', 'expired' or 'not-yet-valid'."""
        now = now or keystore.utcnow()
        if entry["status"] == "revoked":
            return "revoked"
        if now >= keystore.from_iso(entry["expires"]):
            return "expired"
        if now + keystore.CLOCK_SKEW < keystore.from_iso(entry["created"]):
            return "not-yet-valid"
        return "active"

    def valid_entries(self, now=None) -> list:
        """Entries that would be accepted right now, newest first."""
        return [e for e in self.entries() if self.status(e, now) == "active"]

    def authorize(self, public_key: bytes, now=None):
        """
        Is this public key trusted right now? Returns (entry, reason): reason is None when
        trusted. The reason is for server-side logs only; never reveal it to the peer.
        """
        entry = self.get(auth.key_id(public_key))
        if entry is None:
            return None, "unknown key"
        if bytes.fromhex(entry["public_key"]) != public_key:
            return entry, "key mismatch"
        if entry["algorithm"] != auth.DSA.p.name:
            return entry, "wrong algorithm"
        state = self.status(entry, now)
        if state != "active":
            return entry, state
        return entry, None

    # ------------------------------------------------------------------ adding
    def evaluate(self, identity_file, now=None) -> Evaluation:
        """Validates an identity file and checks any rollover statement, without changing anything."""
        now = now or keystore.utcnow()
        try:
            record, created, expires = keystore.verify_identity_file(
                identity_file, expected_role=self.role, now=now)
        except keystore.IdentityError as error:
            raise TrustError(str(error)) from error

        rollover_ok, old = False, None
        if identity_file.get("rollover") is not None:
            old = self.get(record["supersedes"]) if record["supersedes"] else None
            if old is not None and self.status(old, now) == "active":
                if not keystore.verify_rollover(identity_file, bytes.fromhex(old["public_key"])):
                    raise TrustError("The rollover statement is invalid; refusing to add this key")
                rollover_ok = True
            else:
                old = None                    # predecessor unknown/inactive: treat as a new enrollment
        return Evaluation(record, created, expires, rollover_ok, old)

    def add(self, identity_file, *, valid_days=None, overlap_days: int = DEFAULT_OVERLAP_DAYS,
            now=None) -> AddResult:
        """
        Trusts the key in an identity file. `valid_days` caps how long it stays trusted
        (the stored expiry is the earlier of this cap and the key's own expiry).
        If a verified rollover statement links it to a currently trusted key, that older
        key's trust is shortened to `overlap_days` from now (the overlap period).
        """
        now = now or keystore.utcnow()
        if valid_days is not None and (not isinstance(valid_days, int) or valid_days <= 0):
            raise TrustError("valid_days must be a positive whole number")
        if not isinstance(overlap_days, int) or overlap_days < 0:
            raise TrustError("overlap_days must be zero or a positive whole number")

        ev = self.evaluate(identity_file, now)
        record = ev.record
        existing = self.get(record["key_id"])
        if existing is not None:
            raise TrustError(
                f"This key is already in the registry (status: {self.status(existing, now)})")

        expires = ev.expires
        if valid_days is not None:
            expires = min(expires, now + timedelta(days=valid_days))

        entry = {
            "version": ENTRY_VERSION, "key_id": record["key_id"], "name": record["name"],
            "role": record["role"], "algorithm": record["algorithm"],
            "public_key": record["public_key"], "created": record["created"],
            "expires": keystore.to_iso(expires), "status": "active",
            "approved_at": keystore.to_iso(now), "revoked_at": None, "revoke_reason": None,
            "supersedes": record["supersedes"], "record": record,
            "record_signature": identity_file["signature"],
        }
        self._write(entry)

        old_updated = None
        if ev.rollover_verified and ev.old_entry is not None:
            old = dict(ev.old_entry)
            limit = now + timedelta(days=overlap_days)
            if keystore.from_iso(old["expires"]) > limit:
                old["expires"] = keystore.to_iso(limit)
                self._write(old)
            old_updated = old
        return AddResult(entry, ev.rollover_verified, old_updated)

    # ------------------------------------------------------------------ revoking
    def find(self, selector: str) -> list:
        """Entries matching a key-id prefix (8+ hex characters) or an identity name."""
        selector = (selector or "").strip()
        if not selector:
            raise TrustError("Say which key or name")
        entries = self.entries()
        if len(selector) >= 8 and _HEX_RE.match(selector.lower()):
            by_id = [e for e in entries if e["key_id"].startswith(selector.lower())]
            if len(by_id) > 1:
                raise TrustError(f"'{selector}' matches {len(by_id)} keys; give more characters")
            if by_id:
                return by_id
        by_name = [e for e in entries if e["name"] == selector]
        if not by_name:
            raise TrustError(f"No trusted key matches '{selector}'")
        return by_name

    def revoke(self, selector: str, reason: str = "", now=None) -> list:
        """
        Revokes every key matching the selector (all keys of a name, or one key id).
        Takes effect on the next connection. Returns the entries that were changed.
        """
        now = now or keystore.utcnow()
        changed = []
        for entry in self.find(selector):
            if entry["status"] == "revoked":
                continue
            entry = dict(entry)
            entry["status"] = "revoked"
            entry["revoked_at"] = keystore.to_iso(now)
            entry["revoke_reason"] = reason or None
            self._write(entry)
            changed.append(entry)
        return changed

    # ------------------------------------------------------------------ writing
    def _write(self, entry: dict) -> None:
        keystore.atomic_write(self._path(entry["key_id"]),
                              json.dumps(entry, indent=2, sort_keys=True).encode("ascii"))
