import getpass
import json
import os
import re
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from mldsa import H
from network import auth

KEY_FORMAT = "pqc-ft-key"
IDENTITY_FORMAT = "pqc-ft-identity"
FORMAT_VERSION = 1

#the cost settings for turning a passphrase into a key
SCRYPT_N = 2 ** 15
SCRYPT_R = 8
SCRYPT_P = 1
SALT_LEN = 16
NONCE_LEN = 12

MIN_PASSPHRASE_LEN = 10
ENV_PASSPHRASE = "PQC_KEY_PASSPHRASE"

ROLES = ("server", "client")
DEFAULT_VALID_DAYS = {"server": 365, "client": 90}
RESERVED_NAMES = {"trusted_servers"}#a folder name used by the client's trust list, so no identity may use it.
CLOCK_SKEW = timedelta(days=1)

ISO_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
_HEX16_RE = re.compile(r"^[0-9a-f]{16}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


# --------------------------------------------------------------------------
# errors
# --------------------------------------------------------------------------
#4 exception classes

class KeystoreError(Exception):
    """Any problem with key files."""


class WrongPassphraseError(KeystoreError):
    """The passphrase is wrong, or the key file was modified."""


class KeyExpiredError(KeystoreError):
    """The key's validity period has ended."""


class IdentityError(KeystoreError):
    """An identity record is malformed, inconsistent or not correctly signed."""


# --------------------------------------------------------------------------
# time and encoding helpers
# --------------------------------------------------------------------------
def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def to_iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime(ISO_FORMAT)


def from_iso(value) -> datetime:
    try:
        return datetime.strptime(value, ISO_FORMAT).replace(tzinfo=timezone.utc)
    except (TypeError, ValueError) as error:
        raise IdentityError(f"Invalid timestamp: {value!r}") from error


def canonical(obj) -> bytes:
    """Deterministic JSON encoding, used for everything that gets signed or authenticated."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def _unhex(value, what, length=None) -> bytes:
    if not isinstance(value, str):
        raise IdentityError(f"{what} must be a hex string")
    try:
        data = bytes.fromhex(value)
    except ValueError as error:
        raise IdentityError(f"{what} is not valid hex") from error
    if length is not None and len(data) != length:
        raise IdentityError(f"{what} has the wrong length")
    return data


# --------------------------------------------------------------------------
# passphrases
# --------------------------------------------------------------------------
def validate_new_passphrase(passphrase: str) -> None:
    if not isinstance(passphrase, str) or len(passphrase) < MIN_PASSPHRASE_LEN:
        raise KeystoreError(f"Passphrase must be at least {MIN_PASSPHRASE_LEN} characters long")


def get_passphrase(prompt: str = "Key passphrase: ", confirm: bool = False) -> str:
    """
    Passphrase from the PQC_KEY_PASSPHRASE environment variable (for unattended runs),
    otherwise an interactive prompt. With confirm=True a new passphrase is asked twice and
    must satisfy the length rule.
    """
    value = os.environ.get(ENV_PASSPHRASE)
    if not value:
        value = getpass.getpass(prompt)
        if confirm:
            if getpass.getpass("Repeat passphrase: ") != value:
                raise KeystoreError("Passphrases do not match")
    if confirm:
        validate_new_passphrase(value)
    return value


# --------------------------------------------------------------------------
# file helpers
# --------------------------------------------------------------------------
def restrict_permissions(path, is_dir: bool = False) -> bool:
    """Best effort: make `path` accessible to the current user only. Returns success."""
    path = str(path)
    try:
        if os.name == "nt":
            user = os.environ.get("USERNAME")
            if not user:
                return False
            perm = "(OI)(CI)F" if is_dir else "F"
            result = subprocess.run(
                ["icacls", path, "/inheritance:r", "/grant:r", f"{user}:{perm}"],
                capture_output=True, check=False)
            return result.returncode == 0
        os.chmod(path, 0o700 if is_dir else 0o600)
        return True
    except (OSError, ValueError):
        return False


def atomic_write(path, data: bytes, private: bool = False) -> None:
    """Write via a temporary file + rename, so readers never see a half-written file."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".tmp-")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        if private:
            restrict_permissions(tmp)
        for attempt in range(5):             # Windows can briefly lock a file that is being read
            try:
                os.replace(tmp, path)
                break
            except PermissionError:
                if attempt == 4:
                    raise
                time.sleep(0.05)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _ensure_private_dir(path: Path) -> None:
    if not path.exists():
        path.mkdir(parents=True, exist_ok=True)
        restrict_permissions(path, is_dir=True)


def default_keys_dir() -> Path:
    return Path(__file__).resolve().parent.parent / "keys"


def _check_name(name: str) -> str:
    if not isinstance(name, str) or not _NAME_RE.match(name) or name in RESERVED_NAMES:
        raise KeystoreError(
            "Identity names may use letters, digits, '_', '-' and '.' (max 64 characters, "
            "must start with a letter or digit)")
    return name


def _identity_dir(keys_dir, name: str) -> Path:
    base = Path(keys_dir) if keys_dir else default_keys_dir()
    return base / _check_name(name)


# --------------------------------------------------------------------------
# Layer 1: passphrase-encrypted key container
# --------------------------------------------------------------------------
def _derive_key(passphrase: str, salt: bytes, n: int, r: int, p: int) -> bytes:
    return Scrypt(salt=salt, length=32, n=n, r=r, p=p).derive(passphrase.encode("utf-8"))


def _container_aad(kdf: dict, header: dict) -> bytes:
    return canonical({"format": KEY_FORMAT, "version": FORMAT_VERSION, "kdf": kdf,
                      "cipher": "AES-256-GCM", "header": header})


def encrypt_secret_key(sk: bytes, passphrase: str, header: dict) -> bytes:
    """Returns the bytes of a key file. `header` is authenticated but not secret."""
    validate_new_passphrase(passphrase)
    salt, nonce = os.urandom(SALT_LEN), os.urandom(NONCE_LEN)
    kdf = {"name": "scrypt", "salt": salt.hex(), "n": SCRYPT_N, "r": SCRYPT_R, "p": SCRYPT_P}
    key = _derive_key(passphrase, salt, SCRYPT_N, SCRYPT_R, SCRYPT_P)
    ciphertext = AESGCM(key).encrypt(nonce, sk, _container_aad(kdf, header))
    return json.dumps({
        "format": KEY_FORMAT, "version": FORMAT_VERSION, "kdf": kdf, "cipher": "AES-256-GCM",
        "header": header, "nonce": nonce.hex(), "ciphertext": ciphertext.hex(),
    }, indent=2).encode("ascii")


def decrypt_secret_key(blob: bytes, passphrase: str):
    """Returns (secret_key, header). Raises WrongPassphraseError or KeystoreError."""
    try:
        doc = json.loads(blob.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        if len(blob) == auth.DSA.p.sk_len:
            raise KeystoreError(
                "This is a legacy UNENCRYPTED key file. Generate new keys with keytool.py "
                "(keys are now stored encrypted).") from None
        raise KeystoreError("Key file is corrupted or is not a key file") from None

    try:
        if (doc["format"] != KEY_FORMAT or doc["version"] != FORMAT_VERSION
                or doc["cipher"] != "AES-256-GCM"):
            raise KeystoreError("Unsupported key file format or version")
        kdf, header = doc["kdf"], doc["header"]
        if kdf["name"] != "scrypt":
            raise KeystoreError("Unsupported key derivation function")
        n, r, p = kdf["n"], kdf["r"], kdf["p"]
        salt = bytes.fromhex(kdf["salt"])
        nonce = bytes.fromhex(doc["nonce"])
        ciphertext = bytes.fromhex(doc["ciphertext"])
    except (KeyError, TypeError, ValueError, AttributeError) as error:
        raise KeystoreError("Key file is corrupted") from error

    # Bound the work factor so a tampered file cannot demand absurd memory/time.
    if (not all(isinstance(v, int) and not isinstance(v, bool) for v in (n, r, p))
            or n < 2 ** 14 or n > 2 ** 20 or n & (n - 1)
            or not 1 <= r <= 32 or not 1 <= p <= 4 or 128 * n * r > 2 ** 28
            or len(salt) != SALT_LEN or len(nonce) != NONCE_LEN):
        raise KeystoreError("Key file has invalid key-derivation parameters")
    if not isinstance(header, dict) or header.get("algorithm") != auth.DSA.p.name:
        raise KeystoreError(
            f"Key file was made for {header.get('algorithm') if isinstance(header, dict) else '?'}"
            f", this program uses {auth.DSA.p.name}")

    key = _derive_key(passphrase, salt, n, r, p)
    try:
        sk = AESGCM(key).decrypt(nonce, ciphertext, _container_aad(kdf, header))
    except InvalidTag:
        raise WrongPassphraseError("Wrong passphrase, or the key file has been modified") from None
    if len(sk) != auth.DSA.p.sk_len:
        raise KeystoreError("Key file contains a secret key of the wrong size")
    return sk, header


# --------------------------------------------------------------------------
# Layer 2: identity records
# --------------------------------------------------------------------------
_RECORD_FIELDS = {"format", "version", "name", "role", "algorithm", "public_key", "key_id",
                  "created", "expires", "supersedes"}


def verify_identity_file(obj, *, expected_role=None, now=None, allow_expired=False):
    """
    Validates a public identity file (as produced by create_identity).
    Returns (record, created_datetime, expires_datetime) or raises IdentityError.
    """
    now = now or utcnow()
    if not isinstance(obj, dict) or not isinstance(obj.get("record"), dict):
        raise IdentityError("Not an identity file")
    record = obj["record"]
    if set(record.keys()) != _RECORD_FIELDS:
        raise IdentityError("Identity record has unexpected fields")
    if record["format"] != IDENTITY_FORMAT or record["version"] != FORMAT_VERSION:
        raise IdentityError("Unsupported identity file format or version")
    if not isinstance(record["name"], str) or not _NAME_RE.match(record["name"]):
        raise IdentityError("Identity name is invalid")
    if record["role"] not in ROLES:
        raise IdentityError("Identity role is invalid")
    if expected_role is not None and record["role"] != expected_role:
        raise IdentityError(f"This is a {record['role']} identity, expected a {expected_role} identity")
    if record["algorithm"] != auth.DSA.p.name:
        raise IdentityError(f"Identity uses {record['algorithm']}, this program uses {auth.DSA.p.name}")

    pk = _unhex(record["public_key"], "public_key", auth.DSA.p.pk_len)
    if record["key_id"] != auth.key_id(pk):
        raise IdentityError("key_id does not match the public key")
    if record["supersedes"] is not None and not (
            isinstance(record["supersedes"], str) and _HEX64_RE.match(record["supersedes"])):
        raise IdentityError("supersedes must be a key id or null")

    created, expires = from_iso(record["created"]), from_iso(record["expires"])
    if expires <= created:
        raise IdentityError("Identity expires before it was created")
    if created > now + CLOCK_SKEW:
        raise IdentityError("Identity creation date is in the future")
    if not allow_expired and now >= expires:
        raise IdentityError(f"Identity expired on {record['expires']}")

    signature = _unhex(obj.get("signature"), "signature", auth.DSA.p.sig_len)
    if not auth.DSA.verify(pk, canonical(record), signature, ctx=auth.CTX_IDENTITY):
        raise IdentityError("Identity self-signature is invalid")
    return record, created, expires


def verify_rollover(obj, old_public_key: bytes) -> bool:
    """
    True if `obj` carries a rollover statement, signed by the key `old_public_key`, that
    names exactly this record as its successor. Any inconsistency returns False.
    """
    try:
        record = obj["record"]
        rollover = obj.get("rollover")
        if not isinstance(rollover, dict) or set(rollover.keys()) != {"old_key_id", "signature"}:
            return False
        old_id = auth.key_id(old_public_key)
        if not (record["supersedes"] == rollover["old_key_id"] == old_id):
            return False
        signature = bytes.fromhex(rollover["signature"])
        return auth.DSA.verify(old_public_key, canonical(record), signature, ctx=auth.CTX_ROLLOVER)
    except (KeyError, TypeError, ValueError, AttributeError):
        return False


def read_identity_file(path) -> dict:
    try:
        with open(path, "rb") as handle:
            return json.loads(handle.read().decode("utf-8"))
    except FileNotFoundError:
        raise
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise IdentityError(f"Cannot read identity file {path}: {error}") from error


# --------------------------------------------------------------------------
# key lifecycle
# --------------------------------------------------------------------------
@dataclass(frozen=True)
class Identity:
    name: str
    role: str
    key_id: str
    public_key: bytes
    secret_key: bytes = field(repr=False)
    record: dict = field(repr=False)
    identity_file: dict = field(repr=False)
    created: datetime
    expires: datetime

    @property
    def kid16(self) -> str:
        return self.key_id[:16]

    def is_expired(self, now=None) -> bool:
        return (now or utcnow()) >= self.expires


def create_identity(name: str, role: str, passphrase: str, *, keys_dir=None, valid_days=None,
                    supersedes: Identity = None, make_active=None, now=None) -> Identity:
    """
    Generates a new ML-DSA key pair, stores the secret key encrypted, and writes the public
    identity record. With `supersedes` (an unlocked older Identity of the same name and role)
    the record names it as predecessor and carries a rollover statement signed by it.
    """
    _check_name(name)
    if role not in ROLES:
        raise KeystoreError(f"role must be one of {ROLES}")
    validate_new_passphrase(passphrase)
    days = DEFAULT_VALID_DAYS[role] if valid_days is None else valid_days
    if not isinstance(days, int) or days <= 0:
        raise KeystoreError("valid_days must be a positive whole number")
    if supersedes is not None and (supersedes.name != name or supersedes.role != role):
        raise KeystoreError("A key can only supersede a key of the same name and role")

    now = now or utcnow()
    directory = _identity_dir(keys_dir, name)
    _ensure_private_dir(directory.parent)
    _ensure_private_dir(directory)

    pk, sk = auth.DSA.keygen()
    kid = auth.key_id(pk)
    record = {
        "format": IDENTITY_FORMAT, "version": FORMAT_VERSION, "name": name, "role": role,
        "algorithm": auth.DSA.p.name, "public_key": pk.hex(), "key_id": kid,
        "created": to_iso(now), "expires": to_iso(now + timedelta(days=days)),
        "supersedes": supersedes.key_id if supersedes else None,
    }
    body = canonical(record)
    rollover = None
    if supersedes is not None:
        rollover = {
            "old_key_id": supersedes.key_id,
            "signature": auth.DSA.sign(supersedes.secret_key, body, ctx=auth.CTX_ROLLOVER).hex(),
        }
    identity_file = {
        "record": record,
        "signature": auth.DSA.sign(sk, body, ctx=auth.CTX_IDENTITY).hex(),
        "rollover": rollover,
    }
    header = {k: record[k] for k in ("name", "role", "algorithm", "key_id", "created", "expires")}

    atomic_write(directory / f"{kid[:16]}.key", encrypt_secret_key(sk, passphrase, header), private=True)
    atomic_write(directory / f"{kid[:16]}.identity.json", json.dumps(identity_file, indent=2).encode("ascii"))
    if make_active or (make_active is None and not (directory / "active").exists()):
        atomic_write(directory / "active", kid[:16].encode("ascii"))

    return Identity(name=name, role=role, key_id=kid, public_key=pk, secret_key=sk, record=record,
                    identity_file=identity_file, created=now, expires=now + timedelta(days=days))


def list_keys(name: str, keys_dir=None, now=None) -> list:
    """Public information about every key of an identity (no passphrase needed), newest first."""
    now = now or utcnow()
    directory = _identity_dir(keys_dir, name)
    if not directory.is_dir():
        return []
    active = _read_active(directory)
    rows = []
    for path in directory.glob("*.identity.json"):
        try:
            record = json.loads(path.read_text(encoding="utf-8"))["record"]
            row = {
                "key_id": record["key_id"], "name": record["name"], "role": record["role"],
                "created": record["created"], "expires": record["expires"],
                "supersedes": record["supersedes"],
                "expired": now >= from_iso(record["expires"]),
                "active": record["key_id"][:16] == active,
                "has_key": (directory / f"{record['key_id'][:16]}.key").exists(),
                "identity_file": str(path),
            }
        except (OSError, ValueError, KeyError, TypeError, IdentityError):
            continue
        rows.append(row)
    rows.sort(key=lambda r: r["created"], reverse=True)
    return rows


def _read_active(directory: Path):
    try:
        value = (directory / "active").read_text(encoding="ascii").strip()
    except (OSError, UnicodeDecodeError):
        return None
    return value if _HEX16_RE.match(value) else None


def _resolve(name: str, keys_dir, key_id_prefix, now) -> dict:
    rows = [r for r in list_keys(name, keys_dir, now) if r["has_key"]]
    if not rows:
        raise KeystoreError(
            f"No key found for identity '{name}'. Create keys first: python keytool.py demo "
            f"(one computer) or python keytool.py server / client (two computers).")
    if key_id_prefix:
        prefix = key_id_prefix.lower()
        if len(prefix) < 8 or not re.fullmatch(r"[0-9a-f]+", prefix):
            raise KeystoreError("Give at least 8 hex characters of the key id")
        matches = [r for r in rows if r["key_id"].startswith(prefix)]
        if len(matches) != 1:
            raise KeystoreError(f"Key id prefix '{prefix}' matches {len(matches)} keys")
        return matches[0]
    active = [r for r in rows if r["active"]]
    if active:
        return active[0]
    valid = [r for r in rows if not r["expired"]]
    if valid:
        return valid[0]                      # newest valid (rows are sorted newest first)
    return rows[0]


def load_identity(name: str, passphrase: str, *, keys_dir=None, key_id=None, now=None,
                  allow_expired: bool = False) -> Identity:
    """
    Unlocks a key. Without `key_id` the active key is used. Raises WrongPassphraseError,
    KeyExpiredError (unless allow_expired) or KeystoreError / IdentityError.
    """
    now = now or utcnow()
    row = _resolve(name, keys_dir, key_id, now)
    directory = _identity_dir(keys_dir, name)
    kid16 = row["key_id"][:16]

    obj = read_identity_file(directory / f"{kid16}.identity.json")
    record, created, expires = verify_identity_file(obj, now=now, allow_expired=True)
    try:
        blob = (directory / f"{kid16}.key").read_bytes()
    except OSError as error:
        raise KeystoreError(f"Cannot read key file: {error}") from error
    sk, header = decrypt_secret_key(blob, passphrase)

    pk = bytes.fromhex(record["public_key"])
    if (header.get("key_id") != record["key_id"]
            or any(header.get(k) != record[k] for k in ("name", "role", "created", "expires"))):
        raise IdentityError("Key file and identity record do not match")
    if sk[64:128] != H(pk, 64):
        raise IdentityError("Secret key does not belong to this public key")
    if record["name"] != name:
        raise IdentityError("Identity name does not match its directory")
    if not allow_expired and now >= expires:
        spare = [r for r in list_keys(name, keys_dir, now)
                 if r["has_key"] and not r["expired"] and r["key_id"] != record["key_id"]]
        hint = (f"A newer key exists: activate it with: python keytool.py activate {name} {spare[0]['key_id'][:16]}"
                if spare else f"Create a replacement with: python keytool.py rotate {name}")
        raise KeyExpiredError(
            f"The '{name}' key {record['key_id'][:8]} expired on {record['expires']}. {hint}")
    return Identity(name=name, role=record["role"], key_id=record["key_id"], public_key=pk,
                    secret_key=sk, record=record, identity_file=obj, created=created, expires=expires)


def load_server_identities(passphrase: str, *, name: str = "server", keys_dir=None, now=None):
    """
    Unlocks every non-expired key of the server identity (needed so the server can offer
    clients a choice during rotation). Returns (identities, notes).
    """
    now = now or utcnow()
    rows = [r for r in list_keys(name, keys_dir, now) if r["has_key"]]
    if not rows:
        raise KeystoreError("No server key found. Create one with: python keytool.py server")
    identities, notes, wrong = [], [], 0
    for row in rows:
        short = row["key_id"][:8]
        if row["expired"]:
            notes.append(f"key {short} skipped: expired on {row['expires']}")
            continue
        try:
            identities.append(load_identity(name, passphrase, keys_dir=keys_dir,
                                            key_id=row["key_id"], now=now))
        except WrongPassphraseError:
            wrong += 1
            notes.append(f"key {short} skipped: different passphrase or modified file")
    if not identities:
        if wrong:
            raise WrongPassphraseError("Wrong passphrase, or the key files have been modified")
        raise KeyExpiredError(
            f"All '{name}' keys have expired. Create a new one with: python keytool.py rotate {name}")
    return identities, notes


def preferred_identity(identities):
    """
    Which of several usable keys to sign with: never one that another candidate has
    replaced (its 'supersedes' chain), otherwise the newest, with the key id as a stable
    tie-breaker (creation times only have one-second resolution).
    """
    if not identities:
        raise KeystoreError("No usable key")
    replaced = {i.record["supersedes"] for i in identities if i.record["supersedes"]}
    leaves = [i for i in identities if i.key_id not in replaced] or list(identities)
    return max(leaves, key=lambda i: (i.created, i.key_id))


def activate(name: str, key_id_prefix: str, keys_dir=None, now=None) -> str:
    """Makes a key the default signing key. Returns its key id."""
    now = now or utcnow()
    row = _resolve(name, keys_dir, key_id_prefix, now)
    if row["expired"]:
        raise KeyExpiredError("Cannot activate an expired key")
    directory = _identity_dir(keys_dir, name)
    atomic_write(directory / "active", row["key_id"][:16].encode("ascii"))
    return row["key_id"]


def retire(name: str, key_id_prefix: str, keys_dir=None, now=None) -> str:
    """Deletes an old key (secret and identity file) from this machine. Returns its key id."""
    now = now or utcnow()
    if not key_id_prefix:
        raise KeystoreError("Say which key to retire")
    row = _resolve(name, keys_dir, key_id_prefix, now)
    if row["active"]:
        raise KeystoreError("This is the active key. Activate another key first.")
    directory = _identity_dir(keys_dir, name)
    for suffix in (".key", ".identity.json"):
        try:
            (directory / f"{row['key_id'][:16]}{suffix}").unlink()
        except FileNotFoundError:
            pass
    return row["key_id"]
