from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
import shutil
import socket
import sys
import threading
import time
from pathlib import Path


# ---------------------------------------------------------
# Project root
# ---------------------------------------------------------

PROJECT_ROOT = Path(__file__).resolve().parent.parent

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))


# ---------------------------------------------------------
# Project imports
# ---------------------------------------------------------

from mlkem import MLKEM

from network.protocol import (
    AES_KEY_SIZE,
    BATCH_SUMMARY_TYPE,
    CONTROL_AAD,
    DEFAULT_HANDSHAKE_TIMEOUT,
    DEFAULT_SOCKET_TIMEOUT,
    DirectionalNonceCounter,
    DirectionalNonceValidator,
    FILE_HASH_SIZE,
    FRAME_BATCH_ACK,
    FRAME_BATCH_END,
    FRAME_BATCH_START,
    FRAME_CHUNK,
    FRAME_FILE_ACK,
    FRAME_FILE_END,
    FRAME_FILE_RESULT,
    FRAME_FILE_START,
    FRAME_SERVER_BUSY,
    GCM_TAG_SIZE,
    MANIFEST_FILENAME,
    MAX_BATCH_FILES,
    MAX_BATCH_SIZE,
    MAX_FILE_SIZE,
    MAX_METADATA_SIZE,
    MAX_RESPONSE_SIZE,
    MIN_FREE_DISK_BYTES,
    NONCE_SIZE,
    PAYLOAD_DIR_NAME,
    RESPONSE_AAD,
    SIGNATURE_FILENAME,
    SIGNATURES_DIR_NAME,
    STREAM_PROTOCOL_VERSION,
    build_chunk_aad,
    build_transfer_relative_paths,
    compute_total_chunks,
    generate_transfer_id,
    recv_message,
    safe_print,
    send_message,
    validate_chunk_size,
    validate_transfer_id,
    receipt_status,
    DEFAULT_CHUNK_SIZE,
    DEFAULT_MAX_SESSIONS_PER_CLIENT,
    DEFAULT_MAX_STORED_BYTES_PER_CLIENT,
)

from network import auth, keystore, registry


# ---------------------------------------------------------
# Cryptography imports
# ---------------------------------------------------------

from cryptography.exceptions import InvalidTag

from cryptography.hazmat.primitives import hashes

from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


# ---------------------------------------------------------
# Configuration
# ---------------------------------------------------------

HOST = "127.0.0.1"
PORT = 5000

PARAMETER_SET = "ML-KEM-768"

SOCKET_TIMEOUT = DEFAULT_SOCKET_TIMEOUT
HANDSHAKE_TIMEOUT = DEFAULT_HANDSHAKE_TIMEOUT
ACCEPT_TIMEOUT = 1.0

LISTEN_BACKLOG = 32
MAX_CONCURRENT_CLIENTS = 16

RECEIVED_DIR = (
    PROJECT_ROOT / "received_files"
)

MAX_TRANSFER_ID_ATTEMPTS = 16

# --- ML-DSA authentication ---------------------------------

KEYS_DIR = PROJECT_ROOT / "keys"

# The server's encrypted keys live in keys/server/ (see keytool.py).
SERVER_IDENTITY = "server"

# Warn at startup when a server key expires within this many days.
EXPIRY_WARNING_DAYS = 14

# One JSON file per trusted client key (see keytool.py approve).
AUTHORIZED_DIR = PROJECT_ROOT / "authorized_clients"

_LOG_LOCK = threading.Lock()
_STORAGE_LOCKS_GUARD = threading.Lock()
_BASE_DIR_STATE: dict[Path, tuple[threading.Lock, set[str]]] = {}
_BASE_DIR_RESERVED_BYTES: dict[Path, int] = {}


def _log(
    message: str = "",
    session_tag: str | None = None
):
    """
    Thread-safe server logging with optional per-connection session tag.
    """

    with _LOG_LOCK:
        if session_tag and message:
            safe_print(f"[session={session_tag}] {message}")
        else:
            safe_print(message)


def _get_storage_state(
    base_dir: Path
) -> tuple[threading.Lock, set[str]]:
    """
    Return the (lock, reserved_ids) coordination pair for a resolved
    storage directory so concurrent transfers never collide on IDs or
    commits while still performing file I/O in parallel.
    """

    key = base_dir.resolve()

    with _STORAGE_LOCKS_GUARD:
        state = _BASE_DIR_STATE.get(key)

        if state is None:
            state = (threading.Lock(), set())
            _BASE_DIR_STATE[key] = state

        return state


# ---------------------------------------------------------
# Helper functions
# ---------------------------------------------------------

def derive_aes_key(shared_secret: bytes, transcript: bytes) -> bytes:
    """
    Convert the ML-KEM shared secret into
    a 256-bit AES key using HKDF-SHA256.

    The salt is the hash of the signed handshake transcript,
    so the key is bound to the authenticated handshake.
    """

    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=AES_KEY_SIZE,
        salt=hashlib.sha256(transcript).digest(),
        info=b"PQC-Secure-File-Transfer",
    )

    return hkdf.derive(shared_secret)


def load_server_auth(
    keys_dir: Path | None = None,
    authorized_dir: Path | None = None,
    passphrase: str | None = None
) -> dict:
    """
    Unlock the server's ML-DSA keys and open the client registry.
    The registry is read again on every connection, so approvals and
    revocations apply without a restart.
    """

    keys_dir = Path(keys_dir) if keys_dir else KEYS_DIR
    authorized_dir = (
        Path(authorized_dir) if authorized_dir else AUTHORIZED_DIR
    )

    if passphrase is None:
        passphrase = keystore.get_passphrase("Server key passphrase: ")

    identities, notes = keystore.load_server_identities(
        passphrase,
        name=SERVER_IDENTITY,
        keys_dir=keys_dir
    )

    return {
        "identities": identities,
        "notes": notes,
        "client_registry": registry.TrustStore(
            authorized_dir,
            role="client"
        ),
    }


def send_secure_json(
    sock,
    aes_key: bytes,
    data: dict,
    used_nonces: set[bytes] | None = None,
    nonce_counter: DirectionalNonceCounter | None = None,
    aad: bytes = RESPONSE_AAD
):
    """
    Encrypt and authenticate a JSON response
    using AES-GCM with a fresh unique nonce.
    """

    if nonce_counter is not None:
        nonce = nonce_counter.next_nonce()
    else:
        while True:
            nonce = os.urandom(
                NONCE_SIZE
            )
            if used_nonces is None or nonce not in used_nonces:
                if used_nonces is not None:
                    used_nonces.add(nonce)
                break

    plaintext = json.dumps(
        data,
        separators=(",", ":")
    ).encode("utf-8")

    encrypted_data = AESGCM(
        aes_key
    ).encrypt(
        nonce,
        plaintext,
        aad
    )

    envelope = json.dumps(
        {
            "nonce": nonce.hex(),
            "ciphertext": encrypted_data.hex()
        },
        separators=(",", ":")
    ).encode("utf-8")

    send_message(
        sock,
        envelope,
        max_size=MAX_RESPONSE_SIZE
    )


def recv_secure_json(
    sock,
    aes_key: bytes,
    nonce_validator: DirectionalNonceValidator | None = None,
    aad: bytes = CONTROL_AAD,
    deadline: float | None = None
) -> dict:
    """
    Receive, decrypt, and authenticate a JSON control frame from the client.
    """

    envelope_bytes = recv_message(
        sock,
        max_size=MAX_RESPONSE_SIZE,
        deadline=deadline
    )

    envelope = _parse_json_object(
        envelope_bytes,
        "Invalid encrypted control frame format"
    )

    if set(envelope.keys()) != {"nonce", "ciphertext"}:
        raise ValueError("Invalid encrypted control frame structure")

    try:
        nonce = bytes.fromhex(envelope["nonce"])
        encrypted_data = bytes.fromhex(envelope["ciphertext"])
    except (TypeError, ValueError) as error:
        raise ValueError("Invalid encrypted control frame encoding") from error

    if len(nonce) != NONCE_SIZE:
        raise ValueError("Invalid control frame nonce size")

    if nonce_validator is not None:
        nonce_validator.validate(nonce)

    try:
        plaintext = AESGCM(aes_key).decrypt(
            nonce,
            encrypted_data,
            aad
        )
    except InvalidTag as error:
        raise ValueError("Control frame authentication failed") from error

    return _parse_json_object(
        plaintext,
        "Invalid decrypted control frame"
    )


def sanitize_filename(
    filename: str
) -> str:
    """
    Validate a client-supplied filename.

    Prevents path traversal and unsafe Windows
    filenames.
    """

    if not isinstance(
        filename,
        str
    ):

        raise ValueError(
            "Filename must be a string"
        )

    if not filename:

        raise ValueError(
            "Filename cannot be empty"
        )

    if filename in {
        ".",
        ".."
    }:

        raise ValueError(
            "Invalid filename"
        )

    if len(filename) > 255:

        raise ValueError(
            "Filename is too long"
        )

    # Control characters
    if any(
        ord(char) < 32
        for char in filename
    ):

        raise ValueError(
            "Filename contains control characters"
        )

    # Path separators and Windows alternate streams
    if any(
        char in filename
        for char in (
            "/",
            "\\",
            ":"
        )
    ):

        raise ValueError(
            "Filename contains an invalid character"
        )

    if filename.endswith(
        (
            " ",
            "."
        )
    ):

        raise ValueError(
            "Filename cannot end with a space or period"
        )

    # Windows reserved device names
    stem = filename.split(
        ".",
        1
    )[0].upper()

    reserved_names = {
        "CON",
        "PRN",
        "AUX",
        "NUL"
    }

    reserved_names.update(
        f"COM{i}"
        for i in range(1, 10)
    )

    reserved_names.update(
        f"LPT{i}"
        for i in range(1, 10)
    )

    if stem in reserved_names:

        raise ValueError(
            "Filename uses a reserved device name"
        )

    return filename


def _write_file_exclusive(
    path: Path,
    data: bytes
):
    """
    Create a new file exclusively ('xb') and flush its contents to disk.
    """

    path.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    with open(path, "xb") as file:
        file.write(data)
        file.flush()
        os.fsync(file.fileno())


def _reserve_staging_directory(
    base_dir: Path
) -> tuple[str, Path, Path, threading.Lock, set[str]]:
    """
    Allocate a unique transfer ID under the target directory's lock and
    exclusively create a staging directory inside `base_dir`.
    """

    dir_lock, reserved_ids = _get_storage_state(base_dir)

    with dir_lock:
        base_dir.mkdir(
            parents=True,
            exist_ok=True
        )

        for _ in range(MAX_TRANSFER_ID_ATTEMPTS):
            transfer_id = generate_transfer_id()

            if transfer_id in reserved_ids:
                continue

            final_dir = base_dir / transfer_id
            staging_dir = base_dir / f".tmp-{transfer_id}"

            if final_dir.exists():
                continue

            try:
                staging_dir.mkdir(exist_ok=False)
            except FileExistsError:
                continue

            reserved_ids.add(transfer_id)
            return (
                transfer_id,
                staging_dir,
                final_dir,
                dir_lock,
                reserved_ids
            )

    raise RuntimeError(
        "Could not allocate a unique transfer directory"
    )


def _ensure_within_directory(
    path: Path,
    parent: Path
):
    """
    Verify that a resolved path remains strictly inside `parent`.
    """

    resolved_parent = parent.resolve()
    resolved_path = path.resolve()

    try:
        resolved_path.relative_to(resolved_parent)
    except ValueError as error:
        raise ValueError(
            "Target storage path escapes transfer directory"
        ) from error

    if resolved_path == resolved_parent:
        raise ValueError(
            "Target storage path must be a file inside directory"
        )


def _release_reserved_bytes_locked(
    base_dir_key: Path,
    amount: int
) -> None:
    """
    Decrement the in-flight reserved-bytes counter for `base_dir_key`.
    Caller must already hold that directory's storage lock.
    """

    if amount <= 0:
        return

    current = _BASE_DIR_RESERVED_BYTES.get(base_dir_key, 0)
    updated = max(0, current - amount)

    if updated == 0:
        _BASE_DIR_RESERVED_BYTES.pop(base_dir_key, None)
    else:
        _BASE_DIR_RESERVED_BYTES[base_dir_key] = updated


def _get_reserved_bytes(target_dir: Path) -> int:
    """
    Return the bytes currently reserved by active streaming uploads in
    `target_dir`.
    """

    key = Path(target_dir).resolve()
    dir_lock, _reserved_ids = _get_storage_state(target_dir)

    with dir_lock:
        return _BASE_DIR_RESERVED_BYTES.get(key, 0)


def _stored_bytes_for_client(base_dir: Path, client_fp: str) -> int:
    """Sum the sizes of committed transfers owned by one client."""

    total = 0

    for manifest_path in Path(base_dir).glob("*/manifest.json"):
        if manifest_path.parent.name.startswith("."):
            continue

        try:
            manifest = json.loads(manifest_path.read_text("utf-8"))
            if manifest.get("client_fingerprint") == client_fp:
                total += int(manifest["size"])
        except (OSError, ValueError, KeyError, TypeError):
            continue

    return total


class ClientLimits:
    """
    Session and storage limits per authenticated client. One instance
    is shared by all connection threads.
    """

    def __init__(
        self,
        max_sessions: int = DEFAULT_MAX_SESSIONS_PER_CLIENT,
        max_stored_bytes: int = DEFAULT_MAX_STORED_BYTES_PER_CLIENT
    ):
        self.max_sessions = max_sessions
        self.max_stored_bytes = max_stored_bytes
        self._lock = threading.Lock()
        self._sessions: dict[str, int] = {}
        self._pending: dict[str, int] = {}

    def open_session(self, client_fp: str) -> "ClientLease":
        with self._lock:
            active = self._sessions.get(client_fp, 0)

            if active >= self.max_sessions:
                raise ValueError(
                    f"Too many concurrent sessions for this client "
                    f"(limit {self.max_sessions})"
                )

            self._sessions[client_fp] = active + 1

        return ClientLease(self, client_fp)


class ClientLease:
    """One session slot plus the storage it has reserved."""

    def __init__(self, limits: ClientLimits, client_fp: str):
        self._limits = limits
        self.client_fp = client_fp
        self._reserved = 0
        self._closed = False

    def reserve(self, size: int, base_dir: Path):
        limits = self._limits

        # Scan and reserve under one lock so two sessions of the same
        # client cannot both claim the last free bytes.
        with limits._lock:
            used = _stored_bytes_for_client(base_dir, self.client_fp)
            pending = limits._pending.get(self.client_fp, 0)

            if used + pending + size > limits.max_stored_bytes:
                raise ValueError(
                    f"Client storage quota exceeded "
                    f"({used} of {limits.max_stored_bytes} bytes used)"
                )

            limits._pending[self.client_fp] = pending + size
            self._reserved += size

    def consume(self, size: int):
        """A committed file now counts through its manifest instead."""

        with self._limits._lock:
            size = min(size, self._reserved)
            self._limits._pending[self.client_fp] -= size
            self._reserved -= size

    def close(self):
        with self._limits._lock:
            if self._closed:
                return

            self._closed = True

            if self._reserved:
                self._limits._pending[self.client_fp] -= self._reserved
                self._reserved = 0

            self._limits._sessions[self.client_fp] -= 1


class StreamingTransferWriter:
    """
    Bounded-memory writer that streams decrypted chunks directly into an
    isolated `.tmp-<transfer_id>/payload/<filename>` file, reserves disk
    space atomically across concurrent transfers, computes SHA-256
    incrementally, and commits atomically only after all checks pass.
    Calling `abort()` removes only this transfer's staging dir and
    releases any remaining reserved bytes.
    """

    def __init__(
        self,
        filename: str,
        base_dir: Path = RECEIVED_DIR,
        expected_size: int | None = None,
        min_free_disk_bytes: int = MIN_FREE_DISK_BYTES,
    ):
        self.filename = sanitize_filename(filename)
        self.base_dir = Path(base_dir)
        self._dir_key = self.base_dir.resolve()
        self._dir_lock, self._reserved_ids = _get_storage_state(self.base_dir)
        self._reserved_remaining = 0
        self.transfer_id = None
        self.staging_dir = None
        self.final_dir = None
        self._file = None
        self._hasher = hashlib.sha256()
        # SHA-512 over (name, content) for HashML-DSA, built per chunk.
        self._signature_hasher = auth.new_file_hasher(self.filename)
        self.bytes_written = 0
        self._finalized = False
        self.client_name = None

        if expected_size is not None:
            if (
                isinstance(expected_size, bool)
                or not isinstance(expected_size, int)
                or expected_size < 0
            ):
                raise ValueError("expected_size must be a non-negative integer")

            # Atomically check effective free space and reserve bytes
            # under the storage lock so concurrent uploads cannot
            # overcommit the disk.
            with self._dir_lock:
                self.base_dir.mkdir(parents=True, exist_ok=True)
                free_bytes = shutil.disk_usage(self.base_dir).free
                already_reserved = _BASE_DIR_RESERVED_BYTES.get(self._dir_key, 0)
                available_bytes = max(0, free_bytes - already_reserved)
                required_total = expected_size + min_free_disk_bytes

                if available_bytes < required_total:
                    raise ValueError(
                        "Insufficient disk space on server "
                        f"(required {required_total} bytes, "
                        f"available {available_bytes} bytes, "
                        f"reserved {already_reserved} bytes)"
                    )

                _BASE_DIR_RESERVED_BYTES[self._dir_key] = (
                    already_reserved + expected_size
                )
                self._reserved_remaining = expected_size

        try:
            (
                self.transfer_id,
                self.staging_dir,
                self.final_dir,
                self._dir_lock,
                self._reserved_ids,
            ) = _reserve_staging_directory(self.base_dir)
            self.relative_paths = build_transfer_relative_paths(
                self.transfer_id,
                self.filename
            )
            self._payload_dir = self.staging_dir / PAYLOAD_DIR_NAME
            self._payload_path = self._payload_dir / self.filename
            _ensure_within_directory(self._payload_path, self._payload_dir)
            self._payload_dir.mkdir(parents=True, exist_ok=True)
            self._file = open(self._payload_path, "xb")
        except Exception:
            self.abort()
            raise

    def write_chunk(self, plaintext: bytes) -> None:
        if self._finalized or self._file is None:
            raise RuntimeError("Streaming transfer writer is not open")

        self._file.write(plaintext)
        self._hasher.update(plaintext)
        self._signature_hasher.update(plaintext)
        written = len(plaintext)
        self.bytes_written += written

        # Written bytes are now reflected in shutil.disk_usage().free, so
        # decrement the reservation to avoid double-counting.
        if self._reserved_remaining > 0 and written > 0:
            with self._dir_lock:
                consumed = min(written, self._reserved_remaining)
                if consumed > 0:
                    _release_reserved_bytes_locked(self._dir_key, consumed)
                    self._reserved_remaining -= consumed

    def commit(
        self,
        expected_sha256_hex: str,
        expected_size: int,
        client_sig_pk: bytes,
        file_signature: bytes,
    ) -> dict:
        """
        Publish the staged file only if size, SHA-256 and the
        client's HashML-DSA signature all verify.
        """

        if self._finalized or self._file is None:
            raise RuntimeError("Streaming transfer writer is not open")

        try:
            if self.bytes_written != expected_size:
                raise ValueError(
                    "Received file size does not match declared size"
                )

            actual_digest = self._hasher.digest()
            expected_digest = bytes.fromhex(expected_sha256_hex)

            if not hmac.compare_digest(actual_digest, expected_digest):
                raise ValueError("SHA-256 verification failed")

            actual_hash = actual_digest.hex()

            file_digest_512 = self._signature_hasher.digest()

            if not auth.verify_file_digest(
                client_sig_pk,
                file_digest_512,
                file_signature
            ):
                raise ValueError("File signature verification failed")

            signature_algorithm = (
                f"HashML-DSA {auth.DSA.p.name} with SHA-512"
            )
            signature_sha256 = hashlib.sha256(file_signature).hexdigest()

            self._file.flush()
            os.fsync(self._file.fileno())
            self._file.close()
            self._file = None

            received_at = datetime.now(timezone.utc).isoformat().replace(
                "+00:00",
                "Z"
            )

            # Keep the signature so the file can be re-verified
            # later, offline.
            signatures_dir = self.staging_dir / SIGNATURES_DIR_NAME
            signature_path = signatures_dir / SIGNATURE_FILENAME
            _ensure_within_directory(signature_path, signatures_dir)
            _write_file_exclusive(signature_path, file_signature)

            manifest = {
                "transfer_id": self.transfer_id,
                "filename": self.filename,
                "size": self.bytes_written,
                "sha256": actual_hash,
                "received_at": received_at,
                "payload_path": self.relative_paths["payload_path"],
                "signature_saved": True,
                "signature_path": self.relative_paths["signature_path"],
                "signature_size": len(file_signature),
                "signature_sha256": signature_sha256,
                "signature_algorithm": signature_algorithm,
                "signed_filename": self.filename,
                "sha512": file_digest_512.hex(),
                "context": auth.CTX_FILE.decode(),
                "client_fingerprint": auth.fingerprint(client_sig_pk),
                "client_name": self.client_name,
                # Stored so the signature stays checkable even if the
                # key file is later replaced. Trust still comes from
                # matching the fingerprint, not from this field.
                "client_public_key": client_sig_pk.hex(),
            }

            manifest_path = self.staging_dir / MANIFEST_FILENAME
            _ensure_within_directory(manifest_path, self.staging_dir)
            manifest_bytes = json.dumps(
                manifest,
                indent=2
            ).encode("utf-8")
            _write_file_exclusive(manifest_path, manifest_bytes)

            with self._dir_lock:
                if self.final_dir.exists():
                    raise FileExistsError(
                        f"Transfer directory already exists: {self.final_dir.name}"
                    )
                self.staging_dir.rename(self.final_dir)

            self._finalized = True

            # Record next to the transfer folder, as the key management
            # code expects. The folder is already saved, so a failure
            # here must not fail the upload.
            try:
                _write_file_exclusive(
                    self.base_dir / f"{self.transfer_id}.sig.json",
                    json.dumps(
                        {**manifest, "signature": file_signature.hex()},
                        indent=2
                    ).encode("utf-8")
                )
            except OSError as error:
                _log(f"[!] Could not write signature record: {error}")

        except Exception:
            self.abort()
            raise
        finally:
            with self._dir_lock:
                if self._reserved_remaining > 0:
                    _release_reserved_bytes_locked(
                        self._dir_key,
                        self._reserved_remaining
                    )
                    self._reserved_remaining = 0
                if self.transfer_id is not None:
                    self._reserved_ids.discard(self.transfer_id)

        return {
            "transfer_id": self.transfer_id,
            "filename": self.filename,
            "size": self.bytes_written,
            "sha256": actual_hash,
            "output_path": self.final_dir / PAYLOAD_DIR_NAME / self.filename,
            "manifest_file": self.final_dir / MANIFEST_FILENAME,
            "signature_file": (
                self.final_dir / SIGNATURES_DIR_NAME / SIGNATURE_FILENAME
            ),
            "payload_path": self.relative_paths["payload_path"],
            "manifest_path": self.relative_paths["manifest_path"],
            "signature_saved": True,
            "signature_path": self.relative_paths["signature_path"],
            "file_digest_512": file_digest_512,
            "received_at": received_at,
        }

    def abort(self) -> None:
        if self._finalized:
            return
        self._finalized = True
        if self._file is not None:
            try:
                self._file.close()
            except OSError:
                pass
            self._file = None
        if self.staging_dir is not None:
            shutil.rmtree(self.staging_dir, ignore_errors=True)
        with self._dir_lock:
            if self._reserved_remaining > 0:
                _release_reserved_bytes_locked(
                    self._dir_key,
                    self._reserved_remaining
                )
                self._reserved_remaining = 0
            if self.transfer_id is not None:
                self._reserved_ids.discard(self.transfer_id)


def send_error_response(
    connection,
    aes_key,
    message,
    used_nonces: set[bytes] | None = None,
    nonce_counter: DirectionalNonceCounter | None = None,
    index: int | None = None,
    filename: str | None = None,
    response_type: str | None = None
):
    """
    Send an authenticated error response when
    the shared AES key is already available.
    """

    if aes_key is None:
        return

    payload = {
        "status": "ERROR",
        "message": message
    }

    if response_type is not None:
        payload["type"] = response_type

    if index is not None:
        payload["index"] = index

    if isinstance(filename, str) and filename:
        payload["filename"] = filename[:255]

    if response_type == FRAME_FILE_RESULT:
        payload["fatal"] = True

    try:

        send_secure_json(
            connection,
            aes_key,
            payload,
            used_nonces=used_nonces,
            nonce_counter=nonce_counter,
            aad=RESPONSE_AAD
        )

    except Exception:
        pass


def _parse_json_object(
    raw_bytes: bytes,
    error_message: str
) -> dict:
    """
    Decode UTF-8 JSON bytes and require a JSON object.
    """

    try:
        parsed = json.loads(
            raw_bytes.decode("utf-8")
        )
    except (
        UnicodeDecodeError,
        json.JSONDecodeError
    ) as error:
        raise ValueError(error_message) from error

    if not isinstance(parsed, dict):
        raise ValueError(error_message)

    return parsed


def _parse_batch_start_header(
    header: dict,
    max_batch_files: int = MAX_BATCH_FILES,
    max_batch_size: int = MAX_BATCH_SIZE,
) -> tuple[str, int, int, int]:
    """
    Validate a v3 streaming BATCH_START header and return
    (batch_id, file_count, total_size, chunk_size).
    """

    required_keys = {
        "type",
        "version",
        "batch_id",
        "file_count",
        "total_size",
        "chunk_size",
    }

    if set(header.keys()) != required_keys:
        raise ValueError("BATCH_START contains invalid fields")

    if header["type"] != FRAME_BATCH_START:
        raise ValueError("Invalid BATCH_START frame type")

    version = header["version"]
    if isinstance(version, bool) or version != STREAM_PROTOCOL_VERSION:
        raise ValueError("Unsupported streaming batch protocol version")

    batch_id = validate_transfer_id(header["batch_id"])

    file_count = header["file_count"]
    if isinstance(file_count, bool) or not isinstance(file_count, int):
        raise ValueError("Invalid batch file count")

    if file_count < 1 or file_count > max_batch_files:
        raise ValueError(
            f"Batch file count must be between 1 and {max_batch_files}"
        )

    total_size = header["total_size"]
    if isinstance(total_size, bool) or not isinstance(total_size, int):
        raise ValueError("Invalid batch total size")

    if total_size < 0 or total_size > max_batch_size:
        raise ValueError(
            f"Batch exceeds maximum allowed size of {max_batch_size} bytes"
        )

    chunk_size = validate_chunk_size(header["chunk_size"])

    return batch_id, file_count, total_size, chunk_size


def _handle_streaming_batch(
    connection,
    aes_key: bytes,
    first_frame: dict,
    target_dir: Path,
    session_tag: str,
    server_nonces: DirectionalNonceCounter,
    client_nonce_validator: DirectionalNonceValidator,
    client_sig_pk: bytes,
    server_sig_sk: bytes,
    transcript: bytes,
    client_lease: ClientLease,
    client_name: str,
    max_batch_files: int = MAX_BATCH_FILES,
    max_file_size: int = MAX_FILE_SIZE,
    max_batch_size: int = MAX_BATCH_SIZE,
    min_free_disk_bytes: int = MIN_FREE_DISK_BYTES,
) -> dict:
    """
    Handle a Protocol v3 bounded-memory streaming chunked batch session.
    """

    batch_id, file_count, declared_total_size, chunk_size = (
        _parse_batch_start_header(
            first_frame,
            max_batch_files=max_batch_files,
            max_batch_size=max_batch_size,
        )
    )

    client_lease.reserve(declared_total_size, target_dir)

    aes = AESGCM(aes_key)
    max_ciphertext_chunk_size = chunk_size + GCM_TAG_SIZE

    _log(
        f"[5/5] Streaming batch v3 started (batch_id={batch_id}): "
        f"{file_count} file(s), declared {declared_total_size} bytes, "
        f"chunk_size={chunk_size}",
        session_tag
    )

    send_secure_json(
        connection,
        aes_key,
        {
            "type": FRAME_BATCH_ACK,
            "status": "READY",
            "batch_id": batch_id,
            "chunk_size": chunk_size,
        },
        nonce_counter=server_nonces,
        aad=RESPONSE_AAD
    )

    batch_results: list[dict] = []
    succeeded_count = 0
    failed_count = 0
    actual_total_bytes = 0

    expected_file_start_keys = {
        "type",
        "batch_id",
        "file_index",
        "filename",
        "file_size",
        "total_chunks",
        "chunk_size",
    }
    expected_chunk_keys = {
        "type",
        "batch_id",
        "file_index",
        "chunk_index",
        "plaintext_length",
        "ciphertext_length",
        "nonce",
    }
    expected_file_end_keys = {
        "type",
        "batch_id",
        "file_index",
        "total_chunks",
        "file_size",
        "sha256",
        "signature",
    }

    for file_index in range(file_count):
        file_start = recv_secure_json(
            connection,
            aes_key,
            nonce_validator=client_nonce_validator,
            aad=CONTROL_AAD
        )

        raw_filename = (
            file_start.get("filename")
            if isinstance(file_start.get("filename"), str)
            else None
        )

        # Validate FILE_START; on recoverable per-file rejection, reply
        # with FILE_ACK ERROR so client skips streaming this file and
        # keeps the batch connection synchronized for remaining files.
        writer: StreamingTransferWriter | None = None
        try:
            if set(file_start.keys()) != expected_file_start_keys:
                raise ValueError("FILE_START contains invalid fields")

            if file_start["type"] != FRAME_FILE_START:
                raise ValueError("Expected FILE_START frame")

            if file_start["batch_id"] != batch_id:
                raise ValueError("FILE_START batch_id mismatch")

            if (
                isinstance(file_start["file_index"], bool)
                or file_start["file_index"] != file_index
            ):
                raise ValueError("FILE_START file_index out of sequence")

            filename = sanitize_filename(file_start["filename"])

            file_size = file_start["file_size"]
            if (
                isinstance(file_size, bool)
                or not isinstance(file_size, int)
                or file_size < 0
            ):
                raise ValueError("Invalid file_size in FILE_START")

            if file_size > max_file_size:
                raise ValueError(
                    f"File exceeds maximum allowed size of {max_file_size} bytes"
                )

            if actual_total_bytes + file_size > max_batch_size:
                raise ValueError(
                    f"Batch exceeds maximum allowed size of {max_batch_size} bytes"
                )

            if actual_total_bytes + file_size > declared_total_size:
                raise ValueError(
                    "Batch payload exceeds declared total_size"
                )

            if (
                isinstance(file_start["chunk_size"], bool)
                or file_start["chunk_size"] != chunk_size
            ):
                raise ValueError("FILE_START chunk_size mismatch")

            expected_total_chunks = compute_total_chunks(
                file_size,
                chunk_size
            )

            if (
                isinstance(file_start["total_chunks"], bool)
                or file_start["total_chunks"] != expected_total_chunks
            ):
                raise ValueError("FILE_START total_chunks mismatch")

            writer = StreamingTransferWriter(
                filename=filename,
                base_dir=target_dir,
                expected_size=file_size,
                min_free_disk_bytes=min_free_disk_bytes
            )
            writer.client_name = client_name

        except Exception as start_error:
            if writer is not None:
                writer.abort()

            failed_count += 1
            safe_msg = (
                str(start_error)
                if isinstance(start_error, ValueError)
                else "Server could not prepare file storage"
            )

            _log(
                f"      [{file_index + 1}/{file_count}] FILE_START rejected: "
                f"{type(start_error).__name__}: {start_error}",
                session_tag
            )

            ack_error = {
                "type": FRAME_FILE_ACK,
                "status": "ERROR",
                "index": file_index,
                "message": safe_msg,
            }
            if raw_filename:
                ack_error["filename"] = raw_filename[:255]

            batch_results.append({
                "status": "ERROR",
                "index": file_index,
                "filename": raw_filename[:255] if raw_filename else "",
                "message": safe_msg,
            })

            send_secure_json(
                connection,
                aes_key,
                ack_error,
                nonce_counter=server_nonces,
                aad=RESPONSE_AAD
            )
            continue

        # Send FILE_ACK READY and log inside the protected try block so any
        # failure immediately aborts `writer`, removing `.tmp-*` and freeing
        # reserved disk bytes.
        try:
            send_secure_json(
                connection,
                aes_key,
                {
                    "type": FRAME_FILE_ACK,
                    "status": "READY",
                    "index": file_index,
                    "transfer_id": writer.transfer_id,
                },
                nonce_counter=server_nonces,
                aad=RESPONSE_AAD
            )

            _log(
                f"      [{file_index + 1}/{file_count}] Streaming {filename} "
                f"({file_size} bytes, {expected_total_chunks} chunk(s))",
                session_tag
            )

            # Mid-stream chunk reception, authentication, and direct disk write.
            for chunk_index in range(expected_total_chunks):
                chunk_header_bytes = recv_message(
                    connection,
                    max_size=MAX_METADATA_SIZE
                )

                chunk_header = _parse_json_object(
                    chunk_header_bytes,
                    "Invalid CHUNK header format"
                )

                if set(chunk_header.keys()) != expected_chunk_keys:
                    raise ValueError("CHUNK header contains invalid fields")

                if chunk_header["type"] != FRAME_CHUNK:
                    raise ValueError("Expected CHUNK frame")

                if chunk_header["batch_id"] != batch_id:
                    raise ValueError("CHUNK batch_id mismatch")

                if (
                    isinstance(chunk_header["file_index"], bool)
                    or chunk_header["file_index"] != file_index
                ):
                    raise ValueError("CHUNK file_index mismatch")

                if (
                    isinstance(chunk_header["chunk_index"], bool)
                    or chunk_header["chunk_index"] != chunk_index
                ):
                    raise ValueError(
                        "CHUNK out of sequence or duplicated"
                    )

                expected_plain_len = min(
                    chunk_size,
                    file_size - writer.bytes_written
                )

                plain_len = chunk_header["plaintext_length"]
                cipher_len = chunk_header["ciphertext_length"]

                if (
                    isinstance(plain_len, bool)
                    or not isinstance(plain_len, int)
                    or plain_len != expected_plain_len
                ):
                    raise ValueError("CHUNK plaintext_length mismatch")

                if (
                    isinstance(cipher_len, bool)
                    or not isinstance(cipher_len, int)
                    or cipher_len != plain_len + GCM_TAG_SIZE
                ):
                    raise ValueError("CHUNK ciphertext_length mismatch")

                nonce_hex = chunk_header["nonce"]
                if (
                    not isinstance(nonce_hex, str)
                    or len(nonce_hex) != NONCE_SIZE * 2
                ):
                    raise ValueError("Invalid CHUNK nonce encoding")

                try:
                    nonce = bytes.fromhex(nonce_hex)
                except ValueError as error:
                    raise ValueError("Invalid CHUNK nonce encoding") from error

                client_nonce_validator.validate(nonce)

                ciphertext = recv_message(
                    connection,
                    max_size=max_ciphertext_chunk_size
                )

                if len(ciphertext) != cipher_len:
                    raise ValueError("CHUNK ciphertext size mismatch")

                aad = build_chunk_aad(
                    batch_id=batch_id,
                    file_index=file_index,
                    chunk_index=chunk_index,
                    total_chunks=expected_total_chunks,
                    filename=filename,
                    file_size=file_size,
                    chunk_size=chunk_size,
                    plaintext_length=plain_len,
                )

                try:
                    plaintext = aes.decrypt(nonce, ciphertext, aad)
                except InvalidTag as error:
                    raise ValueError(
                        "Chunk authentication failed"
                    ) from error

                if len(plaintext) != plain_len:
                    raise ValueError("Decrypted chunk length mismatch")

                writer.write_chunk(plaintext)

        except Exception as stream_error:
            writer.abort()
            failed_count += 1
            safe_msg = (
                str(stream_error)
                if isinstance(stream_error, ValueError)
                else f"Transfer aborted during streaming: {type(stream_error).__name__}"
            )
            if isinstance(stream_error, OSError) and getattr(stream_error, "errno", None) == 28:
                safe_msg = "Server disk is full"

            _log(
                f"      [{file_index + 1}/{file_count}] STREAM ERROR: "
                f"{type(stream_error).__name__}: {stream_error}",
                session_tag
            )

            error_entry = {
                "type": FRAME_FILE_RESULT,
                "status": "ERROR",
                "index": file_index,
                "filename": filename,
                "message": safe_msg,
            }
            batch_results.append(error_entry)

            send_error_response(
                connection,
                aes_key,
                safe_msg,
                nonce_counter=server_nonces,
                index=file_index,
                filename=filename,
                response_type=FRAME_FILE_RESULT
            )

            # On Windows, closing a socket with unread bytes in the receive
            # buffer sends TCP RST and can discard the error frame we just
            # queued. Half-close WR and briefly drain bounded bytes.
            try:
                connection.shutdown(socket.SHUT_WR)
                drained = 0
                deadline = time.monotonic() + 0.5
                while drained < 4 * 1024 * 1024:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        break
                    connection.settimeout(remaining)
                    chunk = connection.recv(65536)
                    if not chunk:
                        break
                    drained += len(chunk)
            except OSError:
                pass

            # Close session on mid-stream framing/auth/disk failure so the
            # client stops uploading immediately while prior committed files
            # remain intact.
            return {
                "type": BATCH_SUMMARY_TYPE,
                "batch_id": batch_id,
                "status": "PARTIAL" if succeeded_count > 0 else "ERROR",
                "total_files": file_count,
                "succeeded": succeeded_count,
                "failed": file_count - succeeded_count,
                "total_bytes": actual_total_bytes,
                "results": batch_results,
            }

        # All chunks authenticated and written to staging; verify FILE_END.
        try:
            file_end = recv_secure_json(
                connection,
                aes_key,
                nonce_validator=client_nonce_validator,
                aad=CONTROL_AAD
            )

            if set(file_end.keys()) != expected_file_end_keys:
                raise ValueError("FILE_END contains invalid fields")

            if file_end["type"] != FRAME_FILE_END:
                raise ValueError("Expected FILE_END frame")

            if file_end["batch_id"] != batch_id:
                raise ValueError("FILE_END batch_id mismatch")

            if (
                isinstance(file_end["file_index"], bool)
                or file_end["file_index"] != file_index
            ):
                raise ValueError("FILE_END file_index mismatch")

            if (
                isinstance(file_end["total_chunks"], bool)
                or file_end["total_chunks"] != expected_total_chunks
            ):
                raise ValueError("FILE_END total_chunks mismatch")

            if (
                isinstance(file_end["file_size"], bool)
                or file_end["file_size"] != file_size
            ):
                raise ValueError("FILE_END file_size mismatch")

            expected_sha256 = file_end["sha256"]
            if (
                not isinstance(expected_sha256, str)
                or len(expected_sha256) != FILE_HASH_SIZE * 2
            ):
                raise ValueError("Invalid SHA-256 digest in FILE_END")

            try:
                bytes.fromhex(expected_sha256)
            except ValueError as error:
                raise ValueError(
                    "Invalid SHA-256 digest in FILE_END"
                ) from error

            signature_hex = file_end["signature"]
            if (
                not isinstance(signature_hex, str)
                or len(signature_hex) != auth.DSA.p.sig_len * 2
            ):
                raise ValueError("Invalid file signature size")

            try:
                file_signature = bytes.fromhex(signature_hex)
            except ValueError as error:
                raise ValueError(
                    "Invalid file signature encoding"
                ) from error

            stored = writer.commit(
                expected_sha256_hex=expected_sha256.lower(),
                expected_size=file_size,
                client_sig_pk=client_sig_pk,
                file_signature=file_signature
            )

            client_lease.consume(stored["size"])

            # Signed proof that this authenticated server received
            # exactly this file, in this session, as this transfer.
            receipt_signature = auth.sign_receipt(
                server_sig_sk,
                transcript,
                stored["file_digest_512"],
                receipt_status(batch_id, stored["transfer_id"])
            )

            summary_lines = [
                "=" * 60,
                f"             TRANSFER SUCCESSFUL ({session_tag})",
                "=" * 60,
                f"Batch ID: {batch_id}",
                f"Transfer ID: {stored['transfer_id']}",
                f"File saved to: {stored['output_path']}",
                f"Manifest saved to: {stored['manifest_file']}",
                f"Signature saved to: {stored['signature_file']}",
                f"File size: {stored['size']} bytes",
                f"SHA-256: {stored['sha256']}",
                "=" * 60,
            ]
            _log("\n" + "\n".join(summary_lines))

            file_result = {
                "type": FRAME_FILE_RESULT,
                "status": "SUCCESS",
                "index": file_index,
                "message": "File received and verified successfully",
                "transfer_id": stored["transfer_id"],
                "filename": stored["filename"],
                "size": stored["size"],
                "sha256": stored["sha256"],
                "stored_path": stored["payload_path"],
                "manifest_path": stored["manifest_path"],
                "signature_saved": True,
                "signature_path": stored["signature_path"],
                "receipt_signature": receipt_signature.hex(),
            }

            succeeded_count += 1
            actual_total_bytes += stored["size"]
            batch_results.append(file_result)

            send_secure_json(
                connection,
                aes_key,
                file_result,
                nonce_counter=server_nonces,
                aad=RESPONSE_AAD
            )

        except Exception as end_error:
            writer.abort()
            failed_count += 1
            safe_msg = (
                str(end_error)
                if isinstance(end_error, ValueError)
                else "Server failed to finalize file"
            )
            if isinstance(end_error, OSError) and getattr(end_error, "errno", None) == 28:
                safe_msg = "Server disk is full"

            _log(
                f"      [{file_index + 1}/{file_count}] FINALIZE ERROR: "
                f"{type(end_error).__name__}: {end_error}",
                session_tag
            )

            error_entry = {
                "type": FRAME_FILE_RESULT,
                "status": "ERROR",
                "index": file_index,
                "filename": filename,
                "message": safe_msg,
            }
            batch_results.append(error_entry)

            send_secure_json(
                connection,
                aes_key,
                error_entry,
                nonce_counter=server_nonces,
                aad=RESPONSE_AAD
            )

    batch_end = recv_secure_json(
        connection,
        aes_key,
        nonce_validator=client_nonce_validator,
        aad=CONTROL_AAD
    )

    if (
        set(batch_end.keys()) != {"type", "batch_id", "file_count"}
        or batch_end["type"] != FRAME_BATCH_END
        or batch_end["batch_id"] != batch_id
        or batch_end["file_count"] != file_count
    ):
        raise ValueError("Invalid BATCH_END frame")

    if succeeded_count == file_count:
        overall_status = "SUCCESS"
    elif succeeded_count > 0:
        overall_status = "PARTIAL"
    else:
        overall_status = "ERROR"

    summary = {
        "type": BATCH_SUMMARY_TYPE,
        "batch_id": batch_id,
        "status": overall_status,
        "total_files": file_count,
        "succeeded": succeeded_count,
        "failed": failed_count,
        "total_bytes": actual_total_bytes,
    }

    send_secure_json(
        connection,
        aes_key,
        summary,
        nonce_counter=server_nonces,
        aad=RESPONSE_AAD
    )

    _log(
        f"[+] Streaming batch complete ({overall_status}): "
        f"{succeeded_count}/{file_count} succeeded, {failed_count} failed, "
        f"{actual_total_bytes} bytes saved.",
        session_tag
    )

    return {
        **summary,
        "results": batch_results,
    }


# ---------------------------------------------------------
# Per-client session handler
# ---------------------------------------------------------

def handle_client(
    connection,
    address,
    received_dir: Path | None = None,
    socket_timeout: float = SOCKET_TIMEOUT,
    max_batch_files: int = MAX_BATCH_FILES,
    max_file_size: int = MAX_FILE_SIZE,
    max_batch_size: int = MAX_BATCH_SIZE,
    min_free_disk_bytes: int = MIN_FREE_DISK_BYTES,
    handshake_timeout: float = HANDSHAKE_TIMEOUT,
    server_auth: dict | None = None,
    client_limits: ClientLimits | None = None
) -> dict:
    """
    Process one client connection in complete isolation with its own
    ML-KEM instance, shared secret, AES-256 key, and storage transfer IDs.
    """

    target_dir = (
        RECEIVED_DIR
        if received_dir is None
        else Path(received_dir)
    )

    session_tag = generate_transfer_id()[:8]

    effective_handshake_timeout = min(socket_timeout, handshake_timeout)
    handshake_deadline = time.monotonic() + effective_handshake_timeout

    connection.settimeout(
        effective_handshake_timeout
    )

    _log(
        f"[+] Client connected: {address}",
        session_tag
    )

    kem = MLKEM(
        PARAMETER_SET
    )

    aes_key = None
    server_nonces = DirectionalNonceCounter(is_server=True)
    client_nonce_validator = DirectionalNonceValidator(expect_server=False)
    client_lease = None

    result = {
        "status": "ERROR",
        "message": "Transfer failed"
    }

    try:

        if server_auth is None:
            server_auth = load_server_auth()


        # =================================================
        # 1. RECEIVE CLIENT HELLO (NONCE + ML-KEM PUBLIC KEY)
        # =================================================

        _log(
            "[1/5] Receiving client hello (public key + nonce)...",
            session_tag
        )

        # ClientHello = nonce || count || trusted key ids || ML-KEM key
        client_hello = recv_message(
            connection,
            max_size=(
                auth.NONCE_LEN + 1
                + auth.KEY_ID_LEN * auth.MAX_TRUSTED_IDS
                + kem.ek_size
            ),
            deadline=handshake_deadline
        )

        if len(client_hello) < auth.NONCE_LEN + 1:
            raise ValueError("Invalid client hello size")

        client_nonce = client_hello[:auth.NONCE_LEN]
        id_count = client_hello[auth.NONCE_LEN]

        if not 1 <= id_count <= auth.MAX_TRUSTED_IDS:
            raise ValueError("Invalid client hello")

        ids_end = auth.NONCE_LEN + 1 + auth.KEY_ID_LEN * id_count

        if len(client_hello) != ids_end + kem.ek_size:
            raise ValueError("Invalid client hello size")

        client_key_ids = client_hello[auth.NONCE_LEN + 1:ids_end]
        public_key = client_hello[ids_end:]

        _log(
            f"      Received {len(public_key)} bytes",
            session_tag
        )

        # =================================================
        # 2. ML-KEM ENCAPSULATION + SIGNED SERVER HELLO
        # =================================================

        _log(
            "[2/5] Performing ML-KEM encapsulation + signing server hello...",
            session_tag
        )

        # Choose a server key the client trusts (matters during rotation).
        offered_ids = {
            client_key_ids[i:i + auth.KEY_ID_LEN].hex()
            for i in range(0, len(client_key_ids), auth.KEY_ID_LEN)
        }
        now = keystore.utcnow()
        usable_keys = [
            candidate for candidate in server_auth["identities"]
            if candidate.key_id in offered_ids
            and not candidate.is_expired(now)
        ]

        if not usable_keys:
            send_message(
                connection,
                auth.NO_COMMON_KEY_MSG,
                max_size=len(auth.NO_COMMON_KEY_MSG)
            )
            raise ValueError(
                "No unexpired server key is trusted by this client"
            )

        server_identity = keystore.preferred_identity(usable_keys)
        server_sig_pk = server_identity.public_key
        server_sig_sk = server_identity.secret_key

        (
            shared_secret_server,
            ciphertext
        ) = kem.encaps(
            public_key
        )

        if len(ciphertext) != kem.ct_size:
            raise ValueError(
                "Generated ML-KEM ciphertext "
                "has invalid size"
            )

        _log(
            f"      ML-KEM ciphertext: {len(ciphertext)} bytes",
            session_tag
        )

        server_nonce = auth.new_nonce()

        transcript = auth.build_transcript(
            client_nonce,
            server_nonce,
            public_key,
            ciphertext,
            server_sig_pk,
            client_key_ids
        )

        server_signature = auth.sign_server_hello(
            server_sig_sk,
            transcript
        )

        remaining = handshake_deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("Timed out during handshake")
        connection.settimeout(remaining)

        send_message(
            connection,
            (
                server_nonce
                + bytes.fromhex(server_identity.key_id)
                + ciphertext
                + server_signature
            ),
            max_size=(
                auth.NONCE_LEN + auth.KEY_ID_LEN
                + kem.ct_size + auth.DSA.p.sig_len
            )
        )

        # =================================================
        # 3. DERIVE AES KEY (ONCE PER CONNECTION/BATCH)
        # =================================================

        aes_key = derive_aes_key(
            shared_secret_server,
            transcript
        )

        _log(
            "[3/5] Session AES-256 key derived with HKDF.",
            session_tag
        )

        # =================================================
        # 4. AUTHENTICATE CLIENT (ML-DSA)
        # =================================================
        #
        # Checked BEFORE any file data is accepted.

        _log(
            "[4/5] Authenticating client...",
            session_tag
        )

        auth_blob = auth.unseal(
            aes_key,
            recv_message(
                connection,
                max_size=auth.CLIENT_AUTH_MSG_SIZE,
                deadline=handshake_deadline
            ),
            auth.aad(auth.AAD_CLIENT_AUTH, transcript)
        )

        if len(auth_blob) != auth.DSA.p.pk_len + auth.DSA.p.sig_len:
            raise ValueError("Client authentication failed")

        client_sig_pk = auth_blob[:auth.DSA.p.pk_len]
        client_auth_sig = auth_blob[auth.DSA.p.pk_len:]

        # Trusted, unexpired and not revoked?
        registry_entry, reject_reason = (
            server_auth["client_registry"].authorize(client_sig_pk)
        )

        if reject_reason is not None:
            # The reason stays in the server log only.
            _log(
                f"      Rejected client key: {reject_reason}",
                session_tag
            )
            raise ValueError("Client authentication failed")

        if not auth.verify_client_auth(
            client_sig_pk,
            transcript,
            client_auth_sig
        ):
            raise ValueError("Client authentication failed")

        _log(
            f"      Client authenticated: "
            f"{auth.fingerprint(client_sig_pk)[:16]}...",
            session_tag
        )

        if client_limits is None:
            client_limits = ClientLimits()

        # Only an authenticated identity can be limited fairly.
        client_lease = client_limits.open_session(
            auth.fingerprint(client_sig_pk)
        )

        send_secure_json(
            connection,
            aes_key,
            {"status": "AUTH_OK"},
            nonce_counter=server_nonces,
            aad=RESPONSE_AAD
        )

        # =================================================
        # 5. RECEIVE FIRST FRAME (ENCRYPTED BATCH_START)
        # =================================================

        first_frame = recv_secure_json(
            connection,
            aes_key,
            nonce_validator=client_nonce_validator,
            aad=CONTROL_AAD,
            deadline=handshake_deadline
        )

        # Handshake finished; switch to normal per-operation timeout.
        connection.settimeout(
            socket_timeout
        )

        # -------------------------------------------------
        # STREAMING CHUNKED BATCH PROTOCOL (v3 ONLY)
        # -------------------------------------------------
        if first_frame.get("type") != FRAME_BATCH_START:
            raise ValueError(
                f"Unsupported protocol; expected {FRAME_BATCH_START} "
                f"version {STREAM_PROTOCOL_VERSION}"
            )

        result = _handle_streaming_batch(
            connection=connection,
            aes_key=aes_key,
            first_frame=first_frame,
            target_dir=target_dir,
            session_tag=session_tag,
            server_nonces=server_nonces,
            client_nonce_validator=client_nonce_validator,
            client_sig_pk=client_sig_pk,
            server_sig_sk=server_sig_sk,
            transcript=transcript,
            client_lease=client_lease,
            client_name=registry_entry["name"],
            max_batch_files=max_batch_files,
            max_file_size=max_file_size,
            max_batch_size=max_batch_size,
            min_free_disk_bytes=min_free_disk_bytes,
        )

    except InvalidTag:

        # Do not expose cryptographic details.
        message = (
            "Decryption/authentication failed"
        )

        _log(
            "\n".join([
                "=" * 60,
                f"SERVER ERROR ({session_tag})",
                "=" * 60,
                message,
                "=" * 60,
            ])
        )

        send_error_response(
            connection,
            aes_key,
            message,
            nonce_counter=server_nonces
        )

        result = {
            "status": "ERROR",
            "message": message
        }

    except Exception as error:

        # Detailed diagnostic stays server-side.
        _log(
            "\n".join([
                "=" * 60,
                f"SERVER ERROR ({session_tag})",
                "=" * 60,
                f"{type(error).__name__}: {error}",
                "=" * 60,
            ])
        )

        # Send only a safe, useful message to client.
        if isinstance(
            error,
            ValueError
        ):

            safe_message = str(
                error
            )

        else:

            safe_message = (
                "Server failed to "
                "process the transfer"
            )

        send_error_response(
            connection,
            aes_key,
            safe_message,
            nonce_counter=server_nonces
        )

        result = {
            "status": "ERROR",
            "message": safe_message
        }

    finally:

        if client_lease is not None:
            client_lease.close()

        try:

            connection.shutdown(
                socket.SHUT_RDWR
            )

        except OSError:
            pass

        connection.close()

        _log(
            "[+] Client connection closed.",
            session_tag
        )

    return result


# ---------------------------------------------------------
# Server
# ---------------------------------------------------------

def _reject_busy_client(
    connection,
    address,
    max_workers: int
) -> None:
    """
    Immediately reject a connection when all worker slots are occupied
    so the client does not sit in the executor queue until timeout.
    """

    message = (
        f"Server is busy ({max_workers} active transfers); "
        "please try again later"
    )

    payload = json.dumps(
        {
            "type": FRAME_SERVER_BUSY,
            "status": "ERROR",
            "message": message,
        },
        separators=(",", ":")
    ).encode("utf-8")

    _log(f"[!] Rejecting {address}: {message}")

    try:
        connection.settimeout(0.05)
        send_message(connection, payload, max_size=MAX_RESPONSE_SIZE)
        connection.shutdown(socket.SHUT_WR)
        # Drain a small bounded amount (e.g. an already-sent client public
        # key) so Windows sends a graceful FIN instead of RST.
        drained = 0
        deadline = time.monotonic() + 0.2
        while drained < 65536:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            connection.settimeout(min(0.05, remaining))
            chunk = connection.recv(16384)
            if not chunk:
                break
            drained += len(chunk)
    except OSError:
        pass
    finally:
        try:
            connection.close()
        except OSError:
            pass


def cleanup_stale_staging_dirs(base_dir: Path) -> int:
    """
    Remove leftover `.tmp-<transfer_id>` staging directories created by
    a prior crashed server run. Only real directories (not symlinks) with
    a valid 32-hex transfer ID suffix are deleted.
    """

    base_dir = Path(base_dir)
    if not base_dir.exists():
        return 0

    dir_lock, reserved_ids = _get_storage_state(base_dir)
    removed = 0

    with dir_lock:
        for entry in list(base_dir.iterdir()):
            if not entry.name.startswith(".tmp-"):
                continue

            suffix = entry.name[len(".tmp-"):]
            try:
                validate_transfer_id(suffix)
            except ValueError:
                continue

            if suffix in reserved_ids:
                continue

            try:
                if entry.is_symlink() or not entry.is_dir():
                    continue
                shutil.rmtree(entry)
                removed += 1
            except OSError as error:
                _log(
                    f"[!] Could not remove stale staging directory "
                    f"{entry.name}: {error}"
                )

    if removed:
        _log(
            f"[+] Removed {removed} stale staging director"
            f"{'y' if removed == 1 else 'ies'}."
        )

    return removed


def start_server(
    host: str = HOST,
    port: int = PORT,
    once: bool = True,
    max_workers: int = MAX_CONCURRENT_CLIENTS,
    backlog: int = LISTEN_BACKLOG,
    stop_event: threading.Event | None = None,
    socket_timeout: float = SOCKET_TIMEOUT,
    max_batch_files: int = MAX_BATCH_FILES,
    max_file_size: int = MAX_FILE_SIZE,
    max_batch_size: int = MAX_BATCH_SIZE,
    min_free_disk_bytes: int = MIN_FREE_DISK_BYTES,
    handshake_timeout: float = HANDSHAKE_TIMEOUT,
    keys_dir: Path | None = None,
    authorized_dir: Path | None = None,
    max_sessions_per_client: int = DEFAULT_MAX_SESSIONS_PER_CLIENT,
    max_stored_bytes_per_client: int = DEFAULT_MAX_STORED_BYTES_PER_CLIENT,
    passphrase: str | None = None
):

    if (
        isinstance(max_workers, bool)
        or not isinstance(max_workers, int)
        or max_workers < 1
    ):
        raise ValueError(
            "max_workers must be a positive integer"
        )

    if (
        isinstance(backlog, bool)
        or not isinstance(backlog, int)
        or backlog < 1
    ):
        raise ValueError(
            "backlog must be a positive integer"
        )

    if (
        isinstance(socket_timeout, bool)
        or not isinstance(socket_timeout, (int, float))
        or socket_timeout <= 0
    ):
        raise ValueError(
            "socket_timeout must be a positive number"
        )

    if (
        isinstance(min_free_disk_bytes, bool)
        or not isinstance(min_free_disk_bytes, int)
        or min_free_disk_bytes < 0
    ):
        raise ValueError(
            "min_free_disk_bytes must be a non-negative integer"
        )

    if (
        isinstance(handshake_timeout, bool)
        or not isinstance(handshake_timeout, (int, float))
        or handshake_timeout <= 0
    ):
        raise ValueError(
            "handshake_timeout must be a positive number"
        )

    # Fail fast, before binding, if keys are missing.
    server_auth = load_server_auth(keys_dir, authorized_dir, passphrase)
    passphrase = None

    key_lines = []
    for identity in server_auth["identities"]:
        days_left = (identity.expires - keystore.utcnow()).days
        key_lines.append(
            f"[+] Server key {identity.key_id[:16]}... valid until "
            f"{keystore.to_iso(identity.expires)}"
        )
        if days_left <= EXPIRY_WARNING_DAYS:
            key_lines.append(
                f"[!] WARNING: this key expires in {max(days_left, 0)} "
                f"day(s). Run: python keytool.py rotate server"
            )
    key_lines += [f"[!] {note}" for note in server_auth["notes"]]
    trusted_count = len(server_auth["client_registry"].valid_entries())
    if not trusted_count:
        key_lines.append(
            "[!] No client is trusted yet. Approve one with: "
            "python keytool.py approve <identity file>"
        )

    client_limits = ClientLimits(
        max_sessions_per_client,
        max_stored_bytes_per_client
    )

    target_dir = RECEIVED_DIR

    target_dir.mkdir(
        parents=True,
        exist_ok=True
    )

    _log("\n".join([
        "=" * 60,
        "       PQC SECURE FILE TRANSFER SERVER",
        "=" * 60,
        "",
        f"[+] ML-KEM parameter set: {PARAMETER_SET}",
        f"[+] ML-DSA parameter set: {auth.DSA.p.name}",
        *key_lines,
        f"[+] Trusted client keys: {trusted_count}",
        f"[+] Listening on {host}:{port}",
        f"[+] Mode: {'single transfer' if once else f'concurrent (max_workers={max_workers})'}",
        "",
    ]))

    # -----------------------------------------------------
    # Create TCP server
    # -----------------------------------------------------

    server_socket = socket.socket(
        socket.AF_INET,
        socket.SOCK_STREAM
    )

    # Windows-specific safer behavior.
    if hasattr(
        socket,
        "SO_EXCLUSIVEADDRUSE"
    ):

        server_socket.setsockopt(
            socket.SOL_SOCKET,
            socket.SO_EXCLUSIVEADDRUSE,
            1
        )

    else:

        server_socket.setsockopt(
            socket.SOL_SOCKET,
            socket.SO_REUSEADDR,
            1
        )

    server_socket.bind(
        (
            host,
            port
        )
    )

    server_socket.listen(
        max(backlog, max_workers)
    )

    server_socket.settimeout(
        ACCEPT_TIMEOUT
    )

    # Clean up stale `.tmp-*` folders only after bind/listen succeed so a
    # duplicate server failing to bind cannot delete an active instance's
    # in-flight staging directories.
    cleanup_stale_staging_dirs(target_dir)

    executor = None
    worker_slots = None

    if not once:
        executor = ThreadPoolExecutor(
            max_workers=max_workers,
            thread_name_prefix="pqc-client"
        )
        worker_slots = threading.BoundedSemaphore(max_workers)

    def _run_client_in_slot(conn, addr):
        try:
            return handle_client(
                conn,
                addr,
                received_dir=target_dir,
                socket_timeout=socket_timeout,
                max_batch_files=max_batch_files,
                max_file_size=max_file_size,
                max_batch_size=max_batch_size,
                min_free_disk_bytes=min_free_disk_bytes,
                handshake_timeout=handshake_timeout,
                server_auth=server_auth,
                client_limits=client_limits
            )
        finally:
            worker_slots.release()

    try:

        _log("[+] Waiting for client...")

        while True:

            if stop_event is not None and stop_event.is_set():
                return None

            try:
                connection, address = (
                    server_socket.accept()
                )
            except socket.timeout:
                continue

            if once:
                return handle_client(
                    connection,
                    address,
                    received_dir=target_dir,
                    socket_timeout=socket_timeout,
                    max_batch_files=max_batch_files,
                    max_file_size=max_file_size,
                    max_batch_size=max_batch_size,
                    min_free_disk_bytes=min_free_disk_bytes,
                    handshake_timeout=handshake_timeout,
                    server_auth=server_auth,
                    client_limits=client_limits
                )

            if not worker_slots.acquire(blocking=False):
                _reject_busy_client(connection, address, max_workers)
                continue

            try:
                executor.submit(
                    _run_client_in_slot,
                    connection,
                    address
                )
            except Exception:
                worker_slots.release()
                try:
                    connection.close()
                except OSError:
                    pass
                raise

    finally:

        server_socket.close()

        if executor is not None:
            executor.shutdown(
                wait=True
            )

        _log()
        _log("[+] Server stopped.")


# ---------------------------------------------------------
# Main
# ---------------------------------------------------------

def verify_stored_transfer(
    transfer_id: str,
    base_dir: Path | None = None,
    authorized_dir: Path | None = None
) -> dict:
    """
    Re-check a stored upload offline. Raises ValueError if the file,
    manifest or signature do not agree. `signer_authorized` says
    whether the signer is on the current allow-list.
    """

    validate_transfer_id(transfer_id)
    base_dir = Path(base_dir) if base_dir else RECEIVED_DIR
    authorized_dir = (
        Path(authorized_dir) if authorized_dir else AUTHORIZED_DIR
    )
    transfer_dir = base_dir / transfer_id

    manifest = json.loads(
        (transfer_dir / "manifest.json").read_text("utf-8")
    )

    filename = sanitize_filename(manifest["filename"])
    payload = transfer_dir / "payload" / filename
    signature = (
        transfer_dir / SIGNATURES_DIR_NAME / SIGNATURE_FILENAME
    ).read_bytes()
    public_key = bytes.fromhex(manifest["client_public_key"])
    client_fp = auth.fingerprint(public_key)

    if client_fp != manifest["client_fingerprint"]:
        raise ValueError("Stored public key does not match fingerprint")

    hasher = hashlib.sha256()
    with open(payload, "rb") as stored_file:
        while block := stored_file.read(DEFAULT_CHUNK_SIZE):
            hasher.update(block)

    if hasher.hexdigest() != manifest["sha256"]:
        raise ValueError("Stored file does not match its SHA-256")

    if not auth.verify_file_digest(
        public_key,
        auth.file_digest(str(payload), filename),
        signature
    ):
        raise ValueError("Stored file signature is invalid")

    return {
        "transfer_id": transfer_id,
        "filename": filename,
        "client_fingerprint": client_fp,
        "signer_authorized": registry.TrustStore(
            authorized_dir,
            role="client"
        ).authorize(public_key)[1] is None,
    }


if __name__ == "__main__":

    if len(sys.argv) == 3 and sys.argv[1] == "--verify":

        try:
            report = verify_stored_transfer(sys.argv[2])
        except (OSError, ValueError, KeyError) as error:
            _log(f"VERIFICATION FAILED: {error}")
            sys.exit(1)

        _log(f"Signature valid for {report['filename']}")
        _log(f"Signer: {report['client_fingerprint']}")
        _log(
            f"Signer on current allow-list: "
            f"{'yes' if report['signer_authorized'] else 'NO'}"
        )
        sys.exit(0 if report["signer_authorized"] else 2)

    try:
        start_server(once=False)
    except keystore.KeystoreError as error:
        _log(f"SERVER ERROR: {error}")
        sys.exit(1)
