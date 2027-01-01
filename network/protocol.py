import json
import os
import re
import struct
import sys
import time
import uuid


HEADER_SIZE = 4

# Shared cryptographic constants.
AES_KEY_SIZE = 32
NONCE_SIZE = 12
GCM_TAG_SIZE = 16
FILE_HASH_SIZE = 32

# Streaming batch protocol (v3) defaults and limits.
STREAM_PROTOCOL_VERSION = 3

DEFAULT_CHUNK_SIZE = 4 * 1024 * 1024          # 4 MiB plaintext per chunk
MIN_CHUNK_SIZE = 1 * 1024                     # 1 KiB minimum chunk
MAX_CHUNK_SIZE = 16 * 1024 * 1024             # 16 MiB maximum chunk

# Maximum single message allowed by the protocol (bounded to one encrypted chunk).
MAX_MESSAGE_SIZE = MAX_CHUNK_SIZE + GCM_TAG_SIZE

MAX_BATCH_FILES = 1000                        # Max files per batch session
MAX_FILE_SIZE = 64 * 1024 * 1024 * 1024       # 64 GiB per file (streaming)
MAX_BATCH_SIZE = 256 * 1024 * 1024 * 1024     # 256 GiB total per batch (streaming)

# Limits applied per authenticated client (ML-DSA key fingerprint).
DEFAULT_MAX_SESSIONS_PER_CLIENT = 4
DEFAULT_MAX_STORED_BYTES_PER_CLIENT = MAX_BATCH_SIZE
MIN_FREE_DISK_BYTES = 64 * 1024 * 1024        # 64 MiB free disk headroom on server
DEFAULT_SOCKET_TIMEOUT = 60                   # Seconds per socket I/O operation
DEFAULT_HANDSHAKE_TIMEOUT = 10                # Total seconds allowed for ML-KEM + BATCH_START

MAX_METADATA_SIZE = 8 * 1024                  # 8 KiB per JSON control frame
MAX_RESPONSE_SIZE = 64 * 1024                 # 64 KiB per encrypted JSON response

# Protocol frame types (v3 only).
FRAME_BATCH_START = "BATCH_START"
FRAME_BATCH_ACK = "BATCH_ACK"
FRAME_FILE_START = "FILE_START"
FRAME_FILE_ACK = "FILE_ACK"
FRAME_CHUNK = "CHUNK"
FRAME_FILE_END = "FILE_END"
FRAME_FILE_RESULT = "FILE_RESULT"
FRAME_BATCH_END = "BATCH_END"
FRAME_SERVER_BUSY = "SERVER_BUSY"
BATCH_SUMMARY_TYPE = "BATCH_SUMMARY"

CONTROL_AAD = b"PQC-Secure-File-Transfer-Control-v3"
RESPONSE_AAD = b"PQC-Secure-File-Transfer-Server-Response"

TRANSFER_ID_LENGTH = 32
_TRANSFER_ID_PATTERN = re.compile(r"^[0-9a-f]{32}$")

PAYLOAD_DIR_NAME = "payload"
SIGNATURES_DIR_NAME = "signatures"
SIGNATURE_FILENAME = "signature.sig"
MANIFEST_FILENAME = "manifest.json"


class DirectionalNonceCounter:
    """
    Generate unique 12-byte AES-GCM nonces using a random 4-byte prefix
    (MSB 0 for client->server, MSB 1 for server->client) plus a strictly
    increasing 64-bit big-endian counter.

    Provides O(1) memory overhead and disjoint nonce spaces for both
    endpoints even when both share a single session AES-256 key.
    """

    def __init__(self, is_server: bool):
        prefix = bytearray(os.urandom(4))
        if is_server:
            prefix[0] |= 0x80
        else:
            prefix[0] &= 0x7F
        self._prefix = bytes(prefix)
        self._counter = 0

    def next_nonce(self) -> bytes:
        if self._counter > 0xFFFFFFFFFFFFFFFF:
            raise OverflowError("Session nonce counter exhausted")
        nonce = self._prefix + struct.pack("!Q", self._counter)
        self._counter += 1
        return nonce


class DirectionalNonceValidator:
    """
    Validate incoming 12-byte AES-GCM nonces from one peer direction in
    O(1) memory, rejecting wrong-direction, changed-prefix, duplicated,
    or reordered nonces.
    """

    def __init__(self, expect_server: bool):
        self._expect_server = expect_server
        self._prefix: bytes | None = None
        self._last_counter: int | None = None

    def validate(self, nonce: bytes) -> None:
        if not isinstance(nonce, (bytes, bytearray)) or len(nonce) != NONCE_SIZE:
            raise ValueError("Invalid nonce size")

        nonce_bytes = bytes(nonce)
        is_server_nonce = bool(nonce_bytes[0] & 0x80)
        if is_server_nonce != self._expect_server:
            raise ValueError("Nonce direction mismatch")

        prefix = nonce_bytes[:4]
        counter = struct.unpack("!Q", nonce_bytes[4:])[0]

        if self._prefix is None:
            self._prefix = prefix
            self._last_counter = counter
            return

        if prefix != self._prefix:
            raise ValueError("Nonce prefix changed during session")

        if self._last_counter is not None and counter <= self._last_counter:
            raise ValueError("Nonce reuse or out-of-order nonce detected")

        self._last_counter = counter


def validate_chunk_size(chunk_size: int) -> int:
    """
    Validate that a streaming chunk size is within practical bounds.
    """

    if (
        isinstance(chunk_size, bool)
        or not isinstance(chunk_size, int)
        or chunk_size < MIN_CHUNK_SIZE
        or chunk_size > MAX_CHUNK_SIZE
    ):
        raise ValueError(
            f"chunk_size must be an integer between {MIN_CHUNK_SIZE} and {MAX_CHUNK_SIZE} bytes"
        )

    return chunk_size


def compute_total_chunks(file_size: int, chunk_size: int) -> int:
    """
    Compute the exact number of chunks required for a file of `file_size`
    bytes (returns 0 for empty files).
    """

    if isinstance(file_size, bool) or not isinstance(file_size, int) or file_size < 0:
        raise ValueError("file_size must be a non-negative integer")

    valid_chunk_size = validate_chunk_size(chunk_size)

    if file_size == 0:
        return 0

    return (file_size + valid_chunk_size - 1) // valid_chunk_size


def build_chunk_aad(
    batch_id: str,
    file_index: int,
    chunk_index: int,
    total_chunks: int,
    filename: str,
    file_size: int,
    chunk_size: int,
    plaintext_length: int,
) -> bytes:
    """
    Build canonical AES-GCM Associated Data binding one encrypted chunk
    to its batch, file index, chunk position, and file metadata.
    """

    payload = {
        "v": STREAM_PROTOCOL_VERSION,
        "type": FRAME_CHUNK,
        "batch_id": validate_transfer_id(batch_id),
        "file_index": file_index,
        "chunk_index": chunk_index,
        "total_chunks": total_chunks,
        "filename": filename,
        "file_size": file_size,
        "chunk_size": chunk_size,
        "plaintext_length": plaintext_length,
    }

    return json.dumps(
        payload,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")


def generate_transfer_id() -> str:
    """
    Generate a unique 32-character lowercase hex transfer ID (UUIDv4).
    """

    return uuid.uuid4().hex


def receipt_status(batch_id: str, transfer_id: str) -> bytes:
    """
    Status bytes covered by the server's signed receipt. Shared by both
    sides so the receipt is tied to one batch and one stored transfer.
    """

    return f"SUCCESS|{batch_id}|{transfer_id}".encode("utf-8")


def validate_transfer_id(transfer_id: str) -> str:
    """
    Validate that a transfer ID is exactly 32 lowercase hex characters.
    """

    if not isinstance(transfer_id, str):
        raise ValueError("Transfer ID must be a string")

    if not _TRANSFER_ID_PATTERN.fullmatch(transfer_id):
        raise ValueError("Invalid transfer ID format")

    return transfer_id


def build_transfer_relative_paths(
    transfer_id: str,
    filename: str
) -> dict:
    """
    Return the canonical POSIX-style relative storage paths inside
    `received_files/` for one transfer.

    Separating payload files, signature sidecars, and manifests prevents
    collisions even when a transferred filename matches a sidecar name
    (for example `report.txt.sig`, `signature.sig`, or `manifest.json`).
    """

    valid_id = validate_transfer_id(transfer_id)

    if not isinstance(filename, str) or not filename:
        raise ValueError("Filename must be a non-empty string")

    if any(sep in filename for sep in ("/", "\\", ":")):
        raise ValueError("Filename contains an invalid character")

    if filename in {".", ".."}:
        raise ValueError("Invalid filename")

    return {
        "transfer_dir": valid_id,
        "payload_path": f"{valid_id}/{PAYLOAD_DIR_NAME}/{filename}",
        "signature_path": (
            f"{valid_id}/{SIGNATURES_DIR_NAME}/{SIGNATURE_FILENAME}"
        ),
        "manifest_path": f"{valid_id}/{MANIFEST_FILENAME}",
    }


def send_message(sock, data: bytes, max_size: int = MAX_MESSAGE_SIZE):
    """
    Send one complete length-prefixed message over TCP.

    Format:
        [4-byte big-endian message length][message bytes]
    """

    if not isinstance(data, bytes):
        raise TypeError("data must be bytes")

    if not isinstance(max_size, int) or max_size < 0:
        raise ValueError("max_size must be a non-negative integer")

    if len(data) > max_size:
        raise ValueError(
            f"Message exceeds maximum allowed size of {max_size} bytes"
        )

    header = struct.pack("!I", len(data))

    # Send header and body separately to avoid duplicating large
    # payloads in memory during concurrent transfers.
    sock.sendall(header)

    if data:
        sock.sendall(data)


def safe_print(message: str = "") -> None:
    """
    Print text safely even when stdout uses a limited console encoding
    (such as cp1252) that cannot represent Unicode filenames directly.
    """

    if sys.stdout is None:
        return

    text = str(message)
    try:
        print(text)
    except UnicodeEncodeError:
        encoding = getattr(sys.stdout, "encoding", None) or "utf-8"
        sanitized = text.encode(encoding, errors="backslashreplace").decode(
            encoding,
            errors="replace"
        )
        print(sanitized)


def recv_exact(
    sock,
    size: int,
    deadline: float | None = None
) -> bytes:
    """
    Receive exactly `size` bytes from the socket.

    When `deadline` (a `time.monotonic()` timestamp) is given, the
    remaining time is enforced across the entire receive loop rather
    than per individual `recv()` call.
    """

    if size < 0:
        raise ValueError("size must be non-negative")

    data = bytearray()

    while len(data) < size:
        if deadline is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("Timed out waiting for peer data")
            sock.settimeout(remaining)

        chunk = sock.recv(
            size - len(data)
        )

        if not chunk:
            raise ConnectionError(
                "Connection closed unexpectedly"
            )

        data.extend(chunk)

    return bytes(data)


def recv_message(
    sock,
    max_size: int = MAX_MESSAGE_SIZE,
    deadline: float | None = None
) -> bytes:
    """
    Receive one complete length-prefixed message.

    The message length is checked BEFORE the body is
    allocated/read, preventing malicious length headers
    from causing excessive memory allocation.
    """

    if not isinstance(max_size, int) or max_size < 0:
        raise ValueError("max_size must be a non-negative integer")

    header = recv_exact(
        sock,
        HEADER_SIZE,
        deadline=deadline
    )

    length = struct.unpack(
        "!I",
        header
    )[0]

    if length > max_size:
        raise ValueError(
            f"Message exceeds maximum allowed size of {max_size} bytes"
        )

    return recv_exact(
        sock,
        length,
        deadline=deadline
    )