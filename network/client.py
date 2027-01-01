from collections.abc import Callable, Sequence
import hashlib
import json
import os
import socket
import sys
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
    DEFAULT_CHUNK_SIZE,
    DEFAULT_SOCKET_TIMEOUT,
    DirectionalNonceCounter,
    DirectionalNonceValidator,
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
    MAX_BATCH_FILES,
    MAX_BATCH_SIZE,
    MAX_FILE_SIZE,
    MAX_METADATA_SIZE,
    MAX_RESPONSE_SIZE,
    NONCE_SIZE,
    RESPONSE_AAD,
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
)

from network import auth, keystore, registry


# ---------------------------------------------------------
# Cryptography imports
# ---------------------------------------------------------

from cryptography.exceptions import InvalidTag

from cryptography.hazmat.primitives import hashes

from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# Use encoding-safe printing so Unicode filenames (e.g. Hindi on cp1252)
# never crash the client transfer loop.
_print = safe_print


# ---------------------------------------------------------
# Configuration
# ---------------------------------------------------------

HOST = "127.0.0.1"
PORT = 5000

PARAMETER_SET = "ML-KEM-768"

SOCKET_TIMEOUT = DEFAULT_SOCKET_TIMEOUT

# --- ML-DSA authentication ---------------------------------

KEYS_DIR = PROJECT_ROOT / "keys"

# Server keys this client trusts live in keys/trusted_servers/
# (add with 'python keytool.py trust-server').

# Signed server receipts, one JSON file per uploaded file.
RECEIPTS_DIR = PROJECT_ROOT / "receipts"

# The client's own key is stored encrypted in keys/<identity>/
DEFAULT_IDENTITY = "client"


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


def load_client_auth(
    identity: str = DEFAULT_IDENTITY,
    passphrase: str | None = None,
    keys_dir: str | os.PathLike | None = None,
    trusted_servers_dir: str | os.PathLike | None = None,
    key_id: str | None = None
) -> dict:
    """
    Unlock the client's ML-DSA key and load the trusted server keys.
    Called before any network activity so that a locked, expired or
    missing key fails immediately with a clear message.
    """

    keys_dir = Path(keys_dir) if keys_dir else KEYS_DIR
    trusted_servers_dir = (
        Path(trusted_servers_dir)
        if trusted_servers_dir
        else keys_dir / "trusted_servers"
    )

    if passphrase is None:
        passphrase = keystore.get_passphrase(
            f"Passphrase for key '{identity}': "
        )

    own_identity = keystore.load_identity(
        identity,
        passphrase,
        keys_dir=keys_dir,
        key_id=key_id
    )

    # Only keys that are currently valid are offered to the server.
    offered = registry.TrustStore(
        trusted_servers_dir,
        role="server"
    ).valid_entries()[:auth.MAX_TRUSTED_IDS]

    if not offered:
        raise FileNotFoundError(
            f"No valid trusted server key in {trusted_servers_dir}. "
            f"Add one with 'python keytool.py trust-server "
            f"<server identity file>' (expired or revoked keys "
            f"are ignored)."
        )

    return {
        "offered": offered,
        "public_key": own_identity.public_key,
        "secret_key": own_identity.secret_key,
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
    Encrypt and authenticate a JSON message
    using AES-GCM with a fresh unique nonce.
    """

    if nonce_counter is not None:
        nonce = nonce_counter.next_nonce()
    else:
        nonce = _generate_unique_nonce(
            used_nonces
        )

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


def _generate_unique_nonce(
    used_nonces: set[bytes] | None = None
) -> bytes:
    """
    Generate a fresh 12-byte nonce that has not been used yet in
    the current AES session.
    """

    while True:
        nonce = os.urandom(
            NONCE_SIZE
        )

        if used_nonces is None or nonce not in used_nonces:
            if used_nonces is not None:
                used_nonces.add(nonce)
            return nonce


def recv_secure_json(
    sock,
    aes_key: bytes,
    used_nonces: set[bytes] | None = None,
    nonce_validator: DirectionalNonceValidator | None = None,
    aad: bytes = RESPONSE_AAD
):
    """
    Receive, decrypt and authenticate a JSON
    response from the server.
    """

    envelope_bytes = recv_message(
        sock,
        max_size=MAX_RESPONSE_SIZE
    )

    try:

        envelope = json.loads(
            envelope_bytes.decode("utf-8")
        )

    except (
        UnicodeDecodeError,
        json.JSONDecodeError
    ) as error:

        raise ValueError(
            "Invalid server response format"
        ) from error

    if not isinstance(
        envelope,
        dict
    ):

        raise ValueError(
            "Invalid server response"
        )

    if set(envelope.keys()) != {
        "nonce",
        "ciphertext"
    }:

        raise ValueError(
            "Invalid server response structure"
        )

    try:

        nonce = bytes.fromhex(
            envelope["nonce"]
        )

        encrypted_data = bytes.fromhex(
            envelope["ciphertext"]
        )

    except (
        TypeError,
        ValueError
    ) as error:

        raise ValueError(
            "Invalid server response encoding"
        ) from error

    if len(nonce) != NONCE_SIZE:

        raise ValueError(
            "Invalid server response nonce"
        )

    if nonce_validator is not None:
        nonce_validator.validate(nonce)

    if used_nonces is not None:
        if nonce in used_nonces:
            raise ValueError(
                "Server reused a response nonce in the same session"
            )
        used_nonces.add(nonce)

    try:

        plaintext = AESGCM(
            aes_key
        ).decrypt(
            nonce,
            encrypted_data,
            aad
        )

    except InvalidTag as error:

        raise ValueError(
            "Server response authentication failed"
        ) from error

    try:

        result = json.loads(
            plaintext.decode("utf-8")
        )

    except (
        UnicodeDecodeError,
        json.JSONDecodeError
    ) as error:

        raise ValueError(
            "Invalid authenticated server response"
        ) from error

    if not isinstance(
        result,
        dict
    ):

        raise ValueError(
            "Invalid authenticated server response"
        )

    return result


def _validate_success_response(
    result: dict,
    expected_hash: str
) -> dict:
    """
    Validate a successful per-file server response for integrity and
    storage-path consistency.
    """

    server_hash = result.get("sha256")

    if server_hash != expected_hash:
        raise RuntimeError(
            "Server returned an unexpected SHA-256 digest"
        )

    try:
        transfer_id = validate_transfer_id(
            result.get("transfer_id")
        )
    except ValueError as error:
        raise RuntimeError(
            "Server returned an invalid transfer ID"
        ) from error

    saved_filename = result.get("filename")

    if (
        not isinstance(saved_filename, str)
        or not saved_filename
    ):
        raise RuntimeError(
            "Server returned an invalid filename"
        )

    try:
        expected_paths = build_transfer_relative_paths(
            transfer_id,
            saved_filename
        )
    except ValueError as error:
        raise RuntimeError(
            "Server returned an invalid storage path"
        ) from error

    stored_path = result.get("stored_path")

    if stored_path != expected_paths["payload_path"]:
        raise RuntimeError(
            "Server returned an inconsistent payload path"
        )

    manifest_path = result.get("manifest_path")

    if manifest_path != expected_paths["manifest_path"]:
        raise RuntimeError(
            "Server returned an inconsistent manifest path"
        )

    signature_saved = result.get("signature_saved", False)

    if not isinstance(signature_saved, bool):
        raise RuntimeError(
            "Server returned an invalid signature status"
        )

    signature_path = result.get("signature_path")

    if signature_saved:
        if signature_path != expected_paths["signature_path"]:
            raise RuntimeError(
                "Server returned an inconsistent signature path"
            )
    elif signature_path is not None:
        raise RuntimeError(
            "Server returned an unexpected signature path"
        )

    return {
        "transfer_id": transfer_id,
        "filename": saved_filename,
        "size": result.get("size"),
        "sha256": expected_hash,
        "server_sha256": server_hash,
        "stored_path": stored_path,
        "manifest_path": manifest_path,
        "signature_saved": signature_saved,
        "signature_path": signature_path,
        "message": result.get(
            "message",
            "File received and verified successfully"
        )
    }


def _save_receipt(record: dict) -> str | None:
    """
    Keep the server's receipt. Failure to save must not turn a
    successful upload into an error.
    """

    try:
        RECEIPTS_DIR.mkdir(parents=True, exist_ok=True)
        path = RECEIPTS_DIR / f"{record['transfer_id']}.json"

        with open(path, "x", encoding="utf-8") as receipt_file:
            json.dump(record, receipt_file, indent=2)

        return str(path)

    except OSError as error:
        _print(f"      WARNING: could not save receipt: {error}")
        return None


def verify_saved_receipt(
    receipt_path: str | os.PathLike,
    file_path: str | os.PathLike | None = None,
    trusted_servers_dir: str | os.PathLike | None = None
) -> dict:
    """
    Check a saved receipt offline against the trusted server keys, and
    optionally against the original file. Raises ValueError on failure.
    """

    with open(receipt_path, encoding="utf-8") as receipt_file:
        record = json.load(receipt_file)

    store = registry.TrustStore(
        trusted_servers_dir or KEYS_DIR / "trusted_servers",
        role="server"
    )
    digest = bytes.fromhex(record["sha512"])

    if not any(
        entry["status"] != "revoked" and auth.verify_receipt(
            bytes.fromhex(entry["public_key"]),
            bytes.fromhex(record["transcript"]),
            digest,
            receipt_status(record["batch_id"], record["transfer_id"]),
            bytes.fromhex(record["receipt_signature"])
        )
        for entry in store.entries()
    ):
        raise ValueError("Receipt signature is invalid")

    # The signed digest covers the file's name and content.
    if file_path is not None and auth.file_digest(
        str(file_path),
        record["filename"]
    ) != digest:
        raise ValueError("This file is not the one in the receipt")

    return record


def _establish_session(
    host: str,
    port: int,
    client_auth: dict,
    timeout: float = SOCKET_TIMEOUT
) -> tuple:
    """
    Connect, perform one mutually authenticated ML-KEM-768 + ML-DSA
    handshake, and derive the session AES-256 key.

    Returns (socket, aes_key, transcript, client_nonces,
    server_nonce_validator).
    """

    offered = client_auth["offered"]
    client_sig_pk = client_auth["public_key"]
    client_sig_sk = client_auth["secret_key"]

    _print(
        "[1/5] Generating ML-KEM key pair..."
    )

    kem = MLKEM(
        PARAMETER_SET
    )

    public_key, private_key = kem.keygen()

    _print(
        f"      Public key: {len(public_key)} bytes"
    )

    _print(
        f"      Private key: {len(private_key)} bytes"
    )

    client_socket = socket.socket(
        socket.AF_INET,
        socket.SOCK_STREAM
    )

    client_socket.settimeout(
        timeout
    )

    _print()
    _print(
        f"[+] Connecting to {host}:{port}..."
    )

    try:
        client_socket.connect(
            (host, port)
        )

        _print(
            "[+] Connected to server."
        )

        _print()
        _print(
            "[2/5] Sending client hello & verifying signed server hello..."
        )

        if len(public_key) != kem.ek_size:
            raise ValueError(
                "Generated public key has invalid size"
            )

        client_nonce = auth.new_nonce()

        # ClientHello = nonce || count || trusted key ids || ML-KEM key
        client_key_ids = b"".join(
            bytes.fromhex(entry["key_id"]) for entry in offered
        )
        client_hello = (
            client_nonce
            + bytes([len(offered)])
            + client_key_ids
            + public_key
        )

        send_message(
            client_socket,
            client_hello,
            max_size=len(client_hello)
        )

        hello_size = (
            auth.NONCE_LEN
            + auth.KEY_ID_LEN
            + kem.ct_size
            + auth.DSA.p.sig_len
        )

        server_hello = recv_message(
            client_socket,
            max_size=hello_size
        )

        if server_hello == auth.NO_COMMON_KEY_MSG:
            raise RuntimeError(
                "The server has no unexpired key that this client "
                "trusts. Add the server's new identity with "
                "'python keytool.py trust-server'."
            )

        if len(server_hello) != hello_size:
            # Check if the server rejected this connection immediately
            # because all worker slots were busy.
            try:
                rejection = json.loads(server_hello.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                rejection = None

            if (
                isinstance(rejection, dict)
                and rejection.get("type") == FRAME_SERVER_BUSY
            ):
                # This reply is unauthenticated, so none of its
                # text is shown to the user.
                raise RuntimeError(
                    "Server is busy; please try again later"
                )

            raise ValueError(
                "Received server hello has invalid size"
            )

        server_nonce = server_hello[:auth.NONCE_LEN]
        ciphertext_start = auth.NONCE_LEN + auth.KEY_ID_LEN
        server_key_id = server_hello[auth.NONCE_LEN:ciphertext_start]
        ciphertext = server_hello[
            ciphertext_start:ciphertext_start + kem.ct_size
        ]
        server_signature = server_hello[
            ciphertext_start + kem.ct_size:
        ]

        # The server only NAMES its key. The key itself comes from this
        # client's trusted list, never from the peer.
        server_entry = next(
            (
                entry for entry in offered
                if bytes.fromhex(entry["key_id"]) == server_key_id
            ),
            None
        )

        if server_entry is None:
            raise RuntimeError(
                "Server authentication failed: the server used a key "
                "that this client does not trust"
            )

        server_sig_pk = bytes.fromhex(server_entry["public_key"])
        client_auth["server_public_key"] = server_sig_pk
        client_auth["server_name"] = server_entry["name"]

        transcript = auth.build_transcript(
            client_nonce,
            server_nonce,
            public_key,
            ciphertext,
            server_sig_pk,
            client_key_ids
        )

        # Verify BEFORE decapsulating or using anything else.
        if not auth.verify_server_hello(
            server_sig_pk,
            transcript,
            server_signature
        ):
            raise RuntimeError(
                "Server authentication failed: "
                "invalid ML-DSA signature"
            )

        _print(
            f"      Server signature verified ({auth.DSA.p.name})."
        )

        shared_secret_client = kem.decaps(
            private_key,
            ciphertext
        )

        aes_key = derive_aes_key(
            shared_secret_client,
            transcript
        )

        _print(
            "[3/5] Session AES-256 key derived with HKDF."
        )

        _print(
            "[4/5] Authenticating client with ML-DSA..."
        )

        client_signature = auth.sign_client_auth(
            client_sig_sk,
            client_sig_pk,
            transcript
        )

        send_message(
            client_socket,
            auth.seal(
                aes_key,
                client_sig_pk + client_signature,
                auth.aad(auth.AAD_CLIENT_AUTH, transcript)
            ),
            max_size=auth.CLIENT_AUTH_MSG_SIZE
        )

        client_nonces = DirectionalNonceCounter(is_server=False)
        server_nonce_validator = DirectionalNonceValidator(
            expect_server=True
        )

        auth_reply = recv_secure_json(
            client_socket,
            aes_key,
            nonce_validator=server_nonce_validator,
            aad=RESPONSE_AAD
        )

        if auth_reply.get("status") != "AUTH_OK":
            raise RuntimeError(
                auth_reply.get(
                    "message",
                    "Client authentication was rejected"
                )
            )

        _print(
            "      Client authenticated by server."
        )

        return (
            client_socket,
            aes_key,
            transcript,
            client_nonces,
            server_nonce_validator
        )

    except Exception:
        client_socket.close()
        raise


# ---------------------------------------------------------
# Client
# ---------------------------------------------------------

def send_files(
    file_paths: Sequence[str | os.PathLike],
    host: str = HOST,
    port: int = PORT,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    max_batch_files: int = MAX_BATCH_FILES,
    max_file_size: int = MAX_FILE_SIZE,
    max_batch_size: int = MAX_BATCH_SIZE,
    timeout: float = SOCKET_TIMEOUT,
    on_file_result: Callable[[dict], None] | None = None,
    on_progress: Callable[[dict], None] | None = None,
    identity: str = DEFAULT_IDENTITY,
    passphrase: str | None = None,
    keys_dir: str | os.PathLike | None = None,
    trusted_servers_dir: str | os.PathLike | None = None,
    key_id: str | None = None
) -> dict:
    """
    Send one or more files (including multi-GB files) over a single TCP
    connection using bounded-memory streaming (protocol v3).

    ML-KEM-768 key exchange and HKDF-SHA256 AES-256 key derivation run
    once per batch session. Every file is read and encrypted in fixed-size
    chunks exactly once with AES-256-GCM, using a unique directional
    counter nonce per chunk and canonical AAD binding batch ID, file
    index, chunk index, and file metadata.
    """

    if isinstance(file_paths, (str, bytes, os.PathLike)):
        raise TypeError(
            "file_paths must be a sequence of paths, not a single string/path"
        )

    valid_chunk_size = validate_chunk_size(chunk_size)

    if (
        isinstance(max_batch_files, bool)
        or not isinstance(max_batch_files, int)
        or max_batch_files < 1
    ):
        raise ValueError("max_batch_files must be a positive integer")

    if (
        isinstance(max_file_size, bool)
        or not isinstance(max_file_size, int)
        or max_file_size < 0
    ):
        raise ValueError("max_file_size must be a non-negative integer")

    if (
        isinstance(max_batch_size, bool)
        or not isinstance(max_batch_size, int)
        or max_batch_size < 0
    ):
        raise ValueError("max_batch_size must be a non-negative integer")

    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or timeout <= 0
    ):
        raise ValueError("timeout must be a positive number")

    path_list = [Path(p) for p in file_paths]

    if not path_list:
        raise ValueError(
            "At least one file must be provided"
        )

    if len(path_list) > max_batch_files:
        raise ValueError(
            f"Batch exceeds maximum allowed count of {max_batch_files} files"
        )

    # Pre-flight validation (stat only; no file content read into RAM).
    results: list[dict | None] = [None] * len(path_list)
    ready_items: list[tuple[int, Path, int]] = []
    ready_total_bytes = 0

    for input_index, path in enumerate(path_list):
        if not path.exists():
            item = {
                "index": input_index,
                "source_path": str(path),
                "filename": path.name,
                "status": "ERROR",
                "message": f"File not found: {path}"
            }
            results[input_index] = item
            if on_file_result is not None:
                on_file_result(item)
            continue

        if not path.is_file():
            item = {
                "index": input_index,
                "source_path": str(path),
                "filename": path.name,
                "status": "ERROR",
                "message": f"Not a file: {path}"
            }
            results[input_index] = item
            if on_file_result is not None:
                on_file_result(item)
            continue

        try:
            file_size = path.stat().st_size
            with open(path, "rb"):
                pass
        except OSError as error:
            item = {
                "index": input_index,
                "source_path": str(path),
                "filename": path.name,
                "status": "ERROR",
                "message": f"Cannot open file: {error}"
            }
            results[input_index] = item
            if on_file_result is not None:
                on_file_result(item)
            continue

        if file_size > max_file_size:
            item = {
                "index": input_index,
                "source_path": str(path),
                "filename": path.name,
                "status": "ERROR",
                "message": (
                    f"File exceeds maximum allowed size "
                    f"of {max_file_size} bytes"
                )
            }
            results[input_index] = item
            if on_file_result is not None:
                on_file_result(item)
            continue

        if ready_total_bytes + file_size > max_batch_size:
            item = {
                "index": input_index,
                "source_path": str(path),
                "filename": path.name,
                "status": "ERROR",
                "message": (
                    f"Batch exceeds maximum allowed total size "
                    f"of {max_batch_size} bytes"
                )
            }
            results[input_index] = item
            if on_file_result is not None:
                on_file_result(item)
            continue

        ready_total_bytes += file_size
        ready_items.append((input_index, path, file_size))

    batch_id = generate_transfer_id()

    _print("=" * 60)
    _print(
        "   PQC SECURE FILE TRANSFER CLIENT (STREAMING BATCH v3)"
    )
    _print("=" * 60)
    _print()
    _print(
        f"[+] Batch ID: {batch_id}"
    )
    _print(
        f"[+] Files requested: {len(path_list)} "
        f"(ready to send: {len(ready_items)})"
    )
    _print(
        f"[+] Chunk size: {valid_chunk_size} bytes | "
        f"Total planned: {ready_total_bytes} bytes"
    )
    _print(
        f"[+] ML-KEM parameter set: {PARAMETER_SET}"
    )
    _print()

    if not ready_items:
        return {
            "status": "ERROR",
            "batch_id": batch_id,
            "host": host,
            "port": port,
            "total_files": len(path_list),
            "succeeded": 0,
            "failed": len(path_list),
            "total_bytes": 0,
            "results": [r for r in results if r is not None]
        }

    # Load keys before any network activity.
    client_auth = load_client_auth(
        identity, passphrase, keys_dir, trusted_servers_dir, key_id
    )
    passphrase = None
    client_sig_pk = client_auth["public_key"]
    client_sig_sk = client_auth["secret_key"]

    (
        client_socket,
        aes_key,
        transcript,
        client_nonces,
        server_nonce_validator
    ) = _establish_session(
        host,
        port,
        client_auth,
        timeout=timeout
    )
    server_sig_pk = client_auth["server_public_key"]

    aes = AESGCM(aes_key)

    try:
        batch_start = {
            "type": FRAME_BATCH_START,
            "version": STREAM_PROTOCOL_VERSION,
            "batch_id": batch_id,
            "file_count": len(ready_items),
            "total_size": ready_total_bytes,
            "chunk_size": valid_chunk_size
        }

        _print(
            f"[5/5] Starting streaming batch: {len(ready_items)} file(s), "
            f"{ready_total_bytes} bytes total..."
        )

        send_secure_json(
            client_socket,
            aes_key,
            batch_start,
            nonce_counter=client_nonces,
            aad=CONTROL_AAD
        )

        batch_ack = recv_secure_json(
            client_socket,
            aes_key,
            nonce_validator=server_nonce_validator,
            aad=RESPONSE_AAD
        )

        if (
            batch_ack.get("type") != FRAME_BATCH_ACK
            or batch_ack.get("status") != "READY"
            or batch_ack.get("batch_id") != batch_id
        ):
            raise RuntimeError(
                batch_ack.get(
                    "message",
                    "Server rejected streaming batch start"
                )
            )

        succeeded_count = 0
        failed_count = len(path_list) - len(ready_items)
        succeeded_bytes = 0
        batch_bytes_sent = 0
        max_ciphertext_chunk_size = valid_chunk_size + GCM_TAG_SIZE

        def _finalize_aborted_batch(
            start_wire_index: int,
            error_message: str,
            skip_current: bool = False
        ) -> dict:
            for rem_pos, (rem_input_index, rem_path, _rem_size) in enumerate(
                ready_items[start_wire_index:]
            ):
                if results[rem_input_index] is not None:
                    continue

                if not skip_current and rem_pos == 0:
                    item_message = error_message
                else:
                    item_message = f"Batch aborted: {error_message}"

                rem_item = {
                    "index": rem_input_index,
                    "source_path": str(rem_path),
                    "filename": rem_path.name,
                    "status": "ERROR",
                    "message": item_message
                }
                results[rem_input_index] = rem_item
                nonlocal failed_count
                failed_count += 1
                _print(
                    f"      [ERR] {rem_path.name}: {item_message}"
                )
                if on_file_result is not None:
                    on_file_result(rem_item)

            overall_status = "PARTIAL" if succeeded_count > 0 else "ERROR"

            _print()
            _print("=" * 60)
            _print(
                f"             BATCH {overall_status}"
            )
            _print("=" * 60)
            _print(
                f"Batch ID: {batch_id}"
            )
            _print(
                f"Total requested: {len(path_list)}"
            )
            _print(
                f"Succeeded: {succeeded_count}"
            )
            _print(
                f"Failed: {failed_count}"
            )
            _print(
                f"Total verified bytes: {succeeded_bytes}"
            )
            _print("=" * 60)

            return {
                "status": overall_status,
                "batch_id": batch_id,
                "host": host,
                "port": port,
                "total_files": len(path_list),
                "succeeded": succeeded_count,
                "failed": failed_count,
                "total_bytes": succeeded_bytes,
                "results": [r for r in results if r is not None]
            }

        for wire_index, (input_index, file_path, planned_size) in enumerate(
            ready_items
        ):
            try:
                total_chunks = compute_total_chunks(
                    planned_size,
                    valid_chunk_size
                )

                _print()
                _print(
                    f"--- [{wire_index + 1}/{len(ready_items)}] "
                    f"{file_path.name} ({planned_size} bytes, {total_chunks} chunk(s)) ---"
                )

                file_start = {
                    "type": FRAME_FILE_START,
                    "batch_id": batch_id,
                    "file_index": wire_index,
                    "filename": file_path.name,
                    "file_size": planned_size,
                    "total_chunks": total_chunks,
                    "chunk_size": valid_chunk_size
                }

                send_secure_json(
                    client_socket,
                    aes_key,
                    file_start,
                    nonce_counter=client_nonces,
                    aad=CONTROL_AAD
                )

                file_ack = recv_secure_json(
                    client_socket,
                    aes_key,
                    nonce_validator=server_nonce_validator,
                    aad=RESPONSE_AAD
                )

                if (
                    file_ack.get("type") != FRAME_FILE_ACK
                    or file_ack.get("index") != wire_index
                ):
                    raise RuntimeError(
                        "Server returned an invalid FILE_ACK"
                    )

                if file_ack.get("status") != "READY":
                    error_message = file_ack.get(
                        "message",
                        "Server rejected file"
                    )

                    item = {
                        "index": input_index,
                        "source_path": str(file_path),
                        "filename": file_path.name,
                        "status": "ERROR",
                        "message": error_message
                    }

                    results[input_index] = item
                    failed_count += 1
                    batch_bytes_sent += planned_size

                    _print(f"      [ERR] {error_message}")

                    if on_file_result is not None:
                        on_file_result(item)

                    if on_progress is not None:
                        on_progress({
                            "phase": "file_done",
                            "file_index": input_index,
                            "wire_index": wire_index,
                            "filename": file_path.name,
                            "file_bytes_sent": planned_size,
                            "file_size": planned_size,
                            "batch_bytes_sent": batch_bytes_sent,
                            "batch_total_bytes": ready_total_bytes,
                            "chunk_index": 0,
                            "total_chunks": total_chunks,
                        })
                    continue

                hasher = hashlib.sha256()
                # SHA-512 over (name, content) for HashML-DSA.
                signature_hasher = auth.new_file_hasher(file_path.name)
                file_bytes_sent = 0

                with open(file_path, "rb") as file:
                    for chunk_index in range(total_chunks):
                        chunk_data = file.read(valid_chunk_size)

                        expected_chunk_len = min(
                            valid_chunk_size,
                            planned_size - file_bytes_sent
                        )

                        if len(chunk_data) != expected_chunk_len:
                            raise RuntimeError(
                                f"File changed while reading: {file_path}"
                            )

                        hasher.update(chunk_data)
                        signature_hasher.update(chunk_data)

                        nonce = client_nonces.next_nonce()

                        aad = build_chunk_aad(
                            batch_id=batch_id,
                            file_index=wire_index,
                            chunk_index=chunk_index,
                            total_chunks=total_chunks,
                            filename=file_path.name,
                            file_size=planned_size,
                            chunk_size=valid_chunk_size,
                            plaintext_length=len(chunk_data)
                        )

                        ciphertext = aes.encrypt(
                            nonce,
                            chunk_data,
                            aad
                        )

                        chunk_header = {
                            "type": FRAME_CHUNK,
                            "batch_id": batch_id,
                            "file_index": wire_index,
                            "chunk_index": chunk_index,
                            "plaintext_length": len(chunk_data),
                            "ciphertext_length": len(ciphertext),
                            "nonce": nonce.hex()
                        }

                        chunk_header_bytes = json.dumps(
                            chunk_header,
                            separators=(",", ":")
                        ).encode("utf-8")

                        if len(chunk_header_bytes) > MAX_METADATA_SIZE:
                            raise ValueError(
                                "CHUNK header exceeds maximum allowed size"
                            )

                        try:
                            send_message(
                                client_socket,
                                chunk_header_bytes,
                                max_size=MAX_METADATA_SIZE
                            )

                            send_message(
                                client_socket,
                                ciphertext,
                                max_size=max_ciphertext_chunk_size
                            )
                        except (
                            BrokenPipeError,
                            ConnectionResetError,
                            ConnectionError,
                            OSError
                        ) as send_error:
                            # Server may have aborted this file mid-stream and
                            # sent an encrypted error frame before closing.
                            try:
                                server_err = recv_secure_json(
                                    client_socket,
                                    aes_key,
                                    nonce_validator=server_nonce_validator,
                                    aad=RESPONSE_AAD
                                )
                                err_msg = server_err.get("message")
                                if err_msg:
                                    raise RuntimeError(err_msg) from send_error
                            except RuntimeError:
                                raise
                            except Exception:
                                pass
                            raise RuntimeError(
                                f"Connection interrupted while sending {file_path.name}: {send_error}"
                            ) from send_error

                        file_bytes_sent += len(chunk_data)
                        batch_bytes_sent += len(chunk_data)

                        if on_progress is not None:
                            on_progress({
                                "phase": "sending",
                                "file_index": input_index,
                                "wire_index": wire_index,
                                "filename": file_path.name,
                                "file_bytes_sent": file_bytes_sent,
                                "file_size": planned_size,
                                "batch_bytes_sent": batch_bytes_sent,
                                "batch_total_bytes": ready_total_bytes,
                                "chunk_index": chunk_index + 1,
                                "total_chunks": total_chunks,
                            })

                    if file.read(1):
                        raise RuntimeError(
                            f"File grew while reading: {file_path}"
                        )

                original_hash = hasher.hexdigest()

                # One pass over the file feeds both digests, so what is
                # signed is exactly what was encrypted and sent.
                file_digest_512 = signature_hasher.digest()
                file_signature = auth.sign_file_digest(
                    client_sig_sk,
                    file_digest_512
                )

                file_end = {
                    "type": FRAME_FILE_END,
                    "batch_id": batch_id,
                    "file_index": wire_index,
                    "total_chunks": total_chunks,
                    "file_size": planned_size,
                    "sha256": original_hash,
                    "signature": file_signature.hex()
                }

                send_secure_json(
                    client_socket,
                    aes_key,
                    file_end,
                    nonce_counter=client_nonces,
                    aad=CONTROL_AAD
                )

                server_result = recv_secure_json(
                    client_socket,
                    aes_key,
                    nonce_validator=server_nonce_validator,
                    aad=RESPONSE_AAD
                )

                if (
                    server_result.get("type") != FRAME_FILE_RESULT
                    or server_result.get("index") != wire_index
                ):
                    raise RuntimeError(
                        "Server returned an invalid FILE_RESULT"
                    )

                if server_result.get("status") == "SUCCESS":
                    validated = _validate_success_response(
                        server_result,
                        original_hash
                    )

                    if validated["size"] != planned_size:
                        raise RuntimeError(
                            "Server returned an unexpected file size"
                        )

                    if not validated["signature_saved"]:
                        raise RuntimeError(
                            "Server did not save the file signature"
                        )

                    # The server's receipt proves that the authenticated
                    # server received exactly this file.
                    try:
                        receipt_signature = bytes.fromhex(
                            server_result.get("receipt_signature", "")
                        )
                    except (TypeError, ValueError):
                        receipt_signature = b""

                    if not auth.verify_receipt(
                        server_sig_pk,
                        transcript,
                        file_digest_512,
                        receipt_status(batch_id, validated["transfer_id"]),
                        receipt_signature
                    ):
                        raise RuntimeError(
                            "Server receipt signature is invalid"
                        )

                    receipt_path = _save_receipt({
                        "transfer_id": validated["transfer_id"],
                        "batch_id": batch_id,
                        "filename": file_path.name,
                        "sha512": file_digest_512.hex(),
                        "transcript": transcript.hex(),
                        "receipt_signature": receipt_signature.hex(),
                        "server_key_fingerprint": auth.fingerprint(
                            server_sig_pk
                        ),
                    })

                    item = {
                        "index": input_index,
                        "source_path": str(file_path),
                        "status": "SUCCESS",
                        **validated,
                        "ml_dsa": auth.DSA.p.name,
                        "server_name": client_auth["server_name"],
                        "server_key_fingerprint": auth.fingerprint(
                            server_sig_pk
                        ),
                        "client_key_fingerprint": auth.fingerprint(
                            client_sig_pk
                        ),
                        "file_signature_bytes": len(file_signature),
                        "receipt_verified": True,
                        "receipt_path": receipt_path
                    }

                    succeeded_count += 1
                    succeeded_bytes += planned_size

                    _print(
                        f"      [OK] Transfer ID: {validated['transfer_id']}"
                    )
                    _print(
                        f"      Stored path: {validated['stored_path']}"
                    )
                    _print(
                        f"      SHA-256: {validated['sha256']}"
                    )
                    _print(
                        f"      Server receipt signature verified "
                        f"({auth.DSA.p.name})."
                    )
                else:
                    error_message = server_result.get(
                        "message",
                        "Server reported an error"
                    )

                    item = {
                        "index": input_index,
                        "source_path": str(file_path),
                        "filename": file_path.name,
                        "status": "ERROR",
                        "message": error_message
                    }

                    failed_count += 1

                    _print(
                        f"      [ERR] {error_message}"
                    )

                results[input_index] = item

                if on_file_result is not None:
                    on_file_result(item)

                if on_progress is not None:
                    on_progress({
                        "phase": "file_done",
                        "file_index": input_index,
                        "wire_index": wire_index,
                        "filename": file_path.name,
                        "file_bytes_sent": planned_size,
                        "file_size": planned_size,
                        "batch_bytes_sent": batch_bytes_sent,
                        "batch_total_bytes": ready_total_bytes,
                        "chunk_index": total_chunks,
                        "total_chunks": total_chunks,
                    })

                if server_result.get("fatal") is True:
                    # Server ended the session after a fatal mid-stream error
                    # (e.g. disk full or chunk auth failure); preserve prior
                    # committed file results and mark remaining unsent files.
                    abort_reason = server_result.get(
                        "message",
                        "Session aborted by server"
                    )
                    return _finalize_aborted_batch(
                        wire_index + 1,
                        abort_reason,
                        skip_current=True
                    )

            except (OSError, RuntimeError, ValueError) as error:
                # Preserve all already-succeeded files in this batch when
                # a later file fails (e.g. mid-batch ENOSPC, deleted source
                # file, changed file size, or dropped connection).
                return _finalize_aborted_batch(
                    wire_index,
                    str(error),
                    skip_current=False
                )

        try:
            batch_end = {
                "type": FRAME_BATCH_END,
                "batch_id": batch_id,
                "file_count": len(ready_items)
            }

            send_secure_json(
                client_socket,
                aes_key,
                batch_end,
                nonce_counter=client_nonces,
                aad=CONTROL_AAD
            )

            summary = recv_secure_json(
                client_socket,
                aes_key,
                nonce_validator=server_nonce_validator,
                aad=RESPONSE_AAD
            )

            if (
                summary.get("type") != BATCH_SUMMARY_TYPE
                or summary.get("batch_id") != batch_id
            ):
                raise RuntimeError(
                    "Server returned an invalid batch summary"
                )

            if (
                summary.get("total_files") != len(ready_items)
                or summary.get("succeeded") != succeeded_count
                or summary.get("failed") != (len(ready_items) - succeeded_count)
            ):
                raise RuntimeError(
                    "Server batch summary does not match per-file results"
                )
        except (OSError, RuntimeError, ValueError) as error:
            _print(f"[!] Batch summary not confirmed: {error}")

        if on_progress is not None:
            on_progress({
                "phase": "batch_done",
                "file_index": len(path_list) - 1,
                "wire_index": len(ready_items) - 1,
                "filename": "",
                "file_bytes_sent": 0,
                "file_size": 0,
                "batch_bytes_sent": ready_total_bytes,
                "batch_total_bytes": ready_total_bytes,
                "chunk_index": 0,
                "total_chunks": 0,
            })

        if succeeded_count == len(path_list):
            overall_status = "SUCCESS"
        elif succeeded_count > 0:
            overall_status = "PARTIAL"
        else:
            overall_status = "ERROR"

        _print()
        _print("=" * 60)
        _print(
            f"             BATCH {overall_status}"
        )
        _print("=" * 60)
        _print(
            f"Batch ID: {batch_id}"
        )
        _print(
            f"Total requested: {len(path_list)}"
        )
        _print(
            f"Succeeded: {succeeded_count}"
        )
        _print(
            f"Failed: {failed_count}"
        )
        _print(
            f"Total verified bytes: {succeeded_bytes}"
        )
        _print("=" * 60)

        return {
            "status": overall_status,
            "batch_id": batch_id,
            "host": host,
            "port": port,
            "total_files": len(path_list),
            "succeeded": succeeded_count,
            "failed": failed_count,
            "total_bytes": succeeded_bytes,
            "results": [r for r in results if r is not None]
        }

    finally:

        client_socket.close()

        _print()
        _print(
            "[+] Client connection closed."
        )


def send_file(
    file_path: str | os.PathLike,
    host: str = HOST,
    port: int = PORT,
    identity: str = DEFAULT_IDENTITY,
    passphrase: str | None = None,
    keys_dir: str | os.PathLike | None = None,
    trusted_servers_dir: str | os.PathLike | None = None,
    key_id: str | None = None,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    timeout: float = SOCKET_TIMEOUT,
    on_progress: Callable[[dict], None] | None = None
) -> dict:
    """
    Send one file to the server using the v3 streaming session flow.

    Wraps `send_files()` while preserving the original return dictionary
    and exception behavior for single-file callers.
    """

    path = Path(file_path)

    if not path.exists():
        raise FileNotFoundError(
            f"File not found: {path}"
        )

    if not path.is_file():
        raise ValueError(
            f"Not a file: {path}"
        )

    if path.stat().st_size > MAX_FILE_SIZE:
        raise ValueError(
            f"File exceeds maximum allowed size "
            f"of {MAX_FILE_SIZE} bytes"
        )

    batch_result = send_files(
        [path],
        host=host,
        port=port,
        chunk_size=chunk_size,
        timeout=timeout,
        on_progress=on_progress,
        identity=identity,
        passphrase=passphrase,
        keys_dir=keys_dir,
        trusted_servers_dir=trusted_servers_dir,
        key_id=key_id
    )

    item = batch_result["results"][0]

    if item["status"] != "SUCCESS":
        raise RuntimeError(
            item.get("message", "Server reported an error")
        )

    return {
        "status": "SUCCESS",
        "transfer_id": item["transfer_id"],
        "filename": item["filename"],
        "size": item["size"],
        "sha256": item["sha256"],
        "server_sha256": item["server_sha256"],
        "stored_path": item["stored_path"],
        "manifest_path": item["manifest_path"],
        "signature_saved": item["signature_saved"],
        "signature_path": item["signature_path"],
        "ml_dsa": item["ml_dsa"],
        "server_name": item["server_name"],
        "server_key_fingerprint": item["server_key_fingerprint"],
        "client_key_fingerprint": item["client_key_fingerprint"],
        "file_signature_bytes": item["file_signature_bytes"],
        "receipt_verified": item["receipt_verified"],
        "receipt_path": item["receipt_path"]
    }


# ---------------------------------------------------------
# Main
# ---------------------------------------------------------

if __name__ == "__main__":

    if len(sys.argv) < 2:

        _print(
            "Usage:"
        )

        _print(
            "python network\\client.py <file_path> [file_path_2 ...]"
        )

        sys.exit(1)

    if sys.argv[1] == "--verify-receipt":

        if len(sys.argv) not in (3, 4):
            _print("Usage: client.py --verify-receipt <receipt> [file]")
            sys.exit(1)

        try:
            record = verify_saved_receipt(*sys.argv[2:])
        except (OSError, ValueError, KeyError) as error:
            _print(f"VERIFICATION FAILED: {error}")
            sys.exit(1)

        _print(f"Receipt valid for {record['filename']}")
        _print(f"Transfer ID: {record['transfer_id']}")
        sys.exit(0)

    try:

        batch = send_files(
            sys.argv[1:]
        )

        if batch["status"] != "SUCCESS":
            sys.exit(1)

    except Exception as error:

        _print()
        _print("=" * 60)
        _print(
            "CLIENT ERROR"
        )
        _print("=" * 60)

        _print(
            f"Message: {error}"
        )

        _print("=" * 60)

        sys.exit(1)
