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
)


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


# ---------------------------------------------------------
# Helper functions
# ---------------------------------------------------------

def derive_aes_key(shared_secret: bytes) -> bytes:
    """
    Convert the ML-KEM shared secret into
    a 256-bit AES key using HKDF-SHA256.
    """

    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=AES_KEY_SIZE,
        salt=None,
        info=b"PQC-Secure-File-Transfer",
    )

    return hkdf.derive(shared_secret)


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


def _establish_session(
    host: str,
    port: int,
    timeout: float = SOCKET_TIMEOUT
) -> tuple[socket.socket, bytes]:
    """
    Connect to the server and perform one ML-KEM-768 key exchange
    followed by HKDF-SHA256 derivation of the session AES-256 key.
    """

    _print(
        "[1/4] Generating ML-KEM key pair..."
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
            "[2/4] Sending ML-KEM public key & receiving ciphertext..."
        )

        if len(public_key) != kem.ek_size:
            raise ValueError(
                "Generated public key has invalid size"
            )

        send_message(
            client_socket,
            public_key,
            max_size=kem.ek_size
        )

        ciphertext = recv_message(
            client_socket,
            max_size=kem.ct_size
        )

        if len(ciphertext) != kem.ct_size:
            # Check if the server rejected this connection immediately
            # because all worker slots were busy.
            try:
                rejection = json.loads(ciphertext.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                rejection = None

            if (
                isinstance(rejection, dict)
                and rejection.get("type") == FRAME_SERVER_BUSY
            ):
                raise RuntimeError(
                    rejection.get(
                        "message",
                        "Server is busy; please try again later"
                    )
                )

            raise ValueError(
                "Received ciphertext has invalid size"
            )

        _print(
            f"      Received ciphertext: {len(ciphertext)} bytes"
        )

        shared_secret_client = kem.decaps(
            private_key,
            ciphertext
        )

        aes_key = derive_aes_key(
            shared_secret_client
        )

        _print(
            "[3/4] Session AES-256 key derived with HKDF."
        )

        return client_socket, aes_key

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
    on_progress: Callable[[dict], None] | None = None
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

    client_socket, aes_key = _establish_session(
        host,
        port,
        timeout=timeout
    )

    aes = AESGCM(aes_key)
    client_nonces = DirectionalNonceCounter(is_server=False)
    server_nonce_validator = DirectionalNonceValidator(expect_server=True)

    try:
        batch_start = {
            "type": FRAME_BATCH_START,
            "version": STREAM_PROTOCOL_VERSION,
            "batch_id": batch_id,
            "file_count": len(ready_items),
            "total_size": ready_total_bytes,
            "chunk_size": valid_chunk_size
        }

        batch_start_bytes = json.dumps(
            batch_start,
            separators=(",", ":")
        ).encode("utf-8")

        if len(batch_start_bytes) > MAX_METADATA_SIZE:
            raise ValueError(
                "BATCH_START header exceeds maximum allowed size"
            )

        _print(
            f"[4/4] Starting streaming batch: {len(ready_items)} file(s), "
            f"{ready_total_bytes} bytes total..."
        )

        send_message(
            client_socket,
            batch_start_bytes,
            max_size=MAX_METADATA_SIZE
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

                file_end = {
                    "type": FRAME_FILE_END,
                    "batch_id": batch_id,
                    "file_index": wire_index,
                    "total_chunks": total_chunks,
                    "file_size": planned_size,
                    "sha256": original_hash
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

                    item = {
                        "index": input_index,
                        "source_path": str(file_path),
                        "status": "SUCCESS",
                        **validated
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
        on_progress=on_progress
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
        "signature_path": item["signature_path"]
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
