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
    send_message,
    recv_message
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

AES_KEY_SIZE = 32
NONCE_SIZE = 12

GCM_TAG_SIZE = 16
FILE_HASH_SIZE = 32

MAX_FILE_SIZE = 100 * 1024 * 1024  # 100 MiB
MAX_METADATA_SIZE = 4 * 1024       # 4 KiB
MAX_RESPONSE_SIZE = 64 * 1024      # 64 KiB

SOCKET_TIMEOUT = 30

RESPONSE_AAD = (
    b"PQC-Secure-File-Transfer-Server-Response"
)

# --- ML-DSA authentication ---------------------------------

KEYS_DIR = PROJECT_ROOT / "keys"

# Server keys this client trusts: one JSON file per key in
# keys/trusted_servers/ (add with 'python keytool.py trust-server',
# remove with 'python keytool.py revoke-server').
# The client trusts ONLY these keys.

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


def send_secure_json(
    sock,
    aes_key: bytes,
    data: dict
):
    """
    Encrypt and authenticate a JSON response
    using AES-GCM.
    """

    nonce = os.urandom(
        NONCE_SIZE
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
        RESPONSE_AAD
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
    aes_key: bytes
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

    try:

        plaintext = AESGCM(
            aes_key
        ).decrypt(
            nonce,
            encrypted_data,
            RESPONSE_AAD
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


# ---------------------------------------------------------
# Client
# ---------------------------------------------------------

def send_file(
    file_path: str,
    host: str = HOST,
    port: int = PORT,
    identity: str = DEFAULT_IDENTITY,
    passphrase: str = None,
    keys_dir=None,
    trusted_servers_dir=None,
    key_id: str = None
):
    """
    Send one file to the server.
    Returns a result dictionary on success.

    The client's ML-DSA key is stored encrypted: pass the
    passphrase, or leave it None to be asked in the terminal
    (or to read PQC_KEY_PASSPHRASE).
    """

    file_path = Path(
        file_path
    )

    if not file_path.exists():

        raise FileNotFoundError(
            f"File not found: {file_path}"
        )

    if not file_path.is_file():

        raise ValueError(
            f"Not a file: {file_path}"
        )

    file_size = file_path.stat().st_size

    if file_size > MAX_FILE_SIZE:

        raise ValueError(
            f"File exceeds maximum allowed size "
            f"of {MAX_FILE_SIZE} bytes"
        )

    # =====================================================
    # UNLOCK ML-DSA IDENTITY + LOAD TRUSTED SERVER KEYS
    # =====================================================
    #
    # Done before any network activity so that a locked,
    # expired or missing key fails immediately with a
    # clear message.

    keys_dir = (
        Path(keys_dir) if keys_dir else KEYS_DIR
    )

    trusted_servers_dir = (
        Path(trusted_servers_dir)
        if trusted_servers_dir
        else keys_dir / "trusted_servers"
    )

    if passphrase is None:

        passphrase = keystore.get_passphrase(
            f"Passphrase for key '{identity}': "
        )

    try:

        own_identity = keystore.load_identity(
            identity,
            passphrase,
            keys_dir=keys_dir,
            key_id=key_id
        )

    finally:

        passphrase = None

    client_sig_pk = own_identity.public_key
    client_sig_sk = own_identity.secret_key

    # Only keys that are currently valid (not expired, not
    # revoked) are offered to the server.
    offered = registry.TrustStore(
        trusted_servers_dir,
        role="server"
    ).valid_entries()[:auth.MAX_TRUSTED_IDS]

    if not offered:

        raise FileNotFoundError(
            f"No valid trusted server key in "
            f"{trusted_servers_dir}. Add one with "
            f"'python keytool.py trust-server "
            f"<server identity file>' (expired or revoked "
            f"keys are ignored)."
        )

    client_key_ids = b"".join(
        bytes.fromhex(entry["key_id"])
        for entry in offered
    )

    print("=" * 60)
    print(
        "       PQC SECURE FILE TRANSFER CLIENT"
    )
    print("=" * 60)

    print()
    print(
        f"[+] File: {file_path}"
    )

    print(
        f"[+] ML-KEM parameter set: "
        f"{PARAMETER_SET}"
    )

    print()

    # =====================================================
    # 1. GENERATE ML-KEM KEY PAIR
    # =====================================================

    print(
        "[1/9] Generating ML-KEM key pair..."
    )

    kem = MLKEM(
        PARAMETER_SET
    )

    public_key, private_key = (
        kem.keygen()
    )

    print(
        f"      Public key: "
        f"{len(public_key)} bytes"
    )

    print(
        f"      Private key: "
        f"{len(private_key)} bytes"
    )

    # =====================================================
    # CREATE SOCKET
    # =====================================================

    client_socket = socket.socket(
        socket.AF_INET,
        socket.SOCK_STREAM
    )

    client_socket.settimeout(
        SOCKET_TIMEOUT
    )

    print()

    print(
        f"[+] Connecting to "
        f"{host}:{port}..."
    )

    try:

        client_socket.connect(
            (host, port)
        )

        print(
            "[+] Connected to server."
        )

        print()

        # =================================================
        # 2. SEND ML-KEM PUBLIC KEY
        # =================================================

        print(
            "[2/9] Sending ML-KEM public key + nonce..."
        )

        if len(public_key) != kem.ek_size:

            raise ValueError(
                "Generated public key has invalid size"
            )

        client_nonce = auth.new_nonce()

        # ClientHello = nonce || count || key ids || ML-KEM key.
        # The key ids are the server keys this client trusts, so
        # the server can pick one of them while keys are rotated.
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

        print(
            "      Public key sent."
        )

        # =================================================
        # 3. RECEIVE ML-KEM CIPHERTEXT
        # =================================================

        print(
            "[3/9] Receiving server hello (ciphertext + ML-DSA signature)..."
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
                "The server has no unexpired key that this "
                "client trusts (the server's key may have "
                "been rotated or have expired). Add the "
                "server's new identity with "
                "'python keytool.py trust-server'."
            )

        if len(server_hello) != hello_size:

            raise ValueError(
                "Received server hello has invalid size"
            )

        ciphertext_start = (
            auth.NONCE_LEN + auth.KEY_ID_LEN
        )

        server_nonce = server_hello[
            :auth.NONCE_LEN
        ]

        server_key_id = server_hello[
            auth.NONCE_LEN:ciphertext_start
        ]

        ciphertext = server_hello[
            ciphertext_start:
            ciphertext_start + kem.ct_size
        ]

        server_signature = server_hello[
            ciphertext_start + kem.ct_size:
        ]

        print(
            f"      Received: "
            f"{len(ciphertext)} bytes ciphertext + "
            f"{len(server_signature)} bytes signature"
        )

        # The server only NAMES the key it used. The key itself
        # comes from this client's own trusted list, never from
        # the peer, and must be one of the ids that were offered.
        server_entry = next(
            (
                entry
                for entry in offered
                if bytes.fromhex(entry["key_id"])
                == server_key_id
            ),
            None
        )

        if server_entry is None:

            raise RuntimeError(
                "Server authentication failed: the server "
                "used a key that this client does not trust"
            )

        server_sig_pk = bytes.fromhex(
            server_entry["public_key"]
        )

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

        print(
            "      Server signature verified "
            f"({auth.DSA.p.name})."
        )

        # =================================================
        # 4. ML-KEM DECAPSULATION
        # =================================================

        print(
            "[4/9] Recovering shared secret..."
        )

        shared_secret_client = (
            kem.decaps(
                private_key,
                ciphertext
            )
        )

        print(
            f"      Shared secret: "
            f"{len(shared_secret_client)} bytes"
        )

        # =================================================
        # 5. DERIVE AES KEY
        # =================================================

        print(
            "[5/9] Deriving AES-256 key with HKDF..."
        )

        aes_key = derive_aes_key(
            shared_secret_client,
            transcript
        )

        print(
            "      AES key derived."
        )

        # =================================================
        # 6. CLIENT AUTHENTICATION (ML-DSA)
        # =================================================

        print()
        print(
            "[6/9] Authenticating client with ML-DSA..."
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
                auth.aad(
                    auth.AAD_CLIENT_AUTH,
                    transcript
                )
            ),
            max_size=auth.CLIENT_AUTH_MSG_SIZE
        )

        auth_reply = recv_secure_json(
            client_socket,
            aes_key
        )

        if auth_reply.get("status") != "AUTH_OK":

            raise RuntimeError(
                auth_reply.get(
                    "message",
                    "Client authentication was rejected"
                )
            )

        print(
            "      Client authenticated by server."
        )

        # =================================================
        # READ FILE
        # =================================================

        print()
        print(
            "[+] Reading file..."
        )

        with open(
            file_path,
            "rb"
        ) as file:

            original_data = file.read()

        if len(original_data) > MAX_FILE_SIZE:

            raise ValueError(
                "File exceeds maximum allowed size"
            )

        print(
            f"      Original size: "
            f"{len(original_data)} bytes"
        )

        # =================================================
        # SHA-256
        # =================================================

        original_digest = hashlib.sha256(
            original_data
        ).digest()

        original_hash = (
            original_digest.hex()
        )

        print(
            f"      SHA-256: "
            f"{original_hash}"
        )

        # =================================================
        # 7. SIGN FILE (HashML-DSA, SHA-512)
        # =================================================
        #
        # The filename is hashed in with the content, so a
        # signed file cannot be renamed without detection.

        print()
        print(
            "[7/9] Signing file with HashML-DSA (SHA-512)..."
        )

        file_hasher = auth.new_file_hasher(
            file_path.name
        )

        file_hasher.update(
            original_data
        )

        file_digest_512 = file_hasher.digest()

        file_signature = auth.sign_file_digest(
            client_sig_sk,
            file_digest_512
        )

        print(
            f"      Signature: "
            f"{len(file_signature)} bytes"
        )

        # =================================================
        # GENERATE NONCE
        # =================================================

        nonce = os.urandom(
            NONCE_SIZE
        )

        # =================================================
        # CREATE METADATA
        # =================================================
        #
        # IMPORTANT:
        #
        # The SHA-256 digest is no longer included
        # in plaintext metadata.
        #
        # Encrypted payload:
        #
        #   [32-byte SHA-256][original file]
        #
        # This entire payload is authenticated by
        # AES-GCM.
        #
        # =================================================

        encrypted_size = (
            FILE_HASH_SIZE
            + len(original_data)
            + GCM_TAG_SIZE
        )

        metadata = {
            "filename": file_path.name,
            "size": encrypted_size,
            "nonce": nonce.hex()
        }

        metadata_bytes = json.dumps(
            metadata,
            separators=(",", ":")
        ).encode("utf-8")

        if len(metadata_bytes) > MAX_METADATA_SIZE:

            raise ValueError(
                "Metadata exceeds maximum allowed size"
            )

        # =================================================
        # ENCRYPT FILE
        # =================================================

        print()
        print(
            "[+] Encrypting file using AES-256-GCM..."
        )

        encrypted_payload = (
            original_digest
            + original_data
        )

        aes = AESGCM(
            aes_key
        )

        encrypted_data = aes.encrypt(
            nonce,
            encrypted_payload,
            metadata_bytes
        )

        if len(encrypted_data) != encrypted_size:

            raise ValueError(
                "Unexpected encrypted data size"
            )

        print(
            f"      Nonce: "
            f"{len(nonce)} bytes"
        )

        print(
            f"      Encrypted data: "
            f"{len(encrypted_data)} bytes"
        )

        # =================================================
        # 6. SEND METADATA
        # =================================================

        print()
        print(
            "[8/9] Sending file metadata..."
        )

        send_message(
            client_socket,
            metadata_bytes,
            max_size=MAX_METADATA_SIZE
        )

        print(
            "      Metadata sent."
        )

        # =================================================
        # SEND ENCRYPTED FILE
        # =================================================

        print(
            "[+] Sending encrypted file..."
        )

        send_message(
            client_socket,
            encrypted_data,
            max_size=(
                FILE_HASH_SIZE
                + MAX_FILE_SIZE
                + GCM_TAG_SIZE
            )
        )

        print(
            "      Encrypted file sent."
        )

        send_message(
            client_socket,
            auth.seal(
                aes_key,
                file_signature,
                auth.aad(
                    auth.AAD_FILE_SIG,
                    transcript
                )
            ),
            max_size=auth.FILE_SIG_MSG_SIZE
        )

        print(
            "      File signature sent."
        )

        # =================================================
        # 7. RECEIVE SERVER RESULT
        # =================================================

        print()
        print(
            "[9/9] Waiting for server verification..."
        )

        result = recv_secure_json(
            client_socket,
            aes_key
        )

        status = result.get(
            "status"
        )

        if status != "SUCCESS":

            raise RuntimeError(
                result.get(
                    "message",
                    "Server reported an error"
                )
            )

        server_hash = result.get(
            "sha256"
        )

        if server_hash != original_hash:

            raise RuntimeError(
                "Server returned an unexpected "
                "SHA-256 digest"
            )

        # The server signs (handshake transcript, file digest,
        # status) with its ML-DSA key: proof that the
        # authenticated server received exactly this file.

        try:

            receipt_signature = bytes.fromhex(
                result.get(
                    "receipt_signature",
                    ""
                )
            )

        except (TypeError, ValueError):

            receipt_signature = b""

        if not auth.verify_receipt(
            server_sig_pk,
            transcript,
            file_digest_512,
            b"SUCCESS",
            receipt_signature
        ):

            raise RuntimeError(
                "Server receipt signature is invalid"
            )

        print()
        print("=" * 60)
        print(
            "             TRANSFER SUCCESSFUL"
        )
        print("=" * 60)

        message = result.get("message", "Transfer successful")
        print(f"Server message: {message}")	

        print(
            f"Server SHA-256: "
            f"{server_hash}"
        )

        print()
        print(
            "[OK] FILE INTEGRITY VERIFIED"
        )

        print(
            "[OK] SERVER RECEIPT SIGNATURE VERIFIED "
            f"({auth.DSA.p.name})"
        )

        print("=" * 60)

        return {
            "status": "SUCCESS",
            "filename": result.get(
                "filename",
                file_path.name
            ),
            "size": result.get(
                "size",
                len(original_data)
            ),
            "sha256": original_hash,
            "server_sha256": server_hash,
            "ml_dsa": auth.DSA.p.name,
            "server_name": server_entry["name"],
            "server_key_fingerprint": auth.fingerprint(
                server_sig_pk
            ),
            "client_key_fingerprint": auth.fingerprint(
                client_sig_pk
            ),
            "file_signature_bytes": len(file_signature),
            "receipt_verified": True
        }

    finally:

        client_socket.close()

        print()
        print(
            "[+] Client connection closed."
        )


# ---------------------------------------------------------
# Main
# ---------------------------------------------------------

if __name__ == "__main__":

    if len(sys.argv) != 2:

        print(
            "Usage:"
        )

        print(
            "python network\\client.py <file_path>"
        )

        sys.exit(1)

    try:

        send_file(
            sys.argv[1]
        )

    except Exception as error:

        print()
        print("=" * 60)
        print(
            "CLIENT ERROR"
        )
        print("=" * 60)

        print(
            f"Message: {error}"
        )

        print("=" * 60)

        sys.exit(1)
