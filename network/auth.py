"""
network/auth.py -- ML-DSA authentication helpers for the PQC file-transfer project.

No sockets in here on purpose: client.py / server.py call these functions, so
everything stays unit-testable.

Signature policy (matches the scaling advice):
  * small, bounded messages (handshake transcript, receipts)  -> pure ML-DSA
  * files and manifests (arbitrary size, streamed)            -> HashML-DSA (SHA-512)
  * a different context string per purpose -> no cross-use / replay between roles
"""

import hashlib
import hmac
import json
import os
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from mldsa import ML_DSA_65

DSA = ML_DSA_65                       # change here to switch parameter set everywhere
PROTO_VERSION = b"PQC-FT/1"

CTX_SERVER_HELLO = b"pqc-file-transfer/v1/server-hello"
CTX_CLIENT_AUTH = b"pqc-file-transfer/v1/client-auth"
CTX_RECEIPT = b"pqc-file-transfer/v1/receipt"
CTX_FILE = b"pqc-file-transfer/v1/file"
CTX_MANIFEST = b"pqc-file-transfer/v1/manifest"

# AES-GCM associated-data labels for the extra encrypted messages
AAD_CLIENT_AUTH = b"PQC-FT/1 client-auth|"
AAD_FILE_SIG = b"PQC-FT/1 file-signature|"

NONCE_LEN = 32                        # handshake nonces
GCM_NONCE_LEN = 12
GCM_TAG_LEN = 16

# Exact sizes of the sealed messages (for recv_message max_size)
CLIENT_AUTH_MSG_SIZE = GCM_NONCE_LEN + DSA.p.pk_len + DSA.p.sig_len + GCM_TAG_LEN
FILE_SIG_MSG_SIZE = GCM_NONCE_LEN + DSA.p.sig_len + GCM_TAG_LEN


# --------------------------------------------------------------------------
# small utilities
# --------------------------------------------------------------------------
def fingerprint(pk: bytes) -> str:
    return hashlib.sha256(pk).hexdigest()


def _lp(*parts: bytes) -> bytes:
    """Length-prefix every field (4-byte big endian) -> unambiguous encoding."""
    return b"".join(len(p).to_bytes(4, "big") + p for p in parts)


def new_nonce() -> bytes:
    return os.urandom(32)


# --------------------------------------------------------------------------
# identity keys on disk
# --------------------------------------------------------------------------
def generate_identity(directory: str, name: str):
    """Creates <dir>/<name>.pk and <dir>/<name>.sk (sk is chmod 600)."""
    d = Path(directory)
    d.mkdir(parents=True, exist_ok=True)
    pk, sk = DSA.keygen()
    (d / f"{name}.pk").write_bytes(pk)
    sk_path = d / f"{name}.sk"
    sk_path.write_bytes(sk)
    try:
        os.chmod(sk_path, 0o600)
    except OSError:
        pass                                   # Windows: chmod is mostly a no-op
    return pk, sk


def load_identity(directory: str, name: str):
    d = Path(directory)
    pk = (d / f"{name}.pk").read_bytes()
    sk = (d / f"{name}.sk").read_bytes()
    if len(pk) != DSA.p.pk_len or len(sk) != DSA.p.sk_len:
        raise ValueError("identity key has wrong size for the configured ML-DSA parameter set")
    return pk, sk


def load_public_key(path: str) -> bytes:
    pk = Path(path).read_bytes()
    if len(pk) != DSA.p.pk_len:
        raise ValueError("public key has wrong size for the configured ML-DSA parameter set")
    return pk


def load_authorized_clients(directory: str) -> dict:
    """Server side allow-list: every *.pk in the directory -> {fingerprint: pk}."""
    out = {}
    d = Path(directory)
    if d.is_dir():
        for f in d.glob("*.pk"):
            pk = f.read_bytes()
            if len(pk) == DSA.p.pk_len:
                out[fingerprint(pk)] = pk
    return out


def pin_server_key(store_path: str, host: str, pk: bytes) -> bool:
    """
    Trust-on-first-use pinning (like SSH known_hosts) for when you can't
    distribute the server key out of band. Returns True if the key is new or
    matches the pinned one, False if it CHANGED (treat as an attack).
    """
    p = Path(store_path)
    known = json.loads(p.read_text()) if p.exists() else {}
    fp = fingerprint(pk)
    if host not in known:
        known[host] = fp
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(known, indent=2))
        return True
    return hmac.compare_digest(known[host], fp)


# --------------------------------------------------------------------------
# handshake  (pure ML-DSA over the transcript)
# --------------------------------------------------------------------------
def build_transcript(client_nonce: bytes, server_nonce: bytes,
                     kem_pk: bytes, kem_ct: bytes, server_sig_pk: bytes) -> bytes:
    """Everything both sides contributed to the key exchange, unambiguously encoded."""
    return _lp(PROTO_VERSION, client_nonce, server_nonce, kem_pk, kem_ct, server_sig_pk)


def transcript_hash(transcript: bytes) -> bytes:
    return hashlib.sha512(transcript).digest()


def sign_server_hello(server_sk: bytes, transcript: bytes) -> bytes:
    return DSA.sign(server_sk, transcript, ctx=CTX_SERVER_HELLO)


def verify_server_hello(pinned_server_pk: bytes, transcript: bytes, sig: bytes) -> bool:
    return DSA.verify(pinned_server_pk, transcript, sig, ctx=CTX_SERVER_HELLO)


def sign_client_auth(client_sk: bytes, client_pk: bytes, transcript: bytes) -> bytes:
    """Client proves possession of its identity key *for this exact handshake*."""
    msg = _lp(transcript_hash(transcript), client_pk)
    return DSA.sign(client_sk, msg, ctx=CTX_CLIENT_AUTH)


def verify_client_auth(authorized: dict, client_pk: bytes, transcript: bytes, sig: bytes) -> bool:
    """authorized = load_authorized_clients(...). Rejects unknown keys before verifying."""
    allowed = authorized.get(fingerprint(client_pk))
    if allowed is None or not hmac.compare_digest(allowed, client_pk):
        return False
    msg = _lp(transcript_hash(transcript), client_pk)
    return DSA.verify(client_pk, msg, sig, ctx=CTX_CLIENT_AUTH)


def aad(label: bytes, transcript: bytes) -> bytes:
    """AES-GCM associated data bound to this handshake."""
    return label + transcript_hash(transcript)


def seal(key: bytes, plaintext: bytes, associated_data: bytes) -> bytes:
    """AES-256-GCM encrypt -> nonce(12) || ciphertext||tag."""
    nonce = os.urandom(GCM_NONCE_LEN)
    return nonce + AESGCM(key).encrypt(nonce, plaintext, associated_data)


def unseal(key: bytes, blob: bytes, associated_data: bytes) -> bytes:
    if len(blob) < GCM_NONCE_LEN + GCM_TAG_LEN:
        raise ValueError("Encrypted message is too short")
    try:
        return AESGCM(key).decrypt(blob[:GCM_NONCE_LEN], blob[GCM_NONCE_LEN:], associated_data)
    except InvalidTag as error:
        raise ValueError("Message authentication failed") from error


# --------------------------------------------------------------------------
# receipts  (pure ML-DSA, tiny fixed-size message)
# --------------------------------------------------------------------------
def sign_receipt(server_sk: bytes, transcript: bytes, file_digest: bytes, status: bytes) -> bytes:
    msg = _lp(transcript_hash(transcript), file_digest, status)
    return DSA.sign(server_sk, msg, ctx=CTX_RECEIPT)


def verify_receipt(server_pk: bytes, transcript: bytes, file_digest: bytes,
                   status: bytes, sig: bytes) -> bool:
    msg = _lp(transcript_hash(transcript), file_digest, status)
    return DSA.verify(server_pk, msg, sig, ctx=CTX_RECEIPT)


# --------------------------------------------------------------------------
# files  (HashML-DSA, SHA-512, streamed)
# --------------------------------------------------------------------------
def file_digest(path: str, filename: str) -> bytes:
    """
    SHA-512 over (len(name) || name || file bytes), streamed in 1 MB chunks.
    Binding the name stops an attacker renaming a validly signed file.
    The server can compute the same digest incrementally while receiving.
    """
    name = filename.encode()
    h = hashlib.sha512()
    h.update(len(name).to_bytes(4, "big") + name)
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.digest()


def new_file_hasher(filename: str):
    """Incremental version: call .update(chunk) per received chunk, then .digest()."""
    name = filename.encode()
    h = hashlib.sha512()
    h.update(len(name).to_bytes(4, "big") + name)
    return h


def sign_file_digest(sk: bytes, digest: bytes) -> bytes:
    return DSA.hash_sign_digest(sk, digest, ctx=CTX_FILE, hash_name="SHA-512")


def verify_file_digest(pk: bytes, digest: bytes, sig: bytes) -> bool:
    return DSA.hash_verify_digest(pk, digest, sig, ctx=CTX_FILE, hash_name="SHA-512")


# --------------------------------------------------------------------------
# manifests  (sign once for many files / chunks)
# --------------------------------------------------------------------------
def build_manifest(entries) -> bytes:
    """entries: iterable of (name:str, sha512_digest:bytes[, size:int]) -> canonical bytes."""
    parts = [PROTO_VERSION]
    for e in entries:
        name, digest = e[0], e[1]
        size = e[2] if len(e) > 2 else 0
        parts += [name.encode(), digest, size.to_bytes(8, "big")]
    return _lp(*parts)


def sign_manifest(sk: bytes, manifest: bytes) -> bytes:
    return DSA.hash_sign(sk, manifest, ctx=CTX_MANIFEST, hash_name="SHA-512")


def verify_manifest(pk: bytes, manifest: bytes, sig: bytes) -> bool:
    return DSA.hash_verify(pk, manifest, sig, ctx=CTX_MANIFEST, hash_name="SHA-512")
