import hashlib
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from mldsa import ML_DSA_65

DSA = ML_DSA_65                       # change here to switch parameter set everywhere
PROTO_VERSION = b"PQC-FT/2"

CTX_SERVER_HELLO = b"pqc-file-transfer/v2/server-hello"
CTX_CLIENT_AUTH = b"pqc-file-transfer/v2/client-auth"
CTX_RECEIPT = b"pqc-file-transfer/v2/receipt"
CTX_FILE = b"pqc-file-transfer/v2/file"
CTX_MANIFEST = b"pqc-file-transfer/v2/manifest"
CTX_IDENTITY = b"pqc-file-transfer/v2/identity"      # self-signature on an identity record
CTX_ROLLOVER = b"pqc-file-transfer/v2/rollover"      # old key vouching for its successor

# AES-GCM associated-data labels for the extra encrypted messages
AAD_CLIENT_AUTH = b"PQC-FT/2 client-auth|"
AAD_FILE_SIG = b"PQC-FT/2 file-signature|"

NONCE_LEN = 32                        # handshake nonces
KEY_ID_LEN = 32                       # SHA-256 of a public key
MAX_TRUSTED_IDS = 8                   # max server key ids a client may offer
GCM_NONCE_LEN = 12
GCM_TAG_LEN = 16

# Sent (unauthenticated) by a server that has no key the client trusts.
NO_COMMON_KEY_MSG = b"PQC-FT/2 NO-COMMON-SERVER-KEY"

# Exact sizes of the sealed messages (for recv_message max_size)
CLIENT_AUTH_MSG_SIZE = GCM_NONCE_LEN + DSA.p.pk_len + DSA.p.sig_len + GCM_TAG_LEN
FILE_SIG_MSG_SIZE = GCM_NONCE_LEN + DSA.p.sig_len + GCM_TAG_LEN


# --------------------------------------------------------------------------
# small utilities
# --------------------------------------------------------------------------
def key_id(pk: bytes) -> str:
    """Identifier of a public key: hex SHA-256 (64 characters)."""
    return hashlib.sha256(pk).hexdigest()


fingerprint = key_id                  # same value, kept under the older name


def key_id_bytes(pk: bytes) -> bytes:
    return hashlib.sha256(pk).digest()


def _lp(*parts: bytes) -> bytes:
    """writes each part with a 4-byte length in front and joins them to ensure unambiguous encoding."""
    return b"".join(len(p).to_bytes(4, "big") + p for p in parts)


def new_nonce() -> bytes:#returns new random seed
    return os.urandom(NONCE_LEN)


# --------------------------------------------------------------------------
# handshake  (pure ML-DSA over the transcript)
# --------------------------------------------------------------------------
def build_transcript(client_nonce: bytes, server_nonce: bytes, kem_pk: bytes, kem_ct: bytes,
                     server_sig_pk: bytes, client_key_ids: bytes) -> bytes:
    """
    Everything both sides contributed to the key exchange, unambiguously encoded.
    `client_key_ids` is the concatenated list of server key ids the client offered,
    so tampering with that list in flight makes the two transcripts differ.
    """
    return _lp(PROTO_VERSION, client_nonce, server_nonce, kem_pk, kem_ct,
               server_sig_pk, client_key_ids)


def transcript_hash(transcript: bytes) -> bytes:
    return hashlib.sha512(transcript).digest()


def sign_server_hello(server_sk: bytes, transcript: bytes) -> bytes:#pure ML-DSA signature over the transcript itself
    return DSA.sign(server_sk, transcript, ctx=CTX_SERVER_HELLO)


def verify_server_hello(server_pk: bytes, transcript: bytes, sig: bytes) -> bool:#pure ML-DSA signature over the transcript itself
    return DSA.verify(server_pk, transcript, sig, ctx=CTX_SERVER_HELLO)


def sign_client_auth(client_sk: bytes, client_pk: bytes, transcript: bytes) -> bytes:
#The client proves it holds the key for this particular handshake, because the transcript contains the fresh nonces
    msg = _lp(transcript_hash(transcript), client_pk)
    return DSA.sign(client_sk, msg, ctx=CTX_CLIENT_AUTH)


def verify_client_auth(client_pk: bytes, transcript: bytes, sig: bytes) -> bool:
#checks only the signature, Whether the key is *trusted* is decided by the registry
    msg = _lp(transcript_hash(transcript), client_pk)
    return DSA.verify(client_pk, msg, sig, ctx=CTX_CLIENT_AUTH)


def aad(label: bytes, transcript: bytes) -> bytes:
#AES-GCM associated data bound to this handshake
    return label + transcript_hash(transcript)


def seal(key: bytes, plaintext: bytes, associated_data: bytes) -> bytes:
#encrypts with AES-256-GCM using a fresh random 12-byte nonce and returns nonce(12) || ciphertext||tag.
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
    """
    hasher = new_file_hasher(filename)
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            hasher.update(chunk)
    return hasher.digest()


def new_file_hasher(filename: str):
    """Incremental version: call .update(chunk) per chunk, then .digest()."""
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
