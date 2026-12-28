"""
test_keymgmt.py -- tests for key protection, expiry, rotation, registry and revocation.

Run from the repository root:

    python test_keymgmt.py            # everything (about 1-3 minutes: it does real transfers)
    python test_keymgmt.py --quick    # skip the end-to-end transfer tests

Everything happens in temporary folders; your real keys/ and authorized_clients/ are never touched.
"""

import contextlib
import io
import json
import os
import socket
import sys
import tempfile
import threading
import time
from datetime import timedelta
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(PROJECT_ROOT))

import keytool
from network import auth, client, keystore, registry, server
from network.protocol import recv_message, send_message

PW = "correct horse battery staple"
PW2 = "another long passphrase 2"
failures = []
REAL_OUT = sys.stdout
REAL_UTCNOW = keystore.utcnow


def check(name, cond, detail=""):
    if not cond:
        failures.append(f"{name} {detail}".strip())
    return bool(cond)


def raises(name, exc, func, *args, **kwargs):
    try:
        func(*args, **kwargs)
    except exc as error:
        return error
    except Exception as error:                      # wrong exception type
        check(name, False, f"raised {type(error).__name__}: {error}")
        return None
    check(name, False, "did not raise")
    return None


class Clock:
    """Moves 'now' forward for every module, to test expiry without waiting."""

    def __init__(self):
        self.offset = timedelta(0)

    def __call__(self):
        return REAL_UTCNOW() + self.offset

    def travel(self, **kwargs):
        self.offset = timedelta(**kwargs)


CLOCK = Clock()
keystore.utcnow = CLOCK


@contextlib.contextmanager
def quiet():
    saved_out, saved_err = sys.stdout, sys.stderr
    sys.stdout = sys.stderr = io.StringIO()
    try:
        yield
    finally:
        sys.stdout, sys.stderr = saved_out, saved_err


def tmp():
    return Path(tempfile.mkdtemp(prefix="pqc-test-"))


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


# --------------------------------------------------------------------------
# 1. encrypted key container
# --------------------------------------------------------------------------
def test_container():
    root = tmp()
    keys = root / "keys"
    ident = keystore.create_identity("alice", "client", PW, keys_dir=keys)
    kfile = keys / "alice" / f"{ident.kid16}.key"
    raw = kfile.read_bytes()

    check("secret key is not stored in clear", ident.secret_key not in raw
          and ident.secret_key[:64] not in raw and ident.secret_key[64:128].hex().encode() not in raw)
    # (the first 32 bytes of the secret key, rho, are public: they are part of the public key)
    check("secret seed K appears in no file",
          ident.secret_key[32:64].hex() not in (keys / "alice" / f"{ident.kid16}.identity.json").read_text()
          and ident.secret_key[32:64] not in raw and ident.secret_key[32:64].hex().encode() not in raw)

    again = keystore.load_identity("alice", PW, keys_dir=keys)
    check("correct passphrase unlocks", again.secret_key == ident.secret_key and again.key_id == ident.key_id)
    raises("wrong passphrase", keystore.WrongPassphraseError, keystore.load_identity, "alice",
           "not the passphrase!!", keys_dir=keys)
    raises("empty passphrase", keystore.WrongPassphraseError, keystore.load_identity, "alice", "", keys_dir=keys)
    raises("short new passphrase refused", keystore.KeystoreError, keystore.create_identity,
           "bob", "client", "short", keys_dir=keys)
    check("sign/verify with the unlocked key",
          auth.DSA.verify(again.public_key, b"m", auth.DSA.sign(again.secret_key, b"m")))

    if os.name != "nt":
        check("key file mode 600", (kfile.stat().st_mode & 0o777) == 0o600)
        check("identity folder mode 700", ((keys / "alice").stat().st_mode & 0o777) == 0o700)

    def mutate(label, fn, exc):
        doc = json.loads(raw)
        fn(doc)
        kfile.write_bytes(json.dumps(doc).encode())
        raises(label, exc, keystore.load_identity, "alice", PW, keys_dir=keys)
        kfile.write_bytes(raw)

    def flip_hex(s):
        return ("1" if s[0] != "1" else "2") + s[1:]

    mutate("edited expiry in header detected", lambda d: d["header"].__setitem__("expires", "2099-01-01T00:00:00Z"),
           keystore.WrongPassphraseError)
    mutate("edited role in header detected", lambda d: d["header"].__setitem__("role", "server"),
           keystore.WrongPassphraseError)
    mutate("tampered ciphertext detected", lambda d: d.__setitem__("ciphertext", flip_hex(d["ciphertext"])),
           keystore.WrongPassphraseError)
    mutate("tampered salt detected", lambda d: d["kdf"].__setitem__("salt", flip_hex(d["kdf"]["salt"])),
           keystore.WrongPassphraseError)
    mutate("tampered nonce detected", lambda d: d.__setitem__("nonce", flip_hex(d["nonce"])),
           keystore.WrongPassphraseError)
    mutate("changed scrypt n detected", lambda d: d["kdf"].__setitem__("n", 2 ** 16),
           keystore.WrongPassphraseError)
    mutate("absurd scrypt n refused", lambda d: d["kdf"].__setitem__("n", 2 ** 30), keystore.KeystoreError)
    mutate("non power-of-two n refused", lambda d: d["kdf"].__setitem__("n", 40000), keystore.KeystoreError)
    mutate("unknown cipher refused", lambda d: d.__setitem__("cipher", "AES-128-CBC"), keystore.KeystoreError)
    mutate("missing field refused", lambda d: d.pop("nonce"), keystore.KeystoreError)
    mutate("wrong algorithm refused", lambda d: d["header"].__setitem__("algorithm", "ML-DSA-44"),
           keystore.KeystoreError)

    kfile.write_bytes(b"\x00" * 50)
    raises("garbage key file", keystore.KeystoreError, keystore.load_identity, "alice", PW, keys_dir=keys)
    kfile.write_bytes(ident.secret_key)
    err = raises("legacy raw key file", keystore.KeystoreError, keystore.load_identity, "alice", PW, keys_dir=keys)
    check("legacy message is helpful", err is not None and "legacy" in str(err).lower())
    kfile.write_bytes(raw[:100])
    raises("truncated key file", keystore.KeystoreError, keystore.load_identity, "alice", PW, keys_dir=keys)
    kfile.write_bytes(raw)

    # a key file that belongs to a different identity must not be accepted
    other = keystore.create_identity("alice2", "client", PW, keys_dir=keys)
    (keys / "alice" / f"{ident.kid16}.key").write_bytes((keys / "alice2" / f"{other.kid16}.key").read_bytes())
    raises("key file swapped from another identity", keystore.KeystoreError, keystore.load_identity,
           "alice", PW, keys_dir=keys)
    kfile.write_bytes(raw)
    check("restored key loads again", keystore.load_identity("alice", PW, keys_dir=keys).key_id == ident.key_id)

    # secret key that does not belong to the identity file (same header, other key material)
    raises("bad identity name", keystore.KeystoreError, keystore.create_identity, "../evil", "client", PW,
           keys_dir=keys)
    raises("reserved identity name", keystore.KeystoreError, keystore.create_identity, "trusted_servers",
           "client", PW, keys_dir=keys)
    raises("missing identity", keystore.KeystoreError, keystore.load_identity, "nobody", PW, keys_dir=keys)

    os.environ[keystore.ENV_PASSPHRASE] = "from the environment var"
    check("passphrase from environment", keystore.get_passphrase() == "from the environment var")
    del os.environ[keystore.ENV_PASSPHRASE]
    print("  container tests done", file=REAL_OUT)


# --------------------------------------------------------------------------
# 2. identity records
# --------------------------------------------------------------------------
def test_identity_records():
    root = tmp()
    keys = root / "keys"
    ident = keystore.create_identity("alice", "client", PW, keys_dir=keys)
    obj = ident.identity_file
    ok = lambda o, **kw: keystore.verify_identity_file(o, **kw)

    check("valid identity file verifies", ok(obj, expected_role="client")[0]["name"] == "alice")
    raises("wrong expected role", keystore.IdentityError, ok, obj, expected_role="server")

    def variant(label, fn):
        o = json.loads(json.dumps(obj))
        fn(o)
        raises(label, keystore.IdentityError, ok, o)

    variant("tampered expiry", lambda o: o["record"].__setitem__("expires", "2099-01-01T00:00:00Z"))
    variant("tampered name", lambda o: o["record"].__setitem__("name", "mallory"))
    variant("tampered role", lambda o: o["record"].__setitem__("role", "server"))
    variant("tampered public key", lambda o: o["record"].__setitem__("public_key", "00" + o["record"]["public_key"][2:]))
    variant("tampered key id", lambda o: o["record"].__setitem__("key_id", "0" * 64))
    variant("extra field", lambda o: o["record"].__setitem__("admin", True))
    variant("missing field", lambda o: o["record"].pop("supersedes"))
    variant("wrong algorithm", lambda o: o["record"].__setitem__("algorithm", "ML-DSA-44"))
    variant("bad signature", lambda o: o.__setitem__("signature", "00" * auth.DSA.p.sig_len))
    variant("short signature", lambda o: o.__setitem__("signature", "00"))
    variant("bad timestamp", lambda o: o["record"].__setitem__("created", "yesterday"))
    variant("not an identity file", lambda o: o.pop("record"))
    raises("not a dict", keystore.IdentityError, ok, ["x"])

    # signature by a different key over the same record
    other = keystore.create_identity("other", "client", PW, keys_dir=keys)
    forged = json.loads(json.dumps(obj))
    forged["signature"] = auth.DSA.sign(other.secret_key, keystore.canonical(forged["record"]),
                                        ctx=auth.CTX_IDENTITY).hex()
    raises("signature by another key", keystore.IdentityError, ok, forged)
    # signature with the wrong context string
    wrongctx = json.loads(json.dumps(obj))
    wrongctx["signature"] = auth.DSA.sign(ident.secret_key, keystore.canonical(wrongctx["record"]),
                                          ctx=auth.CTX_ROLLOVER).hex()
    raises("signature with wrong context", keystore.IdentityError, ok, wrongctx)

    CLOCK.travel(days=100)
    raises("expired identity refused", keystore.IdentityError, ok, obj)
    check("expired allowed when asked", ok(obj, allow_expired=True)[0]["name"] == "alice")
    CLOCK.travel(days=0)
    CLOCK.travel(days=-2)
    raises("identity from the future refused", keystore.IdentityError, ok, obj)
    CLOCK.travel(days=0)
    print("  identity record tests done", file=REAL_OUT)


# --------------------------------------------------------------------------
# 3. expiry of own keys
# --------------------------------------------------------------------------
def test_expiry():
    root = tmp()
    keys = root / "keys"
    c = keystore.create_identity("client", "client", PW, keys_dir=keys)           # 90 days
    s = keystore.create_identity("server", "server", PW, keys_dir=keys)           # 365 days
    check("default validity", (c.expires - c.created).days == 90 and (s.expires - s.created).days == 365)
    CLOCK.travel(days=89)
    check("client key valid on day 89", keystore.load_identity("client", PW, keys_dir=keys).key_id == c.key_id)
    CLOCK.travel(days=91)
    err = raises("client key expired on day 91", keystore.KeyExpiredError, keystore.load_identity, "client", PW,
                 keys_dir=keys)
    check("expiry message suggests rotate", err is not None and "rotate" in str(err))
    check("allow_expired works", keystore.load_identity("client", PW, keys_dir=keys, allow_expired=True).key_id == c.key_id)
    check("server key still valid on day 91", len(keystore.load_server_identities(PW, keys_dir=keys)[0]) == 1)
    CLOCK.travel(days=0)
    keystore.create_identity("client", "client", PW, keys_dir=keys, supersedes=c, make_active=False,
                             valid_days=200)
    CLOCK.travel(days=91)
    err = raises("expired active key with a spare key", keystore.KeyExpiredError, keystore.load_identity,
                 "client", PW, keys_dir=keys)
    check("message points to activate", err is not None and "activate" in str(err))
    CLOCK.travel(days=400)
    raises("all server keys expired", keystore.KeyExpiredError, keystore.load_server_identities, PW, keys_dir=keys)
    CLOCK.travel(days=0)
    raises("wrong passphrase for server keys", keystore.WrongPassphraseError, keystore.load_server_identities,
           "wrong passphrase!!", keys_dir=keys)
    raises("no server key at all", keystore.KeystoreError, keystore.load_server_identities, PW, keys_dir=root / "empty")
    raises("zero validity refused", keystore.KeystoreError, keystore.create_identity, "x", "client", PW,
           keys_dir=keys, valid_days=0)
    short = keystore.create_identity("short", "client", PW, keys_dir=keys, valid_days=1)
    check("custom validity", (short.expires - short.created).days == 1)
    print("  expiry tests done", file=REAL_OUT)


# --------------------------------------------------------------------------
# 4. registry: approval, status, revocation
# --------------------------------------------------------------------------
def test_registry():
    root = tmp()
    keys, store_dir = root / "keys", root / "authorized"
    store = registry.TrustStore(store_dir, "client")
    alice = keystore.create_identity("alice", "client", PW, keys_dir=keys)
    bob = keystore.create_identity("bob", "client", PW, keys_dir=keys)
    srv = keystore.create_identity("server", "server", PW, keys_dir=keys)

    entry, reason = store.authorize(alice.public_key)
    check("unknown key rejected", entry is None and reason == "unknown key")
    res = store.add(alice.identity_file)
    check("approve works", res.entry["status"] == "active" and not res.rollover_verified)
    entry, reason = store.authorize(alice.public_key)
    check("approved key accepted", reason is None and entry["name"] == "alice")
    check("other key still unknown", store.authorize(bob.public_key)[1] == "unknown key")
    raises("duplicate approval refused", registry.TrustError, store.add, alice.identity_file)
    raises("server identity in client registry refused", registry.TrustError, store.add, srv.identity_file)
    raises("invalid identity refused", registry.TrustError, store.add, {"record": {}})

    # expiry in the registry (valid_days caps the identity's own expiry)
    res = store.add(bob.identity_file, valid_days=5)
    check("valid_days caps expiry",
          (keystore.from_iso(res.entry["expires"]) - keystore.from_iso(res.entry["approved_at"])).days == 5)
    CLOCK.travel(days=6)
    check("capped entry expires", store.authorize(bob.public_key)[1] == "expired")
    check("uncapped entry still valid", store.authorize(alice.public_key)[1] is None)
    CLOCK.travel(days=91)
    check("entry expires with the key", store.authorize(alice.public_key)[1] == "expired")
    CLOCK.travel(days=0)

    # revocation
    check("valid before revoke", store.authorize(alice.public_key)[1] is None)
    changed = store.revoke("alice", "laptop lost")
    check("revoke by name", len(changed) == 1 and store.authorize(alice.public_key)[1] == "revoked")
    check("revoke reason stored", store.get(alice.key_id)["revoke_reason"] == "laptop lost")
    check("revoking twice changes nothing", store.revoke("alice") == [])
    raises("revoked key cannot be re-added", registry.TrustError, store.add, alice.identity_file)
    raises("revoke unknown", registry.TrustError, store.revoke, "nobody")
    raises("empty selector", registry.TrustError, store.revoke, "")
    check("revoke by key id prefix", len(store.revoke(bob.key_id[:12])) == 1)

    # entries must be self-consistent and of the right role
    carol = keystore.create_identity("carol", "client", PW, keys_dir=keys)
    store.add(carol.identity_file)
    path = store_dir / f"{carol.kid16}.json"
    good = path.read_text()
    doc = json.loads(good)
    doc["key_id"] = "0" * 64
    path.write_text(json.dumps(doc))
    check("entry with wrong key id ignored", store.authorize(carol.public_key)[1] == "unknown key")
    path.write_text("{ not json")
    check("corrupt entry ignored", store.authorize(carol.public_key)[1] == "unknown key")
    path.write_text(good)
    doc = json.loads(good)
    doc["extra"] = 1
    path.write_text(json.dumps(doc))
    check("entry with extra field ignored", store.authorize(carol.public_key)[1] == "unknown key")
    path.write_text(good)
    check("restored entry works", store.authorize(carol.public_key)[1] is None)
    check("server-role store ignores client entries",
          registry.TrustStore(store_dir, "server").authorize(carol.public_key)[1] == "unknown key")

    # ambiguous prefix
    store2 = registry.TrustStore(root / "authorized2", "client")
    for i in range(3):
        store2.add(keystore.create_identity(f"user{i}", "client", PW, keys_dir=keys).identity_file)
    raises("short selector that is not a name", registry.TrustError, store2.find, "abc")
    check("revoke by exact name", len(store2.revoke("user1")) == 1)
    check("valid_entries excludes revoked", len(store2.valid_entries()) == 2)
    print("  registry tests done", file=REAL_OUT)


# --------------------------------------------------------------------------
# 5. rotation with overlap
# --------------------------------------------------------------------------
def test_rotation():
    root = tmp()
    keys, store_dir = root / "keys", root / "authorized"
    store = registry.TrustStore(store_dir, "client")
    old = keystore.create_identity("alice", "client", PW, keys_dir=keys)
    store.add(old.identity_file)

    new = keystore.create_identity("alice", "client", PW2, keys_dir=keys, supersedes=old, make_active=False)
    check("new key is not active until chosen", keystore.list_keys("alice", keys)[0]["active"] is False
          or keystore.list_keys("alice", keys)[1]["active"] is False)
    active = [r for r in keystore.list_keys("alice", keys) if r["active"]]
    check("old key stays active", len(active) == 1 and active[0]["key_id"] == old.key_id)
    check("new record names its predecessor", new.record["supersedes"] == old.key_id)
    check("rollover verifies with old public key", keystore.verify_rollover(new.identity_file, old.public_key))
    other = keystore.create_identity("mallory", "client", PW, keys_dir=keys)
    check("rollover does not verify with another key", not keystore.verify_rollover(new.identity_file, other.public_key))

    ev = store.evaluate(new.identity_file)
    check("evaluate sees verified rollover", ev.rollover_verified and ev.old_entry["key_id"] == old.key_id)
    res = store.add(new.identity_file, overlap_days=7)
    check("approve verifies rollover", res.rollover_verified)
    old_entry = store.get(old.key_id)
    days = (keystore.from_iso(old_entry["expires"]) - keystore.utcnow()).days
    check("old key shortened to overlap period", 6 <= days <= 7, f"days={days}")
    check("both keys accepted during overlap", store.authorize(old.public_key)[1] is None
          and store.authorize(new.public_key)[1] is None)
    CLOCK.travel(days=3)
    check("both still accepted on day 3", store.authorize(old.public_key)[1] is None
          and store.authorize(new.public_key)[1] is None)
    CLOCK.travel(days=8)
    check("old key rejected after overlap", store.authorize(old.public_key)[1] == "expired")
    check("new key still accepted", store.authorize(new.public_key)[1] is None)
    CLOCK.travel(days=0)

    # activation / retirement
    raises("cannot retire the active key", keystore.KeystoreError, keystore.retire, "alice", old.key_id[:12], keys)
    check("activate new key", keystore.activate("alice", new.key_id[:12], keys) == new.key_id)
    check("active key is now the new one",
          keystore.load_identity("alice", PW2, keys_dir=keys).key_id == new.key_id)
    check("old key can still be unlocked explicitly (own passphrase)",
          keystore.load_identity("alice", PW, keys_dir=keys, key_id=old.key_id).key_id == old.key_id)
    check("retire old key", keystore.retire("alice", old.key_id[:12], keys) == old.key_id)
    check("only new key left", [r["key_id"] for r in keystore.list_keys("alice", keys)] == [new.key_id])
    raises("retired key gone", keystore.KeystoreError, keystore.load_identity, "alice", PW, keys_dir=keys,
           key_id=old.key_id)

    # overlap_days=0 ends the old key's trust immediately; a longer old expiry is only ever shortened
    store_b = registry.TrustStore(root / "authorized_b", "client")
    a1 = keystore.create_identity("bob", "client", PW, keys_dir=keys)
    store_b.add(a1.identity_file)
    a2 = keystore.create_identity("bob", "client", PW, keys_dir=keys, supersedes=a1, make_active=False)
    store_b.add(a2.identity_file, overlap_days=0)
    check("overlap 0 revokes old trust at once", store_b.authorize(a1.public_key)[1] == "expired")

    store_c = registry.TrustStore(root / "authorized_c", "client")
    b1 = keystore.create_identity("carl", "client", PW, keys_dir=keys, valid_days=2)
    store_c.add(b1.identity_file)
    b2 = keystore.create_identity("carl", "client", PW, keys_dir=keys, supersedes=b1, make_active=False)
    store_c.add(b2.identity_file, overlap_days=30)
    check("overlap never lengthens the old key's life",
          keystore.from_iso(store_c.get(b1.key_id)["expires"]) == keystore.from_iso(
              [r for r in keystore.list_keys("carl", keys) if r["key_id"] == b1.key_id][0]["expires"]))

    # key preference: a replaced key is never preferred, even if timestamps tie
    check("preferred key is the successor", keystore.preferred_identity([old, new]).key_id == new.key_id
          and keystore.preferred_identity([new, old]).key_id == new.key_id)
    unrelated = keystore.create_identity("zoe", "client", PW, keys_dir=keys)
    check("preference falls back to newest/key id for unrelated keys",
          keystore.preferred_identity([old, unrelated]).key_id in (old.key_id, unrelated.key_id))
    raises("preference of nothing", keystore.KeystoreError, keystore.preferred_identity, [])

    # forged rollover while the predecessor is trusted -> refused outright
    store_d = registry.TrustStore(root / "authorized_d", "client")
    victim = keystore.create_identity("dave", "client", PW, keys_dir=keys)
    store_d.add(victim.identity_file)
    attacker = keystore.create_identity("dave-evil", "client", PW, keys_dir=keys)
    # attacker builds a record that names the victim as predecessor, signed only by the attacker
    record = dict(attacker.record)
    record["name"] = "dave"
    record["supersedes"] = victim.key_id
    forged = {"record": record,
              "signature": auth.DSA.sign(attacker.secret_key, keystore.canonical(record),
                                         ctx=auth.CTX_IDENTITY).hex(),
              "rollover": {"old_key_id": victim.key_id,
                           "signature": auth.DSA.sign(attacker.secret_key, keystore.canonical(record),
                                                      ctx=auth.CTX_ROLLOVER).hex()}}
    err = raises("forged rollover refused", registry.TrustError, store_d.add, forged)
    check("forged rollover message", err is not None and "rollover" in str(err).lower())
    check("forged key was not added", store_d.authorize(attacker.public_key)[1] == "unknown key")

    # rollover naming a predecessor the registry does not trust -> treated as a brand-new key
    store_e = registry.TrustStore(root / "authorized_e", "client")
    r = store_e.add(new.identity_file)
    check("rollover with unknown predecessor is a plain enrollment", not r.rollover_verified and r.old_entry is None)

    # rollover whose predecessor was revoked must not auto-trust
    store_f = registry.TrustStore(root / "authorized_f", "client")
    f1 = keystore.create_identity("fred", "client", PW, keys_dir=keys)
    store_f.add(f1.identity_file)
    f2 = keystore.create_identity("fred", "client", PW, keys_dir=keys, supersedes=f1, make_active=False)
    store_f.revoke("fred")
    r = store_f.add(f2.identity_file)
    check("revoked predecessor gives no rollover trust", not r.rollover_verified)
    raises("supersedes must match name and role", keystore.KeystoreError, keystore.create_identity,
           "zed", "client", PW, keys_dir=keys, supersedes=f1)
    print("  rotation tests done", file=REAL_OUT)


# --------------------------------------------------------------------------
# 6. keytool command line
# --------------------------------------------------------------------------
def test_keytool():
    root = tmp()
    keytool.KEYS_DIR = root / "keys"
    keytool.TRUSTED_SERVERS_DIR = root / "keys" / "trusted_servers"
    keytool.AUTHORIZED_DIR = root / "authorized_clients"
    os.environ[keystore.ENV_PASSPHRASE] = PW
    run = lambda *a: keytool.main(list(a))
    try:
        with quiet():
            check("demo", run("demo") == 0)
            check("demo refuses to run twice", _exits(lambda: run("demo")))
            check("list", run("list") == 0)
            check("server refuses duplicate", _exits(lambda: run("server")))
        c0 = keystore.list_keys("client", keytool.KEYS_DIR)[0]
        with quiet():
            check("rotate", run("rotate", "client") == 0)
        rows = keystore.list_keys("client", keytool.KEYS_DIR)
        check("rotate adds a second key", len(rows) == 2)
        new = [r for r in rows if r["key_id"] != c0["key_id"]][0]
        with quiet():
            check("approve new key (rollover)", run("approve", new["identity_file"], "--yes") == 0)
            check("approve twice fails", run("approve", new["identity_file"], "--yes") == 1)
            check("trust-server rejects a client identity",
                  run("trust-server", new["identity_file"], "--yes") == 1)
            check("activate", run("activate", "client", new["key_id"][:10]) == 0)
            check("retire old", run("retire", "client", c0["key_id"][:10], "--yes") == 0)
            check("revoke-client", run("revoke-client", "client", "--reason", "test", "--yes") == 0)
            check("revoke unknown fails cleanly", run("revoke-client", "nobody", "--yes") == 1)
            check("list after changes", run("list") == 0)
        store = registry.TrustStore(keytool.AUTHORIZED_DIR, "client")
        check("revoked via CLI", store.valid_entries() == [])

        # server key rotation exactly as the instructions print it
        s0 = keystore.list_keys("server", keytool.KEYS_DIR)[0]
        with quiet():
            check("rotate server", run("rotate", "server") == 0)
        s_rows = keystore.list_keys("server", keytool.KEYS_DIR)
        check("two server keys", len(s_rows) == 2)
        s_new = [r for r in s_rows if r["key_id"] != s0["key_id"]][0]
        with quiet():
            check("trust-server new key (rollover)", run("trust-server", s_new["identity_file"], "--yes") == 0)
            check("retire refuses the active key", run("retire", "server", s0["key_id"][:10], "--yes") == 1)
            check("activate new server key", run("activate", "server", s_new["key_id"][:10]) == 0)
            check("retire old server key", run("retire", "server", s0["key_id"][:10], "--yes") == 0)
        check("one server key left", [r["key_id"] for r in keystore.list_keys("server", keytool.KEYS_DIR)]
              == [s_new["key_id"]])
    finally:
        os.environ.pop(keystore.ENV_PASSPHRASE, None)
    print("  keytool tests done", file=REAL_OUT)


def _exits(fn):
    try:
        fn()
    except SystemExit:
        return True
    return False


# --------------------------------------------------------------------------
# 7. end-to-end transfers
# --------------------------------------------------------------------------
class World:
    """A server key store, a client key store and trust in both directions."""

    def __init__(self):
        self.root = tmp()
        self.keys_s = self.root / "server_keys"
        self.keys_c = self.root / "client_keys"
        self.authorized = self.root / "authorized"
        self.trusted_servers = self.keys_c / "trusted_servers"
        self.received = self.root / "received"
        self.sample = self.root / "sample.bin"
        self.sample.write_bytes(os.urandom(20000))
        self.srv_store = registry.TrustStore(self.authorized, "client")
        self.cli_store = registry.TrustStore(self.trusted_servers, "server")
        server.RECEIVED_DIR = self.received

    def make_server(self, passphrase=PW):
        ident = keystore.create_identity("server", "server", passphrase, keys_dir=self.keys_s)
        self.cli_store.add(ident.identity_file)
        return ident

    def make_client(self, name="client", passphrase=PW):
        ident = keystore.create_identity(name, "client", passphrase, keys_dir=self.keys_c)
        self.srv_store.add(ident.identity_file)
        return ident

    def srv_kwargs(self, passphrase=PW):
        return dict(passphrase=passphrase, keys_dir=self.keys_s, authorized_dir=self.authorized)

    def cli_kwargs(self, identity="client", passphrase=PW, **extra):
        return dict(identity=identity, passphrase=passphrase, keys_dir=self.keys_c, **extra)

    def transfer(self, srv=None, cli=None, host_port=None):
        return run_transfer(self.sample, srv if srv is not None else self.srv_kwargs(),
                            cli if cli is not None else self.cli_kwargs(), host_port)


def run_transfer(path, srv_kwargs, cli_kwargs, proxy=None):
    port = free_port()
    outcome = {}

    def serve():
        try:
            outcome["server"] = server.start_server(port=port, once=True, **srv_kwargs)
        except BaseException as error:
            outcome["server_exc"] = error

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    target_port = port if proxy is None else proxy(port)
    result = None
    with quiet():
        for _ in range(60):
            if "server_exc" in outcome:
                break
            try:
                result = ("ok", client.send_file(path, port=target_port, **cli_kwargs))
                break
            except ConnectionRefusedError:
                time.sleep(0.2)
            except Exception as error:
                result = ("err", error)
                break
        thread.join(timeout=60)
    return result, outcome


def saved_files(world):
    if not world.received.is_dir():
        return []
    return sorted(p.name for p in world.received.iterdir())


def start_proxy(mutate_client_hello=None):
    """TCP proxy that can rewrite the first client message. Returns a function: server_port -> proxy_port."""
    def start(server_port):
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        proxy_port = listener.getsockname()[1]

        def pump(src, dst):
            try:
                while True:
                    data = src.recv(65536)
                    if not data:
                        break
                    dst.sendall(data)
            except OSError:
                pass
            finally:
                for s in (src, dst):
                    try:
                        s.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass

        def serve():
            c, _ = listener.accept()
            # the server may still be starting up (unlocking its keys): retry until it listens
            for _ in range(100):
                try:
                    s = socket.create_connection(("127.0.0.1", server_port))
                    break
                except ConnectionRefusedError:
                    time.sleep(0.2)
            body = recv_message(c)
            if mutate_client_hello:
                body = mutate_client_hello(body)
            send_message(s, body)
            threading.Thread(target=pump, args=(c, s), daemon=True).start()
            pump(s, c)
            listener.close()

        threading.Thread(target=serve, daemon=True).start()
        return proxy_port
    return start


def err_text(result):
    return str(result[1]) if result and result[0] == "err" else ""


def test_e2e():
    # ---- happy path -------------------------------------------------------
    w = World()
    s_id = w.make_server()
    c_id = w.make_client()
    result, outcome = w.transfer()
    check("e2e: valid transfer", result and result[0] == "ok" and result[1]["status"] == "SUCCESS", err_text(result))
    check("e2e: file and signature record saved", len(saved_files(w)) == 2)
    check("e2e: result names the keys", result and result[0] == "ok"
          and result[1]["server_key_fingerprint"] == s_id.key_id and result[1]["client_key_fingerprint"] == c_id.key_id)
    sidecar = json.loads(next(p for p in w.received.iterdir() if p.name.endswith(".sig.json")).read_text())
    check("e2e: record names the client", sidecar["client_name"] == "client"
          and sidecar["client_fingerprint"] == c_id.key_id)

    # ---- passphrases ------------------------------------------------------
    with quiet():
        raises("client: wrong passphrase", keystore.WrongPassphraseError, client.send_file, w.sample,
               **w.cli_kwargs(passphrase="wrong passphrase!!"))
    with quiet():
        raises("server: wrong passphrase", keystore.WrongPassphraseError, server.start_server, port=free_port(),
               **w.srv_kwargs(passphrase="wrong passphrase!!"))
    os.environ[keystore.ENV_PASSPHRASE] = PW
    try:
        result, _ = w.transfer(srv=dict(keys_dir=w.keys_s, authorized_dir=w.authorized),
                               cli=dict(identity="client", keys_dir=w.keys_c))
    finally:
        os.environ.pop(keystore.ENV_PASSPHRASE)
    check("e2e: passphrase from environment variable", result and result[0] == "ok", err_text(result))

    # ---- authorization ----------------------------------------------------
    w2 = World()
    w2.make_server()
    keystore.create_identity("stranger", "client", PW, keys_dir=w2.keys_c)       # valid key, never approved
    result, outcome = w2.transfer(cli=w2.cli_kwargs(identity="stranger"))
    check("e2e: unapproved client rejected", result[0] == "err" and "Client authentication failed" in err_text(result),
          err_text(result))
    check("e2e: nothing saved for rejected client", saved_files(w2) == [])

    w3 = World()
    w3.make_server()
    w3.make_client()
    w3.srv_store.revoke("client", "test")
    result, _ = w3.transfer()
    check("e2e: revoked client rejected", result[0] == "err" and "Client authentication failed" in err_text(result))
    check("e2e: revoked client saved nothing", saved_files(w3) == [])

    w4 = World()
    w4.make_server()
    w4.make_client()
    CLOCK.travel(days=100)                       # client key (90 days) expires; server key (365) does not
    with quiet():
        raises("e2e: own expired client key refused locally", keystore.KeyExpiredError, client.send_file,
               w4.sample, **w4.cli_kwargs())
    CLOCK.travel(days=0)

    w5b = World()
    w5b.make_server()
    c5b = keystore.create_identity("client", "client", PW, keys_dir=w5b.keys_c)
    w5b.srv_store.add(c5b.identity_file, valid_days=1)
    CLOCK.travel(days=2)
    # registry entry expired but the key itself is still valid -> server rejects
    result, _ = w5b.transfer()
    check("e2e: client trusted only for 1 day is rejected on day 2",
          result[0] == "err" and "Client authentication failed" in err_text(result), err_text(result))
    CLOCK.travel(days=0)

    # ---- server side trust at the client ------------------------------------------
    w6 = World()
    w6.make_server()
    w6.make_client()
    w6.cli_store.revoke("server", "test")
    with quiet():
        raises("e2e: revoked server key -> client refuses to connect", FileNotFoundError, client.send_file,
               w6.sample, **w6.cli_kwargs())

    w7 = World()
    w7.make_server()
    w7.make_client()
    keystore.create_identity("server", "server", PW, keys_dir=w7.root / "rogue_keys")
    result, _ = run_transfer(w7.sample, dict(passphrase=PW, keys_dir=w7.root / "rogue_keys",
                                             authorized_dir=w7.authorized), w7.cli_kwargs())
    check("e2e: rogue server (untrusted key) rejected by client", result[0] == "err"
          and ("no key that this client" in err_text(result).lower() or "trust" in err_text(result).lower()),
          err_text(result))
    check("e2e: nothing sent to rogue server", saved_files(w7) == [])

    # ---- the registry is live: revoke while the server keeps running -------------------------
    w8 = World()
    w8.make_server()
    w8.make_client("client")
    w8.make_client("second")
    port = free_port()
    threading.Thread(target=lambda: server.start_server(port=port, once=False, **w8.srv_kwargs()),
                     daemon=True).start()

    def send(identity):
        with quiet():
            for _ in range(60):
                try:
                    return ("ok", client.send_file(w8.sample, port=port, **w8.cli_kwargs(identity=identity)))
                except ConnectionRefusedError:
                    time.sleep(0.2)
                except Exception as error:
                    return ("err", error)
        return ("err", RuntimeError("no server"))

    r1 = send("client")
    check("live: first transfer works", r1[0] == "ok", err_text(r1))
    w8.srv_store.revoke("client", "lost laptop")
    r2 = send("client")
    check("live: revocation applies without restarting the server",
          r2[0] == "err" and "Client authentication failed" in err_text(r2), err_text(r2))
    r3 = send("second")
    check("live: server keeps serving other clients after a rejection", r3[0] == "ok", err_text(r3))

    # ---- handshake tampering ----------------------------------------------------
    w9 = World()
    old_srv = w9.make_server()
    w9.make_client()
    # rotate the server key; the client trusts both keys; an attacker strips the newest key id from the hello
    new_srv = keystore.create_identity("server", "server", PW, keys_dir=w9.keys_s, supersedes=old_srv,
                                       make_active=False)
    w9.cli_store.add(new_srv.identity_file)
    result, _ = w9.transfer()
    check("rotation: client trusting both gets the newest server key", result[0] == "ok"
          and result[1]["server_key_fingerprint"] == new_srv.key_id, err_text(result))

    def strip_newest_id(body):
        # remove the NEWEST server key's id from the offered list (a downgrade attempt)
        count = body[auth.NONCE_LEN]
        assert count == 2, count
        start = auth.NONCE_LEN + 1
        ids = [body[start + i * auth.KEY_ID_LEN:start + (i + 1) * auth.KEY_ID_LEN] for i in range(2)]
        rest = body[start + 2 * auth.KEY_ID_LEN:]
        kept = [i for i in ids if i != bytes.fromhex(new_srv.key_id)]
        assert len(kept) == 1
        return body[:auth.NONCE_LEN] + bytes([1]) + kept[0] + rest

    saved_before = saved_files(w9)
    result, _ = w9.transfer(host_port=start_proxy(strip_newest_id))
    check("tamper: stripping offered key ids is detected (no downgrade)", result[0] == "err"
          and "invalid ML-DSA signature" in err_text(result), err_text(result))
    check("tamper: nothing saved", saved_files(w9) == saved_before)

    def passthrough(body):
        return body
    result, _ = w9.transfer(host_port=start_proxy(passthrough))
    check("proxy without tampering works", result[0] == "ok", err_text(result))

    def flip_kem_key(body):
        i = auth.NONCE_LEN + 1 + 2 * auth.KEY_ID_LEN + 10
        return body[:i] + bytes([body[i] ^ 1]) + body[i + 1:]
    result, _ = w9.transfer(host_port=start_proxy(flip_kem_key))
    check("tamper: modified ML-KEM key is detected", result[0] == "err", err_text(result))

    # ---- server key rotation with overlap ------------------------------------------
    w10 = World()
    old_s = w10.make_server()
    w10.make_client()
    new_s = keystore.create_identity("server", "server", PW, keys_dir=w10.keys_s, supersedes=old_s,
                                     make_active=False)
    # client A trusts only the old key (has not been updated yet)
    result, _ = w10.transfer()
    check("rotation: not-yet-updated client still works with the old key", result[0] == "ok"
          and result[1]["server_key_fingerprint"] == old_s.key_id, err_text(result))
    # client B trusts only the new key
    w10.cli_store.add(new_s.identity_file, overlap_days=0)       # verified rollover: old trust ends now
    result, _ = w10.transfer()
    check("rotation: updated client uses the new key", result[0] == "ok"
          and result[1]["server_key_fingerprint"] == new_s.key_id, err_text(result))
    # a client that only trusts a key the server does not hold gets a clear message
    w11 = World()
    w11.make_server()
    w11.make_client()
    other_key = keystore.create_identity("server", "server", PW, keys_dir=w11.root / "other")
    for e in w11.cli_store.entries():
        w11.cli_store.revoke(e["key_id"][:16])
    w11.cli_store.add(other_key.identity_file)
    result, _ = w11.transfer()
    check("rotation: no common key gives a clear message", result[0] == "err"
          and "no unexpired key that this client trusts" in err_text(result), err_text(result))
    # server key expiry at runtime: server started with a key that then expires
    w12 = World()
    w12.make_server()
    w12.make_client()
    keystore.create_identity("server2", "server", PW, keys_dir=w12.keys_s, valid_days=1)
    CLOCK.travel(days=366)
    with quiet():
        raises("e2e: server refuses to start when all its keys expired", keystore.KeyExpiredError,
               server.start_server, port=free_port(), **w12.srv_kwargs())
    CLOCK.travel(days=0)
    print("  end-to-end tests done", file=REAL_OUT)


def main():
    quick = "--quick" in sys.argv
    t0 = time.time()
    steps = [("encrypted key container", test_container), ("identity records", test_identity_records),
             ("expiry", test_expiry), ("registry", test_registry), ("rotation with overlap", test_rotation),
             ("keytool command line", test_keytool)]
    if not quick:
        steps.append(("end-to-end transfers", test_e2e))
    for i, (label, fn) in enumerate(steps, 1):
        print(f"[{i}/{len(steps)}] {label}", file=REAL_OUT)
        CLOCK.travel(days=0)
        fn()
    print(f"\nfinished in {time.time() - t0:.0f}s", file=REAL_OUT)
    if failures:
        print(f"FAILED: {len(failures)} check(s)", file=REAL_OUT)
        for f in failures[:40]:
            print("  -", f, file=REAL_OUT)
        sys.exit(1)
    print("ALL CHECKS PASSED", file=REAL_OUT)


if __name__ == "__main__":
    main()
