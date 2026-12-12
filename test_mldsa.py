"""
test_mldsa.py -- verifies mldsa.py against the OFFICIAL NIST ACVP test vectors
for FIPS 204, plus property / tamper tests.

Run from the repository root:

    python test_mldsa.py              # everything (downloads vectors on first run)
    python test_mldsa.py --quick      # skip the large ACVP sigGen/sigVer files

Needs internet only the first time (vectors are cached in ./acvp_cache/).
Source: https://github.com/usnistgov/ACVP-Server (gen-val/json-files/ML-DSA-*-FIPS204)
"""

import json
import os
import sys
import time
import urllib.request

import mldsa

BASE = ("https://raw.githubusercontent.com/usnistgov/ACVP-Server/master/"
        "gen-val/json-files/{}/internalProjection.json")
CACHE = "acvp_cache"

DSAS = {"ML-DSA-44": mldsa.ML_DSA_44, "ML-DSA-65": mldsa.ML_DSA_65, "ML-DSA-87": mldsa.ML_DSA_87}
HASHES = {
    "SHA2-224": "SHA-224", "SHA2-256": "SHA-256", "SHA2-384": "SHA-384", "SHA2-512": "SHA-512",
    "SHA2-512/224": "SHA-512/224", "SHA2-512/256": "SHA-512/256",
    "SHA3-224": "SHA3-224", "SHA3-256": "SHA3-256", "SHA3-384": "SHA3-384", "SHA3-512": "SHA3-512",
    "SHAKE-128": "SHAKE128", "SHAKE-256": "SHAKE256",
}

failures = []


def check(name, cond, detail=""):
    if not cond:
        failures.append(f"{name} {detail}".strip())
    return cond


def load_vectors(folder):
    os.makedirs(CACHE, exist_ok=True)
    path = os.path.join(CACHE, folder + ".json")
    if not os.path.exists(path):
        print(f"  downloading {folder} ...")
        urllib.request.urlretrieve(BASE.format(folder), path)
    with open(path) as f:
        return json.load(f)["testGroups"]


# --------------------------------------------------------------------------
# 1. Official NIST vectors
# --------------------------------------------------------------------------
def acvp_keygen():
    n = 0
    for g in load_vectors("ML-DSA-keyGen-FIPS204"):
        dsa = DSAS[g["parameterSet"]]
        for t in g["tests"]:
            pk, sk = dsa.keygen(bytes.fromhex(t["seed"]))
            check(f"keyGen {g['parameterSet']} tc{t['tcId']} pk", pk == bytes.fromhex(t["pk"]))
            check(f"keyGen {g['parameterSet']} tc{t['tcId']} sk", sk == bytes.fromhex(t["sk"]))
            n += 1
    print(f"  keyGen: {n} vectors")


def _mprime_external(g, t):
    ctx = bytes.fromhex(t["context"])
    if g["preHash"] == "pure":
        return bytes([0, len(ctx)]) + ctx + bytes.fromhex(t["message"])
    return None  # pre-hash handled by the MLDSA helpers


def acvp_siggen():
    n = skipped = 0
    for g in load_vectors("ML-DSA-sigGen-FIPS204"):
        dsa = DSAS[g["parameterSet"]]
        for t in g["tests"]:
            if g["externalMu"]:
                skipped += 1             # optional "external mu" interface, not implemented
                continue
            sk = bytes.fromhex(t["sk"])
            want = bytes.fromhex(t["signature"])
            rnd = bytes(32) if g["deterministic"] else bytes.fromhex(t["rnd"])
            if g["signatureInterface"] == "internal":
                mprime = bytes.fromhex(t["message"])
            elif g["preHash"] == "pure":
                mprime = _mprime_external(g, t)
            else:
                ctx = bytes.fromhex(t["context"])
                mprime = dsa._prehash(bytes.fromhex(t["message"]), ctx, HASHES[t["hashAlg"]])
            got = dsa.sign_internal(sk, mprime, rnd)
            check(f"sigGen {g['parameterSet']} {g['signatureInterface']}/{g['preHash']} "
                  f"det={g['deterministic']} tc{t['tcId']}", got == want)
            n += 1
    print(f"  sigGen: {n} vectors checked, {skipped} external-mu vectors skipped")


def acvp_sigver():
    n = skipped = 0
    for g in load_vectors("ML-DSA-sigVer-FIPS204"):
        dsa = DSAS[g["parameterSet"]]
        for t in g["tests"]:
            if g["externalMu"]:
                skipped += 1
                continue
            pk = bytes.fromhex(t["pk"])
            sig = bytes.fromhex(t["signature"])
            if g["signatureInterface"] == "internal":
                got = dsa.verify_internal(pk, bytes.fromhex(t["message"]), sig)
            elif g["preHash"] == "pure":
                got = dsa.verify(pk, bytes.fromhex(t["message"]), sig, ctx=bytes.fromhex(t["context"]))
            else:
                got = dsa.hash_verify(pk, bytes.fromhex(t["message"]), sig,
                                      ctx=bytes.fromhex(t["context"]), hash_name=HASHES[t["hashAlg"]])
            check(f"sigVer {g['parameterSet']} tc{t['tcId']} ({t['reason'][:30]})",
                  got == t["testPassed"], f"expected {t['testPassed']} got {got}")
            n += 1
    print(f"  sigVer: {n} vectors checked, {skipped} external-mu vectors skipped")


# --------------------------------------------------------------------------
# 2. Property / tamper tests
# --------------------------------------------------------------------------
def flip(b, i, bit=0):
    out = bytearray(b)
    out[i] ^= 1 << bit
    return bytes(out)


def properties():
    for name, dsa in DSAS.items():
        p = dsa.p
        seed = bytes(range(32))
        pk, sk = dsa.keygen(seed)
        check(f"{name} sizes", (len(pk), len(sk)) == (p.pk_len, p.sk_len))
        check(f"{name} keygen deterministic", dsa.keygen(seed) == (pk, sk))

        msg = b"property test message"
        sig = dsa.sign(sk, msg, deterministic=True)
        check(f"{name} sig size", len(sig) == p.sig_len)
        check(f"{name} verify", dsa.verify(pk, msg, sig))
        check(f"{name} deterministic signing repeatable", dsa.sign(sk, msg, deterministic=True) == sig)
        s2, s3 = dsa.sign(sk, msg), dsa.sign(sk, msg)
        check(f"{name} hedged signatures differ", s2 != s3)
        check(f"{name} hedged signatures verify", dsa.verify(pk, msg, s2) and dsa.verify(pk, msg, s3))

        # tampering: one bit in c~, in z, and in the hint area; message; public key; context
        for label, idx in (("c~", 0), ("z", p.ctilde_len + 5), ("hint", p.sig_len - 1),
                           ("hint-first", p.sig_len - p.omega - p.k)):
            check(f"{name} tampered {label} rejected", not dsa.verify(pk, msg, flip(sig, idx)))
        check(f"{name} tampered message rejected", not dsa.verify(pk, msg + b"!", sig))
        check(f"{name} tampered pk rejected", not dsa.verify(flip(pk, 40), msg, sig))
        check(f"{name} wrong context rejected", not dsa.verify(pk, msg, sig, ctx=b"x"))
        check(f"{name} truncated sig rejected", not dsa.verify(pk, msg, sig[:-1]))
        check(f"{name} extended sig rejected", not dsa.verify(pk, msg, sig + b"\x00"))
        check(f"{name} all-zero sig rejected", not dsa.verify(pk, msg, bytes(p.sig_len)))
        check(f"{name} all-0xFF sig rejected", not dsa.verify(pk, msg, b"\xff" * p.sig_len))

        # wrong key
        pk2, sk2 = dsa.keygen(bytes(32))
        check(f"{name} signature from other key rejected", not dsa.verify(pk2, msg, sig))

        # context binding and domain separation (pure vs pre-hash)
        sc = dsa.sign(sk, msg, ctx=b"purpose-A")
        check(f"{name} ctx round trip", dsa.verify(pk, msg, sc, ctx=b"purpose-A"))
        check(f"{name} ctx mismatch rejected", not dsa.verify(pk, msg, sc, ctx=b"purpose-B"))
        hs = dsa.hash_sign(sk, msg)
        check(f"{name} hash round trip", dsa.hash_verify(pk, msg, hs))
        check(f"{name} pure sig != valid as hash sig", not dsa.hash_verify(pk, msg, sig))
        check(f"{name} hash sig != valid as pure sig", not dsa.verify(pk, msg, hs))

        # edge-case messages
        for m in (b"", b"\x00", os.urandom(1), os.urandom(10_000)):
            check(f"{name} msg len {len(m)} round trip", dsa.verify(pk, m, dsa.sign(sk, m)))
        check(f"{name} 255-byte ctx ok", dsa.verify(pk, msg, dsa.sign(sk, msg, ctx=b"c" * 255), ctx=b"c" * 255))
        try:
            dsa.sign(sk, msg, ctx=b"c" * 256)
            check(f"{name} 256-byte ctx must be refused", False)
        except ValueError:
            pass

        # many random keys / messages (exercises the rejection-sampling loop)
        runs = 40 if name != "ML-DSA-87" else 25
        ok = True
        for _ in range(runs):
            k_pk, k_sk = dsa.keygen()
            m = os.urandom(os.urandom(1)[0])
            ok &= dsa.verify(k_pk, m, dsa.sign(k_sk, m))
        check(f"{name} {runs} random round trips", ok)
        print(f"  {name}: properties done")


def optional_crosscheck():
    try:
        from dilithium_py.ml_dsa import ML_DSA_44 as R44, ML_DSA_65 as R65, ML_DSA_87 as R87
    except ImportError:
        print("  (dilithium-py not installed; skipping independent-library cross-check)")
        return
    for ref, dsa in ((R44, mldsa.ML_DSA_44), (R65, mldsa.ML_DSA_65), (R87, mldsa.ML_DSA_87)):
        xi = os.urandom(32)
        pk, sk = dsa.keygen(xi)
        check(f"{dsa.p.name} crosscheck keygen", ref._keygen_internal(xi) == (pk, sk))
        m = os.urandom(64)
        check(f"{dsa.p.name} crosscheck verify", ref.verify(pk, m, dsa.sign(sk, m)))
    print("  cross-check with dilithium-py done")


def main():
    quick = "--quick" in sys.argv
    t0 = time.time()
    print("[1/3] Official NIST ACVP vectors")
    acvp_keygen()
    if not quick:
        acvp_siggen()
        acvp_sigver()
    print("[2/3] Property and tamper tests")
    properties()
    print("[3/3] Optional independent cross-check")
    optional_crosscheck()
    print(f"\nfinished in {time.time() - t0:.1f}s")
    if failures:
        print(f"FAILED: {len(failures)} check(s)")
        for f in failures[:25]:
            print("  -", f)
        sys.exit(1)
    print("ALL CHECKS PASSED")


if __name__ == "__main__":
    main()
