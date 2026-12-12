"""
mldsa.py  --  ML-DSA (FIPS 204, formerly CRYSTALS-Dilithium) from scratch.

Implements the full standard, not a toy:
  * ML-DSA-44 / ML-DSA-65 / ML-DSA-87 parameter sets
  * KeyGen, Sign (hedged or deterministic), Verify          (Algorithms 1-3)
  * Internal variants (KeyGen_internal / Sign_internal / Verify_internal)
  * Context strings, and pre-hash variant HashML-DSA
  * Bit-exact key / signature encodings (pkEncode, skEncode, sigEncode, hints)
  * NTT over Z_q[X]/(X^256+1), rejection samplers, Power2Round, Decompose,
    MakeHint / UseHint, SampleInBall, ExpandA / ExpandS / ExpandMask

Only dependency: Python stdlib (hashlib, os, hmac).

NOTE: pure Python => NOT constant time. Fine for a project/demo, not for
production secrets.
"""

import hashlib
import hmac
import os
from dataclasses import dataclass

# --------------------------------------------------------------------------
# Global constants (FIPS 204, Table 1)
# --------------------------------------------------------------------------
Q = 8380417            # prime modulus  q = 2^23 - 2^13 + 1
N = 256                # polynomial degree
D = 13                 # dropped bits in Power2Round
ZETA = 1753            # primitive 512-th root of unity mod q
INV_N = 8347681        # 256^{-1} mod q
T1_BITS = 10           # bitlen(q-1) - d = 23 - 13


@dataclass(frozen=True)
class Params:
    name: str
    k: int
    l: int
    eta: int
    tau: int
    beta: int
    gamma1: int
    gamma2: int
    omega: int
    lam: int            # collision strength lambda (bits)

    # ---- derived sizes ----
    @property
    def ctilde_len(self): return self.lam // 4
    @property
    def pk_len(self): return 32 + 32 * self.k * (T1_BITS)  # 32 + 320k
    @property
    def sk_len(self):
        return 32 + 32 + 64 + 32 * ((self.k + self.l) * (2 * self.eta).bit_length() + D * self.k)
    @property
    def sig_len(self):
        return self.ctilde_len + 32 * self.l * (1 + (self.gamma1 - 1).bit_length()) + self.omega + self.k


ML_DSA_44_PARAMS = Params("ML-DSA-44", 4, 4, 2, 39, 78, 1 << 17, (Q - 1) // 88, 80, 128)
ML_DSA_65_PARAMS = Params("ML-DSA-65", 6, 5, 4, 49, 196, 1 << 19, (Q - 1) // 32, 55, 192)
ML_DSA_87_PARAMS = Params("ML-DSA-87", 8, 7, 2, 60, 120, 1 << 19, (Q - 1) // 32, 75, 256)


# --------------------------------------------------------------------------
# Hash helpers   H(x, n) = SHAKE256(x, n bytes)
# --------------------------------------------------------------------------
def H(data: bytes, outlen: int) -> bytes:
    return hashlib.shake_256(data).digest(outlen)


class _XOF:
    """Incremental reader on top of hashlib's SHAKE (re-squeezes on demand)."""

    def __init__(self, shake, seed: bytes):
        self._h = shake(seed)
        self._buf = b""
        self._pos = 0

    def read(self, n: int) -> bytes:
        end = self._pos + n
        if end > len(self._buf):
            self._buf = self._h.digest(max(end, 2 * len(self._buf), 1024))
        out = self._buf[self._pos:end]
        self._pos = end
        return out


# --------------------------------------------------------------------------
# Modular helpers
# --------------------------------------------------------------------------
def _cent(x: int) -> int:
    """Centered representative of x mod q in [-(q-1)/2, (q-1)/2]."""
    x %= Q
    return x - Q if x > (Q - 1) // 2 else x


def _inf_norm(vec) -> int:
    return max(abs(_cent(c)) for poly in vec for c in poly)


# --------------------------------------------------------------------------
# NTT  (Algorithms 41 / 42)
# --------------------------------------------------------------------------
def _bitrev8(x: int) -> int:
    return int(format(x, "08b")[::-1], 2)


ZETAS = [pow(ZETA, _bitrev8(i), Q) for i in range(N)]


def ntt(a):
    w = list(a)
    m = 0
    ln = 128
    while ln >= 1:
        for start in range(0, N, 2 * ln):
            m += 1
            z = ZETAS[m]
            for j in range(start, start + ln):
                t = z * w[j + ln] % Q
                w[j + ln] = (w[j] - t) % Q
                w[j] = (w[j] + t) % Q
        ln >>= 1
    return w


def intt(a):
    w = list(a)
    m = N
    ln = 1
    while ln < N:
        for start in range(0, N, 2 * ln):
            m -= 1
            z = -ZETAS[m]
            for j in range(start, start + ln):
                t = w[j]
                w[j] = (t + w[j + ln]) % Q
                w[j + ln] = (z * (t - w[j + ln])) % Q
        ln <<= 1
    return [x * INV_N % Q for x in w]


# ---- polynomial / vector arithmetic (coefficients kept in [0, q)) ----
def _padd(a, b): return [(x + y) % Q for x, y in zip(a, b)]
def _psub(a, b): return [(x - y) % Q for x, y in zip(a, b)]
def _pmul(a, b): return [x * y % Q for x, y in zip(a, b)]          # pointwise (NTT domain)
def _vadd(u, v): return [_padd(a, b) for a, b in zip(u, v)]
def _vsub(u, v): return [_psub(a, b) for a, b in zip(u, v)]


def _mat_vec_ntt(Ah, vh):
    """A_hat o v_hat  (all in NTT domain)."""
    out = []
    for row in Ah:
        acc = [0] * N
        for a, v in zip(row, vh):
            acc = _padd(acc, _pmul(a, v))
        out.append(acc)
    return out


# --------------------------------------------------------------------------
# Rounding / hints  (Algorithms 35-40)
# --------------------------------------------------------------------------
def _power2round(r):
    r %= Q
    r0 = r % (1 << D)
    if r0 > (1 << (D - 1)):
        r0 -= 1 << D
    return (r - r0) >> D, r0


def _decompose(r, gamma2):
    r %= Q
    alpha = 2 * gamma2
    r0 = r % alpha
    if r0 > alpha // 2:
        r0 -= alpha
    if r - r0 == Q - 1:
        return 0, r0 - 1
    return (r - r0) // alpha, r0


def _high_bits(r, gamma2): return _decompose(r, gamma2)[0]
def _low_bits(r, gamma2): return _decompose(r, gamma2)[1]


def _make_hint(z, r, gamma2):
    return 1 if _high_bits(r, gamma2) != _high_bits(r + z, gamma2) else 0


def _use_hint(h, r, gamma2):
    m = (Q - 1) // (2 * gamma2)
    r1, r0 = _decompose(r, gamma2)
    if h == 1:
        return (r1 + 1) % m if r0 > 0 else (r1 - 1) % m
    return r1


# --------------------------------------------------------------------------
# Bit packing  (Algorithms 16-19)
# --------------------------------------------------------------------------
def _pack(vals, bits):
    acc = 0
    for i, v in enumerate(vals):
        acc |= v << (bits * i)
    return acc.to_bytes(32 * bits, "little")


def _unpack(data, bits):
    acc = int.from_bytes(data, "little")
    mask = (1 << bits) - 1
    return [(acc >> (bits * i)) & mask for i in range(N)]


def _simple_bit_pack(poly, b):
    return _pack(poly, b.bit_length())


def _bit_pack(poly, a, b):
    """poly has signed coeffs in [-a, b]; stores b - w_i."""
    bits = (a + b).bit_length()
    return _pack([b - _cent(c) for c in poly], bits)


def _bit_unpack(data, a, b):
    bits = (a + b).bit_length()
    return [(b - v) % Q for v in _unpack(data, bits)]


# --------------------------------------------------------------------------
# Hint encoding (Algorithms 20 / 21)
# --------------------------------------------------------------------------
def _hint_bit_pack(h, omega):
    y = [0] * (omega + len(h))
    index = 0
    for i, poly in enumerate(h):
        for j in range(N):
            if poly[j]:
                y[index] = j
                index += 1
        y[omega + i] = index
    return bytes(y)


def _hint_bit_unpack(y, k, omega):
    h = [[0] * N for _ in range(k)]
    index = 0
    for i in range(k):
        if y[omega + i] < index or y[omega + i] > omega:
            return None
        first = index
        while index < y[omega + i]:
            if index > first and y[index - 1] >= y[index]:
                return None
            h[i][y[index]] = 1
            index += 1
    for i in range(index, omega):
        if y[i] != 0:
            return None
    return h


# --------------------------------------------------------------------------
# Samplers  (Algorithms 29-34)
# --------------------------------------------------------------------------
def _sample_in_ball(seed, tau):
    x = _XOF(hashlib.shake_256, seed)
    s = int.from_bytes(x.read(8), "little")
    c = [0] * N
    for i in range(N - tau, N):
        while True:
            j = x.read(1)[0]
            if j <= i:
                break
        c[i] = c[j]
        c[j] = Q - 1 if (s & 1) else 1          # (-1)^{sign bit}
        s >>= 1
    return c


def _rej_ntt_poly(seed):
    x = _XOF(hashlib.shake_128, seed)
    a = []
    while len(a) < N:
        b = x.read(3)
        z = b[0] | (b[1] << 8) | ((b[2] & 0x7F) << 16)
        if z < Q:
            a.append(z)
    return a


def _coeff_from_half_byte(b, eta):
    if eta == 2 and b < 15:
        return 2 - (b % 5)
    if eta == 4 and b < 9:
        return 4 - b
    return None


def _rej_bounded_poly(seed, eta):
    x = _XOF(hashlib.shake_256, seed)
    a = []
    while len(a) < N:
        z = x.read(1)[0]
        for half in (z & 15, z >> 4):
            if len(a) >= N:
                break
            c = _coeff_from_half_byte(half, eta)
            if c is not None:
                a.append(c % Q)
    return a


def _expand_a(rho, k, l):
    """Returns A_hat (already in NTT domain, as sampled)."""
    return [[_rej_ntt_poly(rho + bytes([s, r])) for s in range(l)] for r in range(k)]


def _expand_s(rho_prime, k, l, eta):
    s1 = [_rej_bounded_poly(rho_prime + r.to_bytes(2, "little"), eta) for r in range(l)]
    s2 = [_rej_bounded_poly(rho_prime + (r + l).to_bytes(2, "little"), eta) for r in range(k)]
    return s1, s2


def _expand_mask(rho2, kappa, l, gamma1):
    c = 1 + (gamma1 - 1).bit_length()
    y = []
    for r in range(l):
        v = H(rho2 + (kappa + r).to_bytes(2, "little"), 32 * c)
        y.append(_bit_unpack(v, gamma1 - 1, gamma1))
    return y


# --------------------------------------------------------------------------
# The scheme
# --------------------------------------------------------------------------
def _der_oid(last: int) -> bytes:
    """DER encoding of the NIST hash OID 2.16.840.1.101.3.4.2.<last>."""
    return bytes.fromhex("06096086480165030402") + bytes([last])


class MLDSA:
    def __init__(self, params: Params):
        self.p = params

    # ---------------- encodings ----------------
    def _pk_encode(self, rho, t1):
        out = bytearray(rho)
        for poly in t1:
            out += _simple_bit_pack(poly, (1 << (T1_BITS)) - 1)
        return bytes(out)

    def _pk_decode(self, pk):
        rho = pk[:32]
        step = 32 * (T1_BITS)
        t1 = [_unpack(pk[32 + i * step: 32 + (i + 1) * step], T1_BITS)
              for i in range(self.p.k)]
        return rho, t1

    def _sk_encode(self, rho, K, tr, s1, s2, t0):
        p = self.p
        out = bytearray(rho + K + tr)
        for poly in s1:
            out += _bit_pack(poly, p.eta, p.eta)
        for poly in s2:
            out += _bit_pack(poly, p.eta, p.eta)
        for poly in t0:
            out += _bit_pack(poly, (1 << (D - 1)) - 1, 1 << (D - 1))
        return bytes(out)

    def _sk_decode(self, sk):
        p = self.p
        rho, K, tr = sk[:32], sk[32:64], sk[64:128]
        pos = 128
        eb = 32 * (2 * p.eta).bit_length()
        s1 = []
        for _ in range(p.l):
            s1.append(_bit_unpack(sk[pos:pos + eb], p.eta, p.eta)); pos += eb
        s2 = []
        for _ in range(p.k):
            s2.append(_bit_unpack(sk[pos:pos + eb], p.eta, p.eta)); pos += eb
        tb = 32 * D
        t0 = []
        for _ in range(p.k):
            t0.append(_bit_unpack(sk[pos:pos + tb], (1 << (D - 1)) - 1, 1 << (D - 1))); pos += tb
        return rho, K, tr, s1, s2, t0

    def _w1_encode(self, w1):
        b = (Q - 1) // (2 * self.p.gamma2) - 1
        return b"".join(_simple_bit_pack(poly, b) for poly in w1)

    def _sig_encode(self, ctilde, z, h):
        p = self.p
        out = bytearray(ctilde)
        for poly in z:
            out += _bit_pack(poly, p.gamma1 - 1, p.gamma1)
        out += _hint_bit_pack(h, p.omega)
        return bytes(out)

    def _sig_decode(self, sig):
        p = self.p
        ctilde = sig[:p.ctilde_len]
        pos = p.ctilde_len
        zb = 32 * (1 + (p.gamma1 - 1).bit_length())
        z = []
        for _ in range(p.l):
            z.append(_bit_unpack(sig[pos:pos + zb], p.gamma1 - 1, p.gamma1)); pos += zb
        h = _hint_bit_unpack(sig[pos:], p.k, p.omega)
        return ctilde, z, h

    # ---------------- Algorithm 6: KeyGen_internal ----------------
    def keygen_internal(self, xi: bytes):
        p = self.p
        seed = H(xi + bytes([p.k, p.l]), 128)
        rho, rho_prime, K = seed[:32], seed[32:96], seed[96:128]
        Ah = _expand_a(rho, p.k, p.l)
        s1, s2 = _expand_s(rho_prime, p.k, p.l, p.eta)
        s1h = [ntt(x) for x in s1]
        t = _vadd([intt(x) for x in _mat_vec_ntt(Ah, s1h)], s2)       # t = A s1 + s2
        t1, t0 = [], []
        for poly in t:
            hi, lo = zip(*(_power2round(c) for c in poly))
            t1.append(list(hi))
            t0.append([c % Q for c in lo])
        pk = self._pk_encode(rho, t1)
        tr = H(pk, 64)
        sk = self._sk_encode(rho, K, tr, s1, s2, t0)
        return pk, sk

    # ---------------- Algorithm 7: Sign_internal ----------------
    def sign_internal(self, sk: bytes, mprime: bytes, rnd: bytes) -> bytes:
        p = self.p
        rho, K, tr, s1, s2, t0 = self._sk_decode(sk)
        s1h = [ntt(x) for x in s1]
        s2h = [ntt(x) for x in s2]
        t0h = [ntt(x) for x in t0]
        Ah = _expand_a(rho, p.k, p.l)
        mu = H(tr + mprime, 64)
        rho2 = H(K + rnd + mu, 64)
        kappa = 0
        while True:
            y = _expand_mask(rho2, kappa, p.l, p.gamma1)
            yh = [ntt(x) for x in y]
            w = [intt(x) for x in _mat_vec_ntt(Ah, yh)]                 # w = A y
            w1 = [[_high_bits(c, p.gamma2) for c in poly] for poly in w]
            ctilde = H(mu + self._w1_encode(w1), p.ctilde_len)
            c = _sample_in_ball(ctilde, p.tau)
            ch = ntt(c)
            cs1 = [intt(_pmul(ch, x)) for x in s1h]
            cs2 = [intt(_pmul(ch, x)) for x in s2h]
            z = _vadd(y, cs1)
            w_cs2 = _vsub(w, cs2)
            r0_norm = max(abs(_low_bits(c_, p.gamma2)) for poly in w_cs2 for c_ in poly)
            if _inf_norm(z) >= p.gamma1 - p.beta or r0_norm >= p.gamma2 - p.beta:
                kappa += p.l
                continue
            ct0 = [intt(_pmul(ch, x)) for x in t0h]
            if _inf_norm(ct0) >= p.gamma2:
                kappa += p.l
                continue
            h = [[_make_hint((-a) % Q, (b + a) % Q, p.gamma2) for a, b in zip(pa, pb)]
                 for pa, pb in zip(ct0, w_cs2)]
            if sum(map(sum, h)) > p.omega:
                kappa += p.l
                continue
            return self._sig_encode(ctilde, z, h)

    # ---------------- Algorithm 8: Verify_internal ----------------
    def verify_internal(self, pk: bytes, mprime: bytes, sig: bytes) -> bool:
        p = self.p
        if len(pk) != p.pk_len or len(sig) != p.sig_len:
            return False
        rho, t1 = self._pk_decode(pk)
        ctilde, z, h = self._sig_decode(sig)
        if h is None:
            return False
        Ah = _expand_a(rho, p.k, p.l)
        tr = H(pk, 64)
        mu = H(tr + mprime, 64)
        c = _sample_in_ball(ctilde, p.tau)
        ch = ntt(c)
        zh = [ntt(x) for x in z]
        t1h = [ntt([(x << D) % Q for x in poly]) for poly in t1]       # NTT(t1 * 2^d)
        Az = _mat_vec_ntt(Ah, zh)
        w_approx = [intt(_psub(a, _pmul(ch, t))) for a, t in zip(Az, t1h)]
        w1p = [[_use_hint(hh, cc, p.gamma2) for hh, cc in zip(hp, wp)]
               for hp, wp in zip(h, w_approx)]
        ctilde2 = H(mu + self._w1_encode(w1p), p.ctilde_len)
        return _inf_norm(z) < p.gamma1 - p.beta and hmac.compare_digest(ctilde, ctilde2)

    # ---------------- Algorithms 1-3: public API ----------------
    def keygen(self, seed: bytes = None):
        """Returns (public_key, secret_key). `seed` (32 bytes) only for testing."""
        xi = seed if seed is not None else os.urandom(32)
        if len(xi) != 32:
            raise ValueError("seed must be 32 bytes")
        return self.keygen_internal(xi)

    def sign(self, sk: bytes, message: bytes, ctx: bytes = b"", deterministic: bool = False) -> bytes:
        if len(ctx) > 255:
            raise ValueError("context string longer than 255 bytes")
        if len(sk) != self.p.sk_len:
            raise ValueError("bad secret key length")
        rnd = bytes(32) if deterministic else os.urandom(32)
        mprime = bytes([0, len(ctx)]) + ctx + message
        return self.sign_internal(sk, mprime, rnd)

    def verify(self, pk: bytes, message: bytes, sig: bytes, ctx: bytes = b"") -> bool:
        if len(ctx) > 255:
            return False
        mprime = bytes([0, len(ctx)]) + ctx + message
        return self.verify_internal(pk, mprime, sig)

    # ---------------- HashML-DSA (pre-hash, Algorithms 4-5) ----------------
    _OIDS = {
        "SHA-256":     (_der_oid(1),  lambda m: hashlib.sha256(m).digest()),
        "SHA-384":     (_der_oid(2),  lambda m: hashlib.sha384(m).digest()),
        "SHA-512":     (_der_oid(3),  lambda m: hashlib.sha512(m).digest()),
        "SHA-224":     (_der_oid(4),  lambda m: hashlib.sha224(m).digest()),
        "SHA-512/224": (_der_oid(5),  lambda m: hashlib.new("sha512_224", m).digest()),
        "SHA-512/256": (_der_oid(6),  lambda m: hashlib.new("sha512_256", m).digest()),
        "SHA3-224":    (_der_oid(7),  lambda m: hashlib.sha3_224(m).digest()),
        "SHA3-256":    (_der_oid(8),  lambda m: hashlib.sha3_256(m).digest()),
        "SHA3-384":    (_der_oid(9),  lambda m: hashlib.sha3_384(m).digest()),
        "SHA3-512":    (_der_oid(10), lambda m: hashlib.sha3_512(m).digest()),
        "SHAKE128":    (_der_oid(11), lambda m: hashlib.shake_128(m).digest(32)),
        "SHAKE256":    (_der_oid(12), lambda m: hashlib.shake_256(m).digest(64)),
    }

    def _prehash(self, message, ctx, hash_name):
        oid, fn = self._OIDS[hash_name]
        return bytes([1, len(ctx)]) + ctx + oid + fn(message)

    def _prehash_digest(self, digest, ctx, hash_name):
        """M' = 1 || len(ctx) || ctx || OID || PH(M), with PH(M) already computed."""
        oid, _ = self._OIDS[hash_name]
        return bytes([1, len(ctx)]) + ctx + oid + digest

    def hash_sign_digest(self, sk, digest, ctx=b"", hash_name="SHA-512", deterministic=False):
        """HashML-DSA.Sign when the caller already hashed the message (e.g. streamed file)."""
        if len(ctx) > 255:
            raise ValueError("context string longer than 255 bytes")
        rnd = bytes(32) if deterministic else os.urandom(32)
        return self.sign_internal(sk, self._prehash_digest(digest, ctx, hash_name), rnd)

    def hash_verify_digest(self, pk, digest, sig, ctx=b"", hash_name="SHA-512"):
        if len(ctx) > 255:
            return False
        return self.verify_internal(pk, self._prehash_digest(digest, ctx, hash_name), sig)

    def hash_sign(self, sk, message, ctx=b"", hash_name="SHA-512", deterministic=False):
        if len(ctx) > 255:
            raise ValueError("context string longer than 255 bytes")
        rnd = bytes(32) if deterministic else os.urandom(32)
        return self.sign_internal(sk, self._prehash(message, ctx, hash_name), rnd)

    def hash_verify(self, pk, message, sig, ctx=b"", hash_name="SHA-512"):
        if len(ctx) > 255:
            return False
        return self.verify_internal(pk, self._prehash(message, ctx, hash_name), sig)


ML_DSA_44 = MLDSA(ML_DSA_44_PARAMS)
ML_DSA_65 = MLDSA(ML_DSA_65_PARAMS)
ML_DSA_87 = MLDSA(ML_DSA_87_PARAMS)


# --------------------------------------------------------------------------
# Convenience helpers for the file-transfer project
# --------------------------------------------------------------------------
def _file_sha512(path: str) -> bytes:
    h = hashlib.sha512()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.digest()


def sign_file(dsa: MLDSA, sk: bytes, path: str, ctx: bytes = b"pqc-file-transfer") -> bytes:
    """HashML-DSA (SHA-512) signature over a file; the file is streamed, not loaded."""
    return dsa.hash_sign_digest(sk, _file_sha512(path), ctx=ctx, hash_name="SHA-512")


def verify_file(dsa: MLDSA, pk: bytes, path: str, sig: bytes, ctx: bytes = b"pqc-file-transfer") -> bool:
    return dsa.hash_verify_digest(pk, _file_sha512(path), sig, ctx=ctx, hash_name="SHA-512")


if __name__ == "__main__":
    import time
    for dsa in (ML_DSA_44, ML_DSA_65, ML_DSA_87):
        t = time.time(); pk, sk = dsa.keygen(); tk = time.time() - t
        msg = b"hello PQC"
        t = time.time(); sig = dsa.sign(sk, msg); ts = time.time() - t
        t = time.time(); ok = dsa.verify(pk, msg, sig); tv = time.time() - t
        bad = dsa.verify(pk, msg + b"!", sig)
        print(f"{dsa.p.name}: pk={len(pk)} sk={len(sk)} sig={len(sig)} "
              f"valid={ok} tampered_valid={bad} "
              f"keygen={tk*1e3:.0f}ms sign={ts*1e3:.0f}ms verify={tv*1e3:.0f}ms")
