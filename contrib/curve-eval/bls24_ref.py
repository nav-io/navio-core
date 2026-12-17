#!/usr/bin/env python3
# Copyright (c) 2026 The Navio Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Pure-Python reference for BLS24-509 (stdlib only; readable, not fast).

Written from the literature, not ported from RELIC:

  - the curve family: Barreto-Lynn-Scott, "Constructing elliptic curves with
    prescribed embedding degrees" (2002), k = 24:
        r = z^8 - z^4 + 1,  p = (z - 1)^2 r / 3 + z,  E: y^2 = x^3 + 1,
    with z = -2^51 - 2^28 + 2^11 - 1 (the parameter RELIC ships as B24_P509);
  - the optimal ate pairing: Vercauteren, "Optimal pairings" (2010), which for
    BLS24 is f_{z,Q}(P)^((p^24 - 1)/r);
  - hashing: RFC 9380 (expand_message_xmd, hash_to_field, the generic
    Shallue-van de Woestijne map of section 6.6.1 with Z from appendix H.1);
  - G1 cofactor clearing by h_eff = 1 - z (Piellard, ePrint 2022/352);
  - G2 cofactor clearing by a psi-polynomial in the style of Budroni-Pintore
    (ePrint 2017/419) for k = 24 (the one RELIC uses). It is NOT a fixed
    scalar multiple on E'(Fp4): psi acts as [p] on G2 but not on the whole
    group, so implementations must evaluate this exact polynomial;
  - point encoding: the ZCash/blst compressed format with three flag bits.

Field tower (chosen to equal RELIC's, so values compare coefficient by
coefficient):

    Fp2  = Fp[i]/(i^2 + 1)                    (p = 3 mod 8)
    Fp4  = Fp2[s]/(s^2 - xi),  xi = 1 + i
    Fp24 = Fp2[t]/(t^12 - xi)                 (so t^6 = s)

RELIC builds Fp24 as Fp8[t]/(t^3 - v), Fp8 = Fp4[v]/(v^2 - s); that is the
same field with the same t, since t^3 = v and t^6 = s. RELIC's coefficient
a[i][j][k][l] multiplies t^(i + 3j + 6k) * i^l; see fp24_from_relic().

Usage:
    bls24_ref.py --relic src/test/data/bls24_kat_relic.json \\
                 --out src/test/data/bls24_kat_h2c.json

Cross-checks every RELIC vector it understands, prints a report, exits
non-zero on any unexplained mismatch, then writes the hash-to-curve and
serialization vectors.
"""

import argparse
import hashlib
import json
import sys
import time

# ---------------------------------------------------------------------------
# Parameters
# ---------------------------------------------------------------------------

Z = -(2**51) - 2**28 + 2**11 - 1
R = Z**8 - Z**4 + 1
P = (Z - 1) ** 2 * R // 3 + Z
assert (Z - 1) ** 2 * R % 3 == 0
H1 = (Z - 1) ** 2 // 3  # #E(Fp) = H1 * R
TRACE = Z + 1  # trace of Frobenius of E/Fp
FP_BYTES = 64
assert P.bit_length() == 509 and P % 8 == 3 and P % 3 == 1
assert R.bit_length() == 409
assert (P + 1 - TRACE) == H1 * R


def fp_inv(a):
    return pow(a, -1, P)


def fp_sqrt(a):
    """A square root in Fp (p = 3 mod 4), or None."""
    a %= P
    x = pow(a, (P + 1) // 4, P)
    return x if x * x % P == a else None


def fp_is_square(a):
    return a % P == 0 or pow(a, (P - 1) // 2, P) == 1


# ---------------------------------------------------------------------------
# Fp2 = Fp[i]/(i^2 + 1)
# ---------------------------------------------------------------------------


class Fp2:
    __slots__ = ("c0", "c1")

    def __init__(self, c0, c1=0):
        self.c0 = c0 % P
        self.c1 = c1 % P

    def __add__(self, o):
        return Fp2(self.c0 + o.c0, self.c1 + o.c1)

    def __sub__(self, o):
        return Fp2(self.c0 - o.c0, self.c1 - o.c1)

    def __neg__(self):
        return Fp2(-self.c0, -self.c1)

    def __mul__(self, o):
        if isinstance(o, int):
            return Fp2(self.c0 * o, self.c1 * o)
        return Fp2(self.c0 * o.c0 - self.c1 * o.c1, self.c0 * o.c1 + self.c1 * o.c0)

    __rmul__ = __mul__

    def __eq__(self, o):
        return self.c0 == o.c0 and self.c1 == o.c1

    def __hash__(self):
        return hash((self.c0, self.c1))

    def is_zero(self):
        return self.c0 == 0 and self.c1 == 0

    def conj(self):
        """The p-power Frobenius: i^p = -i since p = 3 mod 4."""
        return Fp2(self.c0, -self.c1)

    def norm(self):
        return (self.c0 * self.c0 + self.c1 * self.c1) % P

    def inv(self):
        n = fp_inv(self.norm())
        return Fp2(self.c0 * n, -self.c1 * n)

    def coeffs(self):
        return [self.c0, self.c1]

    def __repr__(self):
        return f"Fp2({self.c0:#x}, {self.c1:#x})"


XI = Fp2(1, 1)  # the non-residue of the tower: s^2 = t^12 = 1 + i
FP2_ZERO = Fp2(0)
FP2_ONE = Fp2(1)


def fp2_pow(a, e):
    r = FP2_ONE
    while e:
        if e & 1:
            r = r * a
        a = a * a
        e >>= 1
    return r


# ---------------------------------------------------------------------------
# Fp4 = Fp2[s]/(s^2 - xi)
# ---------------------------------------------------------------------------


class Fp4:
    __slots__ = ("a", "b")  # a + b*s

    def __init__(self, a, b=FP2_ZERO):
        self.a = a
        self.b = b

    @staticmethod
    def from_fp(x):
        return Fp4(Fp2(x))

    @staticmethod
    def from_coeffs(c):
        """[a0, a1, b0, b1] -> (a0 + a1 i) + (b0 + b1 i) s (RELIC order)."""
        return Fp4(Fp2(c[0], c[1]), Fp2(c[2], c[3]))

    def coeffs(self):
        return [self.a.c0, self.a.c1, self.b.c0, self.b.c1]

    def __add__(self, o):
        return Fp4(self.a + o.a, self.b + o.b)

    def __sub__(self, o):
        return Fp4(self.a - o.a, self.b - o.b)

    def __neg__(self):
        return Fp4(-self.a, -self.b)

    def __mul__(self, o):
        if isinstance(o, int):
            return Fp4(self.a * o, self.b * o)
        return Fp4(self.a * o.a + self.b * o.b * XI, self.a * o.b + self.b * o.a)

    __rmul__ = __mul__

    def __eq__(self, o):
        return self.a == o.a and self.b == o.b

    def __hash__(self):
        return hash((self.a, self.b))

    def is_zero(self):
        return self.a.is_zero() and self.b.is_zero()

    def inv(self):
        # (a + b s)^-1 = (a - b s) / (a^2 - b^2 xi)
        d = (self.a * self.a - self.b * self.b * XI).inv()
        return Fp4(self.a * d, -self.b * d)

    def __truediv__(self, o):
        return self * o.inv()

    def __pow__(self, e):
        r = FP4_ONE
        a = self
        while e:
            if e & 1:
                r = r * a
            a = a * a
            e >>= 1
        return r

    def frob(self):
        """x -> x^p: conjugate the Fp2 parts, s^p = s * xi^((p - 1)/2)."""
        return Fp4(self.a.conj(), self.b.conj() * FROB4_S)

    def __repr__(self):
        return "Fp4(" + ", ".join(f"{c:#x}" for c in self.coeffs()) + ")"


FP4_ZERO = Fp4(FP2_ZERO)
FP4_ONE = Fp4(FP2_ONE)
FROB4_S = fp2_pow(XI, (P - 1) // 2)

Q4 = P**4


def fp4_is_square(a):
    """Euler's criterion in Fp4."""
    return a.is_zero() or a ** ((Q4 - 1) // 2) == FP4_ONE


def _fp4_nonsquare():
    c = 1
    while True:
        cand = Fp4(Fp2(c), FP2_ONE)
        if not fp4_is_square(cand):
            return cand
        c += 1


FP4_TS_E = ((Q4 - 1) & -(Q4 - 1)).bit_length() - 1  # 2-adic valuation of q - 1
FP4_TS_Q = (Q4 - 1) >> FP4_TS_E
FP4_NONSQUARE = _fp4_nonsquare()


def fp4_sqrt(a):
    """Tonelli-Shanks in Fp4 (q - 1 = 2^4 * odd). Returns a root or None."""
    if a.is_zero():
        return FP4_ZERO
    if not fp4_is_square(a):
        return None
    m = FP4_TS_E
    c = FP4_NONSQUARE**FP4_TS_Q
    t = a**FP4_TS_Q
    x = a ** ((FP4_TS_Q + 1) // 2)
    while t != FP4_ONE:
        i, t2 = 0, t
        while t2 != FP4_ONE:
            t2 = t2 * t2
            i += 1
        b = c
        for _ in range(m - i - 1):
            b = b * b
        m, c = i, b * b
        t, x = t * c, x * b
    assert x * x == a
    return x


# ---------------------------------------------------------------------------
# Fp24 = Fp2[t]/(t^12 - xi), stored as 24 ints [c0(t^0), c1(t^0), c0(t^1), ...]
# ---------------------------------------------------------------------------


class Fp24:
    __slots__ = ("c",)

    def __init__(self, c):
        assert len(c) == 24
        self.c = [x % P for x in c]

    @staticmethod
    def one():
        return Fp24([1] + [0] * 23)

    @staticmethod
    def from_terms(terms):
        """Sum of (fp2 coefficient, power of t) pairs; powers < 12."""
        c = [0] * 24
        for coef, e in terms:
            c[2 * e] += coef.c0
            c[2 * e + 1] += coef.c1
        return Fp24(c)

    def coef(self, e):
        return Fp2(self.c[2 * e], self.c[2 * e + 1])

    def __eq__(self, o):
        return self.c == o.c

    def __hash__(self):
        return hash(tuple(self.c))

    def __add__(self, o):
        return Fp24([x + y for x, y in zip(self.c, o.c)])

    def __mul__(self, o):
        a, b = self.c, o.c
        lo0 = [0] * 23  # real parts of the product, t^0 .. t^22
        lo1 = [0] * 23  # imaginary parts
        for j in range(12):
            a0, a1 = a[2 * j], a[2 * j + 1]
            if a0 == 0 and a1 == 0:
                continue
            for k in range(12):
                b0, b1 = b[2 * k], b[2 * k + 1]
                lo0[j + k] += a0 * b0 - a1 * b1
                lo1[j + k] += a0 * b1 + a1 * b0
        # t^(12 + e) = xi t^e = (1 + i) t^e: (x0 + x1 i)(1 + i) = (x0 - x1) + (x0 + x1) i
        out = [0] * 24
        for e in range(12):
            x0, x1 = lo0[e], lo1[e]
            if e + 12 < 23:
                h0, h1 = lo0[e + 12], lo1[e + 12]
                x0 += h0 - h1
                x1 += h0 + h1
            out[2 * e] = x0
            out[2 * e + 1] = x1
        return Fp24(out)

    def sqr(self):
        return self * self

    def __pow__(self, e):
        if e < 0:
            return self.inv() ** (-e)
        r = Fp24.one()
        for bit in bin(e)[2:]:
            r = r.sqr()
            if bit == "1":
                r = r * self
        return r

    def frob(self, n=1):
        """x -> x^(p^n). (c t^e)^p = conj(c) t^(pe), t^p = xi^((p - 7)/12) t^7."""
        x = self
        for _ in range(n):
            out = [0] * 24
            for e in range(12):
                c = x.coef(e).conj() * FROB24_GAMMA[e]
                e2 = (7 * e) % 12
                out[2 * e2] = c.c0
                out[2 * e2 + 1] = c.c1
            x = Fp24(out)
        return x

    def conj(self):
        """x^(p^12): the unitary inverse on the cyclotomic subgroup."""
        return self.frob(12)

    def inv(self):
        """Inverse by the extended Euclidean algorithm on polynomials over Fp2."""
        r0 = [Fp2(-XI.c0, -XI.c1)] + [FP2_ZERO] * 11 + [FP2_ONE]  # t^12 - xi
        r1 = [self.coef(e) for e in range(12)]
        s0, s1 = [FP2_ZERO], [FP2_ONE]
        _trim(r1)
        assert r1, "inverse of zero"
        while len(r1) > 1 or r1[0].is_zero():
            q, rem = _polydivmod(r0, r1)
            r0, r1 = r1, rem
            s0, s1 = s1, _polysub(s0, _polymul(q, s1))
        inv0 = r1[0].inv()
        s1 = [c * inv0 for c in s1] + [FP2_ZERO] * (12 - len(s1))
        return Fp24.from_terms([(s1[e], e) for e in range(12)])


def _trim(a):
    while a and a[-1].is_zero():
        a.pop()
    return a


def _polysub(a, b):
    n = max(len(a), len(b))
    a = a + [FP2_ZERO] * (n - len(a))
    b = b + [FP2_ZERO] * (n - len(b))
    return _trim([x - y for x, y in zip(a, b)])


def _polymul(a, b):
    out = [FP2_ZERO] * (len(a) + len(b) - 1)
    for i, x in enumerate(a):
        for j, y in enumerate(b):
            out[i + j] = out[i + j] + x * y
    return _trim(out)


def _polydivmod(a, b):
    a = list(a)
    q = [FP2_ZERO] * max(1, len(a) - len(b) + 1)
    lead = b[-1].inv()
    while len(a) >= len(b) and a:
        c = a[-1] * lead
        d = len(a) - len(b)
        q[d] = c
        for i, y in enumerate(b):
            a[d + i] = a[d + i] - c * y
        _trim(a)
    return _trim(q), a


FROB24_M = (P - 7) // 12
assert 12 * FROB24_M + 7 == P
FROB24_GAMMA = [fp2_pow(XI, FROB24_M * e + (7 * e) // 12) for e in range(12)]


def fp4_to_fp24(x):
    """a + b s with s = t^6."""
    return Fp24.from_terms([(x.a, 0), (x.b, 6)])


def fp24_from_relic(flat):
    """RELIC a[i][j][k][l] (flat n = 8i + 4j + 2k + l) -> t^(i + 3j + 6k) i^l."""
    c = [0] * 24
    for n, v in enumerate(flat):
        i, j, k, m = n // 8, (n // 4) % 2, (n // 2) % 2, n % 2
        c[2 * (i + 3 * j + 6 * k) + m] = v
    return Fp24(c)


def fp24_to_relic(x):
    out = [0] * 24
    for n in range(24):
        i, j, k, m = n // 8, (n // 4) % 2, (n // 2) % 2, n % 2
        out[n] = x.c[2 * (i + 3 * j + 6 * k) + m]
    return out


# ---------------------------------------------------------------------------
# Curves: E: y^2 = x^3 + 1 over Fp, E': y^2 = x^3 + b' over Fp4 (D-type sextic
# twist, b' = 1/s). Affine points; None is the point at infinity. The code is
# generic over the coordinate field, which is a plain int mod P for E.
# ---------------------------------------------------------------------------


class Field:
    """Minimal adapter so the curve code is written once for Fp and Fp4."""

    def __init__(self, name, zero, one, add, sub, mul, neg, inv, from_int):
        self.name = name
        self.zero, self.one = zero, one
        self.add, self.sub, self.mul, self.neg, self.inv = add, sub, mul, neg, inv
        self.from_int = from_int


FP = Field(
    "Fp", 0, 1,
    lambda a, b: (a + b) % P, lambda a, b: (a - b) % P, lambda a, b: a * b % P,
    lambda a: -a % P, fp_inv, lambda n: n % P,
)
FP4 = Field(
    "Fp4", FP4_ZERO, FP4_ONE,
    lambda a, b: a + b, lambda a, b: a - b, lambda a, b: a * b,
    lambda a: -a, lambda a: a.inv(), lambda n: Fp4.from_fp(n),
)


class Curve:
    def __init__(self, field, b, name):
        self.F = field
        self.b = b
        self.name = name

    def rhs(self, x):
        F = self.F
        return F.add(F.mul(F.mul(x, x), x), self.b)

    def on_curve(self, pt):
        if pt is None:
            return True
        x, y = pt
        return self.F.mul(y, y) == self.rhs(x)

    def neg(self, pt):
        return None if pt is None else (pt[0], self.F.neg(pt[1]))

    def add(self, p1, p2):
        F = self.F
        if p1 is None:
            return p2
        if p2 is None:
            return p1
        x1, y1 = p1
        x2, y2 = p2
        if x1 == x2:
            if y1 == y2 and y1 != F.zero:
                lam = F.mul(F.mul(F.from_int(3), F.mul(x1, x1)), F.inv(F.add(y1, y1)))
            else:
                return None
        else:
            lam = F.mul(F.sub(y2, y1), F.inv(F.sub(x2, x1)))
        x3 = F.sub(F.sub(F.mul(lam, lam), x1), x2)
        y3 = F.sub(F.mul(lam, F.sub(x1, x3)), y1)
        return (x3, y3)

    def mul(self, pt, k):
        if k < 0:
            return self.mul(self.neg(pt), -k)
        acc = None
        for bit in bin(k)[2:]:
            acc = self.add(acc, acc)
            if bit == "1":
                acc = self.add(acc, pt)
        return acc


G1_CURVE = Curve(FP, 1, "E")
B2 = Fp4(FP2_ZERO, FP2_ONE).inv()  # b' = 1/s
G2_CURVE = Curve(FP4, B2, "E'")

# Generators: RELIC's (B24_P509), checked below to lie in the r-torsion.
G1_GEN = (
    0x118F08CEC4C82DCAA9C240B50EC60AAFF53DA181ABB24F4F1BB96C09C696DA1FFB1794746CF9A0582E5ED2ECB5689C3D57A6140EE29D099619C455279C82E2D3,
    0x086B48A4539E514DBD0754CFE03DDD7A76F9B894AF4F84F523D34D14880E62B69E0BF48700BE85CF53E15BA009DF292E06F4512EB44EB6D3C8BE9388E23BED96,
)
G2_GEN = (
    Fp4.from_coeffs([
        0x0927879267500F31E123685DFE56521992D6D0EEDE96F7EFA385466503C9AC6BB88BA1FA43B53E8B98E9E7834FEB83E1854EF3DC869FC9D41939FF7A1A3B90BB,
        0x11382FDD19D128C8C8C5CEE368EF3897D40035D21BC430B57262479DC3EA06277C7680ACE462DC3780E9140845D431E550106F15748785D7796A1063CFF2CA7F,
        0x122DBC587BBF831B166C137A1D87A5B3236F3A14022BBF90CA7ED890D3FD516E5B5196C7CBB4D77F10CEB26E17A6C9B6BB259BDB5DCCF3A5C4BD8CDA65154E75,
        0x0EFF036115647BC93867F07AF4B118021E1A6F14B13133571643B1066E1528811644E97E22CC6B9DA44B6BBA7D573230E4744D30AA22DD5C826606F4770590B2,
    ]),
    Fp4.from_coeffs([
        0x083EEC575FAACA96314A20B6F0304968DDB92C3E2547797B366A74C633C9D35BC52CA825CB1F026E5EA2F022DB7D391CF0EEEBDE10BE091BB957691D86FCF59C,
        0x0E2D3654331C73F199D85B944ABA15483C7AF9777AA75EB71883281CCB50B06C87CDB93717BE728509DBC323191747996D4373E80C9A86E84BD094D3F07A6222,
        0x02524E0F4325868A6DDCA6AD2BBAB86DE591215578610D034C30474ED2EF75C8A24B6C1FA06796BFF421FFBB99039AC007977B29C657836FE0560A5377FFBF9F,
        0x0EA98163611E033550F5221EECC454CB6AD046BD547C25D4B75ADA44137C794B8A9B2F2D908C573EA3568FC3467C28960FAB660E49DF297363F3DCA0C7E1D77B,
    ]),
)


def twist_order():
    """#E'(Fp4) for the sextic twist that carries the r-torsion."""
    # Traces over Fp^k by t_{k+1} = t t_k - p t_{k-1}.
    t0, t1 = 2, TRACE
    for _ in range(3):
        t0, t1 = t1, TRACE * t1 - P * t0
    t4 = t1
    # t4^2 - 4 p^4 = -3 f^2; the six twists have orders p^4 + 1 - (+-t4 +-3f)/2, ...
    f2 = (4 * P**4 - t4 * t4) // 3
    f = _isqrt(f2)
    assert f * f == f2
    for tr in ((t4 + 3 * f) // 2, (t4 - 3 * f) // 2, (-t4 + 3 * f) // 2, (-t4 - 3 * f) // 2):
        n = P**4 + 1 - tr
        if n % R == 0:
            return n
    raise AssertionError("no twist order divisible by r")


def _isqrt(n):
    x = 1 << ((n.bit_length() + 1) // 2)
    while True:
        y = (x + n // x) // 2
        if y >= x:
            return x
        x = y


N2 = twist_order()
H2 = N2 // R

# ---------------------------------------------------------------------------
# psi = untwist o Frobenius o twist on E'(Fp4):
#   untwist (x, y) -> (x t^2, y t^3) maps E' to E over Fp24 (t^6 = s, b' s = 1).
#   psi(x, y) = (x^p s^((p - 1)/3), y^p s^((p - 1)/2)), both factors in Fp4.
# ---------------------------------------------------------------------------

_S = Fp4(FP2_ZERO, FP2_ONE)
PSI_CX = _S ** ((P - 1) // 3)
PSI_CY = _S ** ((P - 1) // 2)


def psi(pt):
    if pt is None:
        return None
    return (pt[0].frob() * PSI_CX, pt[1].frob() * PSI_CY)


def psi_n(pt, n):
    for _ in range(n):
        pt = psi(pt)
    return pt


def clear_cofactor_g1(pt):
    """h_eff = 1 - z (RFC 9380 style; Piellard, ePrint 2022/352)."""
    return G1_CURVE.mul(pt, 1 - Z)


def clear_cofactor_g2(pt):
    """[z^3(z-1) - 1] P + [z^2(z-1)] psi(P) + [z(z-1)] psi^2(P) + [z-1] psi^3(P) + [2] psi^4(P).

    Budroni-Pintore style for k = 24, as in RELIC's ep4_mul_cof. Not equal to
    any fixed [h]P on all of E'(Fp4) (psi is not a scalar there), so this
    polynomial, with this psi, is the definition.
    """
    c = G2_CURVE
    t0 = c.mul(pt, Z - 1)
    t1 = c.mul(t0, Z)
    t2 = c.mul(t1, Z)
    t3 = c.mul(t2, Z)
    acc = c.add(c.add(t3, c.neg(pt)), psi(t2))
    acc = c.add(acc, psi_n(t1, 2))
    acc = c.add(acc, psi_n(t0, 3))
    return c.add(acc, psi_n(c.add(pt, pt), 4))


# The same polynomial with psi -> p. Clearing agrees with [H_EFF2] only on
# points where psi acts as [p] (e.g. G2); self_test() records that it does
# not on E'(Fp4) in general.
H_EFF2 = (Z**3 * (Z - 1) - 1) + Z**2 * (Z - 1) * P + Z * (Z - 1) * P**2 + (Z - 1) * P**3 + 2 * P**4

# ---------------------------------------------------------------------------
# Optimal ate pairing
# ---------------------------------------------------------------------------


def _line(lam, xt, yt, p_pt):
    """Line of slope lam (on E') through T = (xt, yt), untwisted, at P in E(Fp).

    Untwisted, T = (xt t^2, yt t^3) and the slope is lam * t, so
    l(P) = yP - lam xP t + (lam xt - yt) t^3.
    """
    xp, yp = p_pt
    c = lam * xt - yt
    lx = lam * (-xp)
    return Fp24.from_terms([
        (Fp2(yp), 0),
        (lx.a, 1), (lx.b, 7),
        (c.a, 3), (c.b, 9),
    ])


def miller_loop(p_pt, q_pt):
    """f_{z,Q}(P) up to factors in proper subfields (verticals are dropped)."""
    if p_pt is None or q_pt is None:
        return Fp24.one()
    f = Fp24.one()
    t = q_pt
    for bit in bin(abs(Z))[3:]:
        xt, yt = t
        lam = (xt * xt * 3) / (yt + yt)
        f = f.sqr() * _line(lam, xt, yt, p_pt)
        t = G2_CURVE.add(t, t)
        if bit == "1":
            xt, yt = t
            lam = (q_pt[1] - yt) / (q_pt[0] - xt)
            f = f * _line(lam, xt, yt, p_pt)
            t = G2_CURVE.add(t, q_pt)
    if Z < 0:
        f = f.inv()  # f_{-n,Q} = 1/(f_{n,Q} v_{nQ}); the vertical is killed by FE
    return f


FE_HARD = (P**8 - P**4 + 1) // R
assert FE_HARD * R == P**8 - P**4 + 1


def final_exp(f):
    """f^((p^24 - 1)/r) = f^((p^12 - 1)(p^4 + 1) * (p^8 - p^4 + 1)/r), hard part naive."""
    f = f.conj() * f.inv()  # ^(p^12 - 1)
    f = f.frob(4) * f  # ^(p^4 + 1)
    return f**FE_HARD


def pairing(p_pt, q_pt):
    return final_exp(miller_loop(p_pt, q_pt))


# ---------------------------------------------------------------------------
# RFC 9380 hashing
# ---------------------------------------------------------------------------

L_BYTES = 88  # ceil((ceil(log2 p) + k) / 8) with k = 192
assert L_BYTES == -(-(509 + 192) // 8)


def expand_message_xmd(msg, dst, len_in_bytes, h=hashlib.sha512):
    """RFC 9380 section 5.3.1. The suites use SHA-512: section 5.3.1 needs
    b_in_bytes >= 2k / 8, and k = 192 for BLS24-509, so SHA-256 (b = 256)
    is too short. h=hashlib.sha256 is kept only to cross-check RELIC's
    ep_map_dst, which is built on SHA-256."""
    b_in_bytes, s_in_bytes = h().digest_size, h().block_size
    ell = -(-len_in_bytes // b_in_bytes)
    assert ell <= 255 and len_in_bytes <= 65535 and 0 < len(dst) <= 255
    dst_prime = dst + bytes([len(dst)])
    z_pad = bytes(s_in_bytes)
    l_i_b_str = len_in_bytes.to_bytes(2, "big")
    msg_prime = z_pad + msg + l_i_b_str + b"\x00" + dst_prime
    b0 = h(msg_prime).digest()
    b1 = h(b0 + b"\x01" + dst_prime).digest()
    out = [b1]
    for i in range(2, ell + 1):
        prev = bytes(x ^ y for x, y in zip(b0, out[-1]))
        out.append(h(prev + bytes([i]) + dst_prime).digest())
    return b"".join(out)[:len_in_bytes]


def hash_to_field(msg, count, dst, m, h=hashlib.sha512):
    """Elements of Fp^m as coefficient lists in the basis (1, i, s, i s)."""
    uniform = expand_message_xmd(msg, dst, count * m * L_BYTES, h)
    out = []
    for i in range(count):
        e = []
        for j in range(m):
            off = L_BYTES * (j + i * m)
            e.append(int.from_bytes(uniform[off:off + L_BYTES], "big") % P)
        out.append(e)
    return out


def sgn0(coeffs):
    """RFC 9380 sgn0 for Fp^m, coefficients in the basis order above."""
    sign, zero = 0, 1
    for x in coeffs:
        sign |= zero & (x % 2)
        zero &= x == 0
    return sign


class MapField:
    """What the SvdW map needs from its field: Fp for G1, Fp4 for G2."""

    def __init__(self, F, is_square, sqrt, coeffs, from_coeffs):
        self.F = F
        self.is_square = is_square
        self.sqrt = sqrt
        self.coeffs = coeffs
        self.from_coeffs = from_coeffs


MAP_FP = MapField(FP, fp_is_square, fp_sqrt, lambda x: [x], lambda c: c[0] % P)
MAP_FP4 = MapField(FP4, fp4_is_square, fp4_sqrt, lambda x: x.coeffs(), Fp4.from_coeffs)


def find_z_svdw(curve, mf):
    """RFC 9380 appendix H.1 (A = 0)."""
    F = curve.F

    def g(x):
        return curve.rhs(x)

    def h(zc):
        return F.mul(F.neg(F.mul(F.from_int(3), F.mul(zc, zc))), F.inv(F.mul(F.from_int(4), g(zc))))

    ctr = 1
    while True:
        for zc in (F.from_int(ctr), F.from_int(-ctr)):
            if g(zc) == F.zero:
                continue
            if h(zc) == F.zero or not mf.is_square(h(zc)):
                continue
            if mf.is_square(g(zc)) or mf.is_square(g(F.mul(F.neg(zc), F.inv(F.from_int(2))))):
                return zc
        ctr += 1


class SvdW:
    """RFC 9380 section 6.6.1 / appendix F.1, for A = 0."""

    def __init__(self, curve, mf, z=None):
        F = curve.F
        self.curve, self.mf, self.F = curve, mf, F
        self.z = find_z_svdw(curve, mf) if z is None else z
        zz = self.z
        gz = curve.rhs(zz)
        three_z2 = F.mul(F.from_int(3), F.mul(zz, zz))  # 3 Z^2 + 4 A, A = 0
        self.c1 = gz
        self.c2 = F.mul(F.neg(zz), F.inv(F.from_int(2)))
        c3 = mf.sqrt(F.neg(F.mul(gz, three_z2)))
        if sgn0(mf.coeffs(c3)) == 1:
            c3 = F.neg(c3)
        self.c3 = c3
        self.c4 = F.mul(F.neg(F.mul(F.from_int(4), gz)), F.inv(three_z2))

    def __call__(self, u):
        F, curve, mf = self.F, self.curve, self.mf
        tv1 = F.mul(F.mul(u, u), self.c1)
        tv2 = F.add(F.one, tv1)
        tv1 = F.sub(F.one, tv1)
        tv3 = F.mul(tv1, tv2)
        tv3 = F.zero if tv3 == F.zero else F.inv(tv3)  # inv0
        tv4 = F.mul(F.mul(F.mul(u, tv1), tv3), self.c3)
        x1 = F.sub(self.c2, tv4)
        e1 = mf.is_square(curve.rhs(x1))
        x2 = F.add(self.c2, tv4)
        e2 = mf.is_square(curve.rhs(x2)) and not e1
        x3 = F.mul(F.mul(tv2, tv2), tv3)
        x3 = F.add(F.mul(F.mul(x3, x3), self.c4), self.z)
        x = x1 if e1 else (x2 if e2 else x3)
        y = mf.sqrt(curve.rhs(x))
        if sgn0(mf.coeffs(u)) != sgn0(mf.coeffs(y)):
            y = F.neg(y)
        return (x, y)


MAP_G1 = None  # built lazily (finding Z needs a few exponentiations)
MAP_G2 = None


def maps():
    global MAP_G1, MAP_G2
    if MAP_G1 is None:
        MAP_G1 = SvdW(G1_CURVE, MAP_FP)
        MAP_G2 = SvdW(G2_CURVE, MAP_FP4)
    return MAP_G1, MAP_G2


def hash_to_g1(msg, dst, svdw=None, h=hashlib.sha512):
    m = svdw or maps()[0]
    u = [MAP_FP.from_coeffs(c) for c in hash_to_field(msg, 2, dst, 1, h)]
    q0, q1 = m(u[0]), m(u[1])
    return clear_cofactor_g1(G1_CURVE.add(q0, q1)), u, q0, q1


def hash_to_g2(msg, dst):
    m = maps()[1]
    u = [MAP_FP4.from_coeffs(c) for c in hash_to_field(msg, 2, dst, 4)]
    q0, q1 = m(u[0]), m(u[1])
    return clear_cofactor_g2(G2_CURVE.add(q0, q1)), u, q0, q1


# ---------------------------------------------------------------------------
# Compressed serialization (ZCash/blst flags, big-endian)
#
#   byte 0, bit 7 (0x80): C, compressed; must be 1 (only this form is defined)
#   byte 0, bit 6 (0x40): I, infinity; then every other bit must be 0
#   byte 0, bit 5 (0x20): S, sign: 1 iff y is the lexicographically larger of
#                         {y, -y} in the serialization order below
#   G1: 64 bytes  = x (509 bits, big-endian; top 3 bits free for the flags)
#   G2: 256 bytes = x.b1 || x.b0 || x.a1 || x.a0 for x = (a0 + a1 i) + (b0 + b1 i) s,
#                   each 64 bytes big-endian (highest basis element first, the
#                   Fp4 analogue of ZCash's c1 || c0 for Fp2); flags in the
#                   first byte of x.b1.
#   Decoding rejects: wrong length, C = 0, I = 1 with S = 1 or a nonzero
#   payload, any coordinate >= p, x with no point on the curve, and points not
#   in the order-r subgroup. "Lexicographically larger" compares the
#   coordinates as integers in serialization order: for G1 y > p - y; for G2
#   the first coordinate (b1, b0, a1, a0) where y and -y differ decides.
# ---------------------------------------------------------------------------

G1_BYTES = 64
G2_BYTES = 4 * FP_BYTES


def _fp4_ser_order(x):
    return [x.b.c1, x.b.c0, x.a.c1, x.a.c0]


def _y_is_larger(ys):
    """ys: y's coordinates in serialization order."""
    for c in ys:
        if c != 0:
            return c > (P - 1) // 2
    return False


def g1_compress(pt):
    if pt is None:
        return bytes([0xC0]) + bytes(G1_BYTES - 1)
    out = bytearray(pt[0].to_bytes(FP_BYTES, "big"))
    out[0] |= 0x80 | (0x20 if _y_is_larger([pt[1]]) else 0)
    return bytes(out)


def g2_compress(pt):
    if pt is None:
        return bytes([0xC0]) + bytes(G2_BYTES - 1)
    out = bytearray(b"".join(c.to_bytes(FP_BYTES, "big") for c in _fp4_ser_order(pt[0])))
    out[0] |= 0x80 | (0x20 if _y_is_larger(_fp4_ser_order(pt[1])) else 0)
    return bytes(out)


class DecodeError(Exception):
    pass


def _decode_common(data, size):
    if len(data) != size:
        raise DecodeError("bad length")
    flags = data[0] & 0xE0
    if not flags & 0x80:
        raise DecodeError("compression flag not set")
    body = bytes([data[0] & 0x1F]) + data[1:]
    if flags & 0x40:
        if flags & 0x20 or any(body):
            raise DecodeError("non-canonical infinity")
        return None, None
    coords = [int.from_bytes(body[i:i + FP_BYTES], "big") for i in range(0, size, FP_BYTES)]
    if any(c >= P for c in coords):
        raise DecodeError("coordinate not canonical (>= p)")
    return coords, bool(flags & 0x20)


def g1_decompress(data):
    coords, sign = _decode_common(data, G1_BYTES)
    if coords is None:
        return None
    x = coords[0]
    y = fp_sqrt(G1_CURVE.rhs(x))
    if y is None:
        raise DecodeError("not on curve")
    if _y_is_larger([y]) != sign:
        y = -y % P
    pt = (x, y)
    if G1_CURVE.mul(pt, R) is not None:
        raise DecodeError("not in subgroup")
    return pt


def g2_decompress(data):
    coords, sign = _decode_common(data, G2_BYTES)
    if coords is None:
        return None
    b1, b0, a1, a0 = coords
    x = Fp4.from_coeffs([a0, a1, b0, b1])
    y = fp4_sqrt(G2_CURVE.rhs(x))
    if y is None:
        raise DecodeError("not on curve")
    if _y_is_larger(_fp4_ser_order(y)) != sign:
        y = -y
    pt = (x, y)
    if G2_CURVE.mul(pt, R) is not None:
        raise DecodeError("not in subgroup")
    return pt


# ---------------------------------------------------------------------------
# Deterministic PRNG shared with relic_kat.c
# ---------------------------------------------------------------------------

KAT_DOMAIN = b"navio-bls24-kat-v1"


def derive(label, idx, m):
    pre = KAT_DOMAIN + b"\x00" + label.encode() + b"\x00" + idx.to_bytes(4, "big")
    wide = b"".join(hashlib.sha256(pre + bytes([blk])).digest() for blk in range(3))
    return int.from_bytes(wide, "big") % m


# ---------------------------------------------------------------------------
# JSON helpers
# ---------------------------------------------------------------------------


def hx(v):
    return f"{v:0128x}"


def unhx(s):
    return int(s, 16)


def g1_to_json(pt):
    return "infinity" if pt is None else {"x": hx(pt[0]), "y": hx(pt[1])}


def g2_to_json(pt):
    if pt is None:
        return "infinity"
    return {"x": [hx(c) for c in pt[0].coeffs()], "y": [hx(c) for c in pt[1].coeffs()]}


def g1_from_json(j):
    return None if j == "infinity" else (unhx(j["x"]), unhx(j["y"]))


def g2_from_json(j):
    if j == "infinity":
        return None
    return (Fp4.from_coeffs([unhx(c) for c in j["x"]]), Fp4.from_coeffs([unhx(c) for c in j["y"]]))


def int_from_json(s):
    return -int(s[1:], 16) if s.startswith("-") else int(s, 16)


# ---------------------------------------------------------------------------
# Self-test and cross-check against RELIC
# ---------------------------------------------------------------------------


class Report:
    def __init__(self):
        self.failures = []
        self.lines = []

    def check(self, name, ok, detail=""):
        self.lines.append(f"  [{'ok' if ok else 'FAIL'}] {name}{(': ' + detail) if detail else ''}")
        if not ok:
            self.failures.append(name)

    def info(self, text):
        self.lines.append(f"  [info] {text}")

    def flush(self, title):
        print(title)
        for line in self.lines:
            print(line)
        sys.stdout.flush()
        self.lines = []


def self_test(rep):
    """Properties that do not need RELIC."""
    rep.check("G1 generator on E and of order r",
              G1_CURVE.on_curve(G1_GEN) and G1_CURVE.mul(G1_GEN, R) is None)
    rep.check("G2 generator on E' and of order r",
              G2_CURVE.on_curve(G2_GEN) and G2_CURVE.mul(G2_GEN, R) is None)
    rep.check("#E'(Fp4) = h2 r", N2 == H2 * R, f"h2 has {H2.bit_length()} bits")
    # untwist really maps E' into E over Fp24
    q = G2_GEN
    xu = fp4_to_fp24(q[0]) * Fp24.from_terms([(FP2_ONE, 2)])
    yu = fp4_to_fp24(q[1]) * Fp24.from_terms([(FP2_ONE, 3)])
    rep.check("untwist(G2) lies on E over Fp24", yu * yu == xu * xu * xu + Fp24.one())
    # Frobenius sanity: frob(t) == t^p
    tt = Fp24.from_terms([(FP2_ONE, 1)])
    rep.check("Fp24 Frobenius of t equals t^p", tt.frob() == tt**P)
    # psi is an endomorphism of E' with psi^2 - t psi + p = 0, acting as [p] on G2
    q2 = G2_CURVE.mul(G2_GEN, 12345)
    pts = [_g2_any(f"selftest.{i}") for i in range(2)]
    rep.check("psi(Q) == [p]Q on G2", psi(q2) == G2_CURVE.mul(q2, P % R))
    ok = all(G2_CURVE.on_curve(psi(pt)) and G2_CURVE.add(G2_CURVE.add(
        psi_n(pt, 2), G2_CURVE.neg(G2_CURVE.mul(psi(pt), TRACE))), G2_CURVE.mul(pt, P)) is None for pt in pts)
    rep.check("psi^2 - t psi + p == 0 on random points of E'(Fp4)", ok)
    scalar = sum(psi(pt) == G2_CURVE.mul(pt, P % N2) for pt in pts)
    rep.info(f"psi(P) == [p]P on {scalar}/{len(pts)} random points of E'(Fp4): psi is not a scalar off G2")
    # cofactor clearing
    any1 = [_g1_any(f"selftest.{i}") for i in range(2)]
    ok = all(G1_CURVE.mul(clear_cofactor_g1(pt), R) is None for pt in any1)
    rep.check("G1: (1 - z) maps E(Fp) into the r-torsion", ok)
    ok = all(G2_CURVE.mul(clear_cofactor_g2(pt), R) is None for pt in pts)
    rep.check("G2: psi-polynomial maps E'(Fp4) into the r-torsion", ok)
    rep.check("G2: on G2 the polynomial is [h_eff2], gcd(h_eff2, r) == 1 (does not kill G2)",
              clear_cofactor_g2(q2) == G2_CURVE.mul(q2, H_EFF2 % R) and _gcd(H_EFF2, R) == 1)
    same = sum(clear_cofactor_g2(pt) == G2_CURVE.mul(pt, H_EFF2 % N2) for pt in pts)
    rep.info(f"G2: psi-polynomial == [h_eff2] on {same}/{len(pts)} random points of E'(Fp4)")
    # pairing: non-degenerate and bilinear
    e11 = pairing(G1_GEN, G2_GEN)
    rep.check("e(G1, G2) != 1", e11 != Fp24.one())
    rep.check("e(G1, G2)^r == 1", e11**R == Fp24.one())
    e21 = pairing(G1_CURVE.mul(G1_GEN, 2), G2_GEN)
    e12 = pairing(G1_GEN, G2_CURVE.mul(G2_GEN, 2))
    rep.check("e(2 G1, G2) == e(G1, G2)^2 == e(G1, 2 G2)", e21 == e11.sqr() == e12)
    return e11


def _gcd(a, b):
    while b:
        a, b = b, a % b
    return abs(a)


def _g1_any(label):
    x = derive(label, 0, P)
    while True:
        y = fp_sqrt(G1_CURVE.rhs(x))
        if y is not None:
            return (x, y)
        x += 1


def _g2_any(label):
    c = [derive(label + f".{j}", 0, P) for j in range(4)]
    while True:
        x = Fp4.from_coeffs(c)
        y = fp4_sqrt(G2_CURVE.rhs(x))
        if y is not None:
            return (x, y)
        c[0] += 1


def cross_check(rep, kat, e11):
    c = kat["constants"]
    rep.check("p", int_from_json(c["p"]) == P)
    rep.check("r", int_from_json(c["r"]) == R)
    rep.check("z", int_from_json(c["z"]) == Z)
    rep.check("h1 = (z - 1)^2 / 3", int_from_json(c["h1"]) == H1)
    rep.check("h2 = #E'(Fp4) / r (computed from the trace)", int_from_json(c["h2"]) == H2)
    rep.check("E: a = 0, b = 1", unhx(c["g1_a"]) == 0 and unhx(c["g1_b"]) == 1)
    rep.check("E': a = 0, b' = 1/s",
              Fp4.from_coeffs([unhx(v) for v in c["g2_a"]]).is_zero()
              and Fp4.from_coeffs([unhx(v) for v in c["g2_b"]]) == B2)
    rep.check("twist type D", c["twist_type"] == "D")
    rep.check("G1 generator", g1_from_json(c["g1_gen"]) == G1_GEN)
    rep.check("G2 generator", g2_from_json(c["g2_gen"]) == G2_GEN)
    rep.check("psi constants (RELIC ep4_frb)",
              Fp4.from_coeffs([unhx(v) for v in c["ep4_frb_c0"]]) == PSI_CX
              and Fp4.from_coeffs([unhx(v) for v in c["ep4_frb_c1"]]) == PSI_CY)

    # field arithmetic
    ok = prng_ok = sqrt_same = sqrt_total = 0
    for i, v in enumerate(kat["fp"]):
        a, b = unhx(v["a"]), unhx(v["b"])
        prng_ok += b == derive("fp.b", i, P) and (i == 0 or a == derive("fp.a", i, P))
        good = ((a + b) % P == unhx(v["add"]) and (a - b) % P == unhx(v["sub"])
                and a * b % P == unhx(v["mul"]) and fp_inv(b) == unhx(v["inv_b"])
                and fp_is_square(a) == v["is_square_a"])
        if v["sqrt_a"] is not None:
            s = unhx(v["sqrt_a"])
            good = good and s * s % P == a
            sqrt_total += 1
            sqrt_same += s == fp_sqrt(a)
        ok += good
    rep.check("Fp add/sub/mul/inv/is_square/sqrt", ok == len(kat["fp"]), f"{ok}/{len(kat['fp'])}")
    rep.check("PRNG re-derivation (Fp samples)", prng_ok == len(kat["fp"]))
    rep.info(f"Fp sqrt: RELIC's root equals a^((p+1)/4) in {sqrt_same}/{sqrt_total} cases")

    ok = sqrt_same = sqrt_total = 0
    for v in kat["fp4"]:
        a = Fp4.from_coeffs([unhx(x) for x in v["a"]])
        b = Fp4.from_coeffs([unhx(x) for x in v["b"]])
        good = ((a * b).coeffs() == [unhx(x) for x in v["mul"]]
                and (a * a).coeffs() == [unhx(x) for x in v["sqr_a"]]
                and b.inv().coeffs() == [unhx(x) for x in v["inv_b"]]
                and a.frob().coeffs() == [unhx(x) for x in v["frob1_a"]]
                and fp4_is_square(a) == v["is_square_a"])
        if v["sqrt_a"] is not None:
            s = Fp4.from_coeffs([unhx(x) for x in v["sqrt_a"]])
            good = good and s * s == a
            sqrt_total += 1
            sqrt_same += s == fp4_sqrt(a)
        ok += good
    rep.check("Fp4 mul/sqr/inv/frob/is_square/sqrt", ok == len(kat["fp4"]), f"{ok}/{len(kat['fp4'])}")
    rep.info(f"Fp4 sqrt: RELIC's root equals this file's Tonelli-Shanks root in {sqrt_same}/{sqrt_total} cases "
             "(roots are only defined up to sign; encodings fix the sign explicitly)")

    ok = 0
    for i, v in enumerate(kat["fp24"]):
        a = fp24_from_relic([unhx(x) for x in v["a"]])
        b = fp24_from_relic([unhx(x) for x in v["b"]])
        prng = fp24_to_relic(a) == [derive(f"fp24.a.{n}", i, P) for n in range(24)]

        def same(x, key):
            return fp24_to_relic(x) == [unhx(y) for y in v[key]]

        good = (prng and same(a * b, "mul") and same(a.sqr(), "sqr_a") and same(a.inv(), "inv_a")
                and same(a.frob(), "frob1_a") and same(a.conj(), "conj_a"))
        ok += good
    rep.check("Fp24 mul/sqr/inv/frob/conj (RELIC tower order mapped to t-powers)",
              ok == len(kat["fp24"]), f"{ok}/{len(kat['fp24'])}")

    # groups
    for grp, curve, gen, from_json in (("g1", G1_CURVE, G1_GEN, g1_from_json),
                                       ("g2", G2_CURVE, G2_GEN, g2_from_json)):
        vs = kat[f"{grp}_mul"]
        ok = sum(curve.mul(gen, int_from_json(v["k"])) == from_json(v["kG"]) for v in vs)
        rep.check(f"{grp.upper()} scalar multiples of the generator", ok == len(vs), f"{ok}/{len(vs)}")
        vs = kat[f"{grp}_add"]
        ok = sum(curve.add(from_json(v["P"]), from_json(v["Q"])) == from_json(v["P+Q"]) for v in vs)
        rep.check(f"{grp.upper()} additions (incl. P+P, P-P, P+O)", ok == len(vs), f"{ok}/{len(vs)}")

    vs = kat["g1_clear_cofactor"]
    ok = sum(clear_cofactor_g1(g1_from_json(v["P"])) == g1_from_json(v["relic_ep_mul_cof"])
             and G1_CURVE.mul(g1_from_json(v["P"]), R) is not None for v in vs)
    rep.check("G1 cofactor clearing [1 - z] vs RELIC ep_mul_cof (inputs off G1)", ok == len(vs), f"{ok}/{len(vs)}")
    vs = kat["g2_psi"]
    ok = sum(psi(g2_from_json(v["P"])) == g2_from_json(v["relic_ep4_frb_1"]) for v in vs)
    rep.check("psi vs RELIC ep4_frb(P, 1)", ok == len(vs), f"{ok}/{len(vs)}")
    vs = kat["g2_clear_cofactor"]
    ok = sum(clear_cofactor_g2(g2_from_json(v["P"])) == g2_from_json(v["relic_ep4_mul_cof"])
             and G2_CURVE.mul(g2_from_json(v["P"]), R) is not None for v in vs)
    rep.check("G2 cofactor clearing (psi-polynomial) vs RELIC ep4_mul_cof (inputs off G2)",
              ok == len(vs), f"{ok}/{len(vs)}")

    # final exponentiation alone: find RELIC's exponent relative to (p^24 - 1)/r
    vs = kat["final_exp"]
    k_found = None
    for v in vs:
        f = fp24_from_relic([unhx(x) for x in v["f"]])
        mine = final_exp(f)
        relic = fp24_from_relic([unhx(x) for x in v["pp_exp_k24"]])
        k = _find_power(mine, relic)
        k_found = k if k_found in (None, k) else "inconsistent"
    rep.check("RELIC pp_exp_k24 == FE^k for one fixed small k", isinstance(k_found, int), f"k = {k_found}")
    rep.info(f"RELIC's final exponentiation is FE^{k_found}: exponent {k_found} * (p^24 - 1)/r "
             "(Hayashida-Hayasaka-Teruya hard part, which computes 3 * (p^8 - p^4 + 1)/r)")

    # pairings
    vs = kat["pairing"]
    ok_e = ok_m = 0
    for v in vs:
        a, b = int_from_json(v["a"]), int_from_json(v["b"])
        p_pt, q_pt = g1_from_json(v["P"]), g2_from_json(v["Q"])
        assert p_pt == G1_CURVE.mul(G1_GEN, a) and q_pt == G2_CURVE.mul(G2_GEN, b)
        e_relic = fp24_from_relic([unhx(x) for x in v["e"]])
        e_mine = e11 ** (a * b % R)  # bilinearity, checked against direct pairings below
        ok_e += e_mine**k_found == e_relic
        f_relic = fp24_from_relic([unhx(x) for x in v["miller_loop"]])
        ok_m += final_exp(f_relic) == e_mine
    rep.check(f"pairing: RELIC e(aG1, bG2) == (textbook e(G1, G2)^(ab))^{k_found}", ok_e == len(vs), f"{ok_e}/{len(vs)}")
    rep.check("RELIC Miller loop output, raised to (p^24 - 1)/r, == textbook pairing", ok_m == len(vs),
              f"{ok_m}/{len(vs)} (raw Miller values differ: RELIC scales lines by subfield factors)")
    # two direct (not bilinearity-derived) textbook pairings on random inputs
    for v in vs[-2:]:
        p_pt, q_pt = g1_from_json(v["P"]), g2_from_json(v["Q"])
        e_relic = fp24_from_relic([unhx(x) for x in v["e"]])
        rep.check(f"direct textbook pairing^{k_found} == RELIC (random a, b)", pairing(p_pt, q_pt) ** k_found == e_relic)

    # RELIC's RFC 9380-style hash to G1
    rm = kat["relic_map"]
    dst = rm["ep_map_dst_dst"].encode()
    m1, _ = maps()
    relic_z = unhx(c["g1_map_svdw_z"])
    # RELIC's ep_map_dst hashes with SHA-256 (its MD_MAP), so this cross-check
    # uses the SHA-256 expander; the suites of bls24_kat_h2c.json use SHA-512.
    rep.info(f"SvdW Z for G1: RFC 9380 H.1 gives {_small(m1.z)}, RELIC uses {_small(relic_z)}")
    ok_rfc = sum(hash_to_g1(v["msg"].encode(), dst, h=hashlib.sha256)[0] == g1_from_json(v["P"]) for v in rm["ep_map_dst"])
    relic_map = SvdW(G1_CURVE, MAP_FP, z=relic_z)
    ok_relz = sum(hash_to_g1(v["msg"].encode(), dst, relic_map, hashlib.sha256)[0] == g1_from_json(v["P"]) for v in rm["ep_map_dst"])
    n = len(rm["ep_map_dst"])
    if m1.z == relic_z:
        rep.check("RELIC ep_map_dst == RFC 9380 hash_to_G1", ok_rfc == n, f"{ok_rfc}/{n}")
    else:
        rep.check("RELIC ep_map_dst == this hash_to_G1 with RELIC's Z", ok_relz == n, f"{ok_relz}/{n}")
        rep.info(f"RELIC ep_map_dst vs RFC 9380 Z: {ok_rfc}/{n} equal (expected 0: different Z)")
    rep.info("relic_map.g1_map (SwiftEC) and relic_map.g2_map (RELIC's own a=0 map) are not RFC 9380; not compared")


def _small(x):
    x %= P
    return str(x) if x < 1 << 32 else f"-{P - x}" if P - x < 1 << 32 else hex(x)


def _find_power(base, target):
    for k in (1, -1, 3, -3, 2, -2, 6, -6, 9, -9):
        if base**k == target:
            return k
    return None


# ---------------------------------------------------------------------------
# Output: hash-to-curve and serialization vectors
# ---------------------------------------------------------------------------

MSGS = ["", "abc", "abcdef0123456789", "q128_" + "q" * 128, "a512_" + "a" * 512]
DSTS_G1 = ["QUUX-V01-CS02-with-BLS24509G1_XMD:SHA-512_SVDW_RO_",
           "BLS_SIG_BLS24509G1_XMD:SHA-512_SVDW_RO_POP_"]
DSTS_G2 = ["QUUX-V01-CS02-with-BLS24509G2_XMD:SHA-512_SVDW_RO_",
           "BLS_SIG_BLS24509G2_XMD:SHA-512_SVDW_RO_POP_"]


def fe_json(x):
    return hx(x) if isinstance(x, int) else [hx(c) for c in x.coeffs()]


def h2c_vectors(rep):
    m1, m2 = maps()
    out = {"G1": [], "G2": []}
    for dst in DSTS_G1:
        vecs = []
        for msg in MSGS:
            pt, u, q0, q1 = hash_to_g1(msg.encode(), dst.encode())
            assert G1_CURVE.on_curve(pt) and G1_CURVE.mul(pt, R) is None
            vecs.append({"msg": msg, "P": g1_to_json(pt), "u": [fe_json(x) for x in u],
                         "Q0": g1_to_json(q0), "Q1": g1_to_json(q1), "P_compressed": g1_compress(pt).hex()})
        out["G1"].append({"dst": dst, "vectors": vecs})
    for dst in DSTS_G2:
        vecs = []
        for msg in MSGS:
            pt, u, q0, q1 = hash_to_g2(msg.encode(), dst.encode())
            assert G2_CURVE.on_curve(pt) and G2_CURVE.mul(pt, R) is None
            vecs.append({"msg": msg, "P": g2_to_json(pt), "u": [fe_json(x) for x in u],
                         "Q0": g2_to_json(q0), "Q1": g2_to_json(q1), "P_compressed": g2_compress(pt).hex()})
        out["G2"].append({"dst": dst, "vectors": vecs})
    rep.check("hash_to_G1/G2 outputs are in the r-torsion", True)
    return out, m1, m2


def _set_flags(b, flags):
    b = bytearray(b)
    b[0] = (b[0] & 0x1F) | flags
    return bytes(b)


def serialization_vectors(rep, h2c):
    g1_valid = [("generator", G1_GEN), ("2 * generator", G1_CURVE.mul(G1_GEN, 2)),
                ("(r - 1) * generator", G1_CURVE.mul(G1_GEN, R - 1)), ("infinity", None)]
    g2_valid = [("generator", G2_GEN), ("2 * generator", G2_CURVE.mul(G2_GEN, 2)),
                ("(r - 1) * generator", G2_CURVE.mul(G2_GEN, R - 1)), ("infinity", None)]
    v1 = [{"name": n, "encoding": g1_compress(pt).hex(), "point": g1_to_json(pt)} for n, pt in g1_valid]
    v2 = [{"name": n, "encoding": g2_compress(pt).hex(), "point": g2_to_json(pt)} for n, pt in g2_valid]
    # sign-bit coverage: make sure both S = 0 and S = 1 occur
    rep.check("G1 valid vectors cover both sign bits", {bytes.fromhex(v["encoding"])[0] & 0x20 for v in v1[:3]} == {0, 0x20})
    rep.check("G2 valid vectors cover both sign bits", {bytes.fromhex(v["encoding"])[0] & 0x20 for v in v2[:3]} == {0, 0x20})

    gen1 = g1_compress(G1_GEN)
    gen2 = g2_compress(G2_GEN)
    inf1 = g1_compress(None)
    inf2 = g2_compress(None)
    # x values for "not on curve" and "not in subgroup"
    x_bad = 0
    while fp_sqrt(G1_CURVE.rhs(x_bad)) is not None:
        x_bad += 1
    x_nosub = 0  # (0, +-1) has order 3
    pt_nosub2 = _g2_any("serialize.notsubgroup")
    assert G2_CURVE.mul(pt_nosub2, R) is not None
    c = [0, 0, 0, 0]
    while fp4_sqrt(G2_CURVE.rhs(Fp4.from_coeffs(c))) is not None:
        c[0] += 1
    x_bad2 = Fp4.from_coeffs(c)

    def enc_x1(x, flags=0x80):
        return _set_flags(x.to_bytes(G1_BYTES, "big"), flags)

    def enc_x2(x, flags=0x80):
        return _set_flags(b"".join(v.to_bytes(FP_BYTES, "big") for v in _fp4_ser_order(x)), flags)

    i1 = [
        ("63 bytes", gen1[:-1], "bad length"),
        ("65 bytes", gen1 + b"\x00", "bad length"),
        ("compression flag clear", _set_flags(gen1, gen1[0] & 0x60), "compression flag not set"),
        ("infinity with sign bit", _set_flags(inf1, 0xE0), "non-canonical infinity"),
        ("infinity with nonzero x", inf1[:-1] + b"\x01", "non-canonical infinity"),
        ("infinity flag without compression flag", _set_flags(inf1, 0x40), "compression flag not set"),
        ("x = p", enc_x1(P), "coordinate not canonical (>= p)"),
        ("x = p + generator.x", None, "coordinate not canonical (>= p)"),
        (f"x = {x_bad}: x^3 + 1 not a square", enc_x1(x_bad), "not on curve"),
        ("x = 0: (0, 1) has order 3", enc_x1(x_nosub), "not in subgroup"),
        ("x = -1: (-1, 0) has order 2", enc_x1(P - 1), "not in subgroup"),
    ]
    if G1_GEN[0] + P < 1 << 509:
        i1[7] = ("x = p + generator.x", enc_x1(G1_GEN[0] + P, gen1[0] & 0xE0), "coordinate not canonical (>= p)")
    else:
        i1.pop(7)
    i2 = [
        ("255 bytes", gen2[:-1], "bad length"),
        ("compression flag clear", _set_flags(gen2, gen2[0] & 0x60), "compression flag not set"),
        ("infinity with sign bit", _set_flags(inf2, 0xE0), "non-canonical infinity"),
        ("infinity with nonzero x", inf2[:-1] + b"\x01", "non-canonical infinity"),
        ("x.b1 = p", _set_flags(P.to_bytes(FP_BYTES, "big") + gen2[FP_BYTES:], 0x80), "coordinate not canonical (>= p)"),
        ("x.a0 = p (last limb)", _set_flags(gen2[:3 * FP_BYTES] + P.to_bytes(FP_BYTES, "big"), gen2[0] & 0xE0),
         "coordinate not canonical (>= p)"),
        ("x has no point on E'", enc_x2(x_bad2), "not on curve"),
        ("point on E' off G2", g2_compress(pt_nosub2), "not in subgroup"),
    ]
    inv1, inv2 = [], []
    for name, enc, why in i1:
        try:
            g1_decompress(enc)
            got = None
        except DecodeError as e:
            got = str(e)
        rep.check(f"G1 invalid '{name}' rejected as '{why}'", got == why, f"got {got!r}")
        inv1.append({"name": name, "encoding": enc.hex(), "error": why})
    for name, enc, why in i2:
        try:
            g2_decompress(enc)
            got = None
        except DecodeError as e:
            got = str(e)
        rep.check(f"G2 invalid '{name}' rejected as '{why}'", got == why, f"got {got!r}")
        inv2.append({"name": name, "encoding": enc.hex(), "error": why})
    ok = all(g1_decompress(bytes.fromhex(v["encoding"])) == g1_from_json(v["point"]) for v in v1)
    ok = ok and all(g2_decompress(bytes.fromhex(v["encoding"])) == g2_from_json(v["point"]) for v in v2)
    for grp in h2c["G1"]:
        ok = ok and all(g1_decompress(bytes.fromhex(v["P_compressed"])) == g1_from_json(v["P"]) for v in grp["vectors"])
    for grp in h2c["G2"]:
        ok = ok and all(g2_decompress(bytes.fromhex(v["P_compressed"])) == g2_from_json(v["P"]) for v in grp["vectors"])
    rep.check("valid encodings round-trip (incl. hash outputs)", ok)
    return {"G1": {"valid": v1, "invalid": inv1}, "G2": {"valid": v2, "invalid": inv2}}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--relic", help="bls24_kat_relic.json to cross-check against")
    ap.add_argument("--out", help="write the hash-to-curve / serialization vectors here")
    args = ap.parse_args()

    t_start = time.time()
    rep = Report()
    e11 = self_test(rep)
    rep.flush(f"self-test ({time.time() - t_start:.1f}s)")
    if args.relic:
        t0 = time.time()
        with open(args.relic, encoding="utf-8") as f:
            kat = json.load(f)
        cross_check(rep, kat, e11)
        rep.flush(f"cross-check against {args.relic} ({time.time() - t0:.1f}s)")
    if args.out:
        t0 = time.time()
        h2c, m1, m2 = h2c_vectors(rep)
        ser = serialization_vectors(rep, h2c)
        doc = {
            "description": "BLS24-509 hash-to-curve (RFC 9380, Shallue-van de Woestijne) and point-encoding "
                           "vectors from contrib/curve-eval/bls24_ref.py (independent pure-Python reference); "
                           "regenerate with contrib/curve-eval/gen_bls24_kats.sh.",
            "encoding": {
                "fp": "64-byte big-endian hex",
                "fp4": "[a0, a1, b0, b1] = (a0 + a1 i) + (b0 + b1 i) s; i^2 = -1, s^2 = 1 + i (RELIC's tower)",
                "g1": "affine {x, y}", "g2": "affine {x, y} over Fp4 on E': y^2 = x^3 + 1/s",
            },
            "suite": {
                "expand_message": "expand_message_xmd(SHA-512), b_in_bytes = 64, s_in_bytes = 128 (SHA-256 would violate RFC 9380 section 5.3.1, b_in_bytes >= 2k/8 with k = 192)",
                "L": L_BYTES,
                "L_note": "ceil((ceil(log2 p) + k) / 8) with k = 192",
                "hash_to_field": "count = 2; G1: m = 1; G2: m = 4, element j of u_i is uniform[L*(j + i*m) : L*(j + 1 + i*m)] "
                                 "mod p and is the coefficient of basis element j in (1, i, s, i s), i.e. the fp4 order above",
                "sgn0": "RFC 9380 sgn0 over the same coefficient order (parity of the first nonzero coefficient)",
                "map": "RFC 9380 section 6.6.1 Shallue-van de Woestijne (appendix F.1 straight-line), A = 0",
                "svdw_z_g1": fe_json(m1.z), "svdw_z_g2": fe_json(m2.z),
                "svdw_c3_g1": fe_json(m1.c3), "svdw_c3_g2": fe_json(m2.c3),
                "z_note": "Z from RFC 9380 appendix H.1 (tries 1, -1, 2, -2, ... as elements of Fp). "
                          "For G1 this is Z = 2, the same Z RELIC's ep_map_dst finds; RELIC's ep_map_dst (SHA-256) "
                          "equals this hash_to_G1 with the SHA-256 expander (checked by bls24_ref.py --relic).",
                "clear_cofactor_g1": "multiply by h_eff = 1 - z = " + hex(1 - Z),
                "clear_cofactor_g2": "[z^3(z-1) - 1]P + [z^2(z-1)]psi(P) + [z(z-1)]psi^2(P) + [z-1]psi^3(P) + [2]psi^4(P), "
                                     "psi(x, y) = (x^p * s^((p-1)/3), y^p * s^((p-1)/2)); identical to RELIC ep4_mul_cof. "
                                     "This is not a fixed scalar multiplication on E'(Fp4) (psi acts as [p] only on G2), "
                                     "so it must be evaluated as written.",
                "output": "P = clear_cofactor(Q0 + Q1), Qi = map_to_curve(u[i])",
            },
            "serialization": {
                "format": "ZCash/blst compressed. byte0 bit7 = compressed (must be 1), bit6 = infinity, "
                          "bit5 = sign (y lexicographically larger than -y). G1: 64 bytes = x big-endian. "
                          "G2: 256 bytes = x.b1 || x.b0 || x.a1 || x.a0, each 64 bytes big-endian "
                          "(x = (a0 + a1 i) + (b0 + b1 i) s). Lexicographic order compares coordinates in "
                          "that serialization order, each as an integer in [0, p).",
                "infinity": "0xc0 followed by zeros; any other bit set is invalid",
                "decode_checks": "length; compression bit; canonical infinity; every coordinate < p; x on curve; "
                                 "point in the order-r subgroup",
                "errors": ["bad length", "compression flag not set", "non-canonical infinity",
                           "coordinate not canonical (>= p)", "not on curve", "not in subgroup"],
            },
            "hash_to_curve": h2c,
            "points": ser,
        }
        with open(args.out, "w", encoding="utf-8") as f:
            json.dump(doc, f, indent=1)
            f.write("\n")
        rep.flush(f"vectors -> {args.out} ({time.time() - t0:.1f}s)")
    print(f"total {time.time() - t_start:.1f}s")
    if rep.failures:
        print(f"{len(rep.failures)} FAILED: " + "; ".join(rep.failures))
        return 1
    print("all checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
