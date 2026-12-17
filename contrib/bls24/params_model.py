#!/usr/bin/env python3
# Copyright (c) 2026 The Navio Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Slow, readable reference model of BLS24-509 as defined by RELIC (B24_P509).

Used to derive and document every constant in src/bls24/params.h, and as an
independent cross-check of the C++ implementation. Pure Python, no deps.

Tower (identical to RELIC with FP_QNRES, p = 3 mod 8):
  Fp2  = Fp[i]  / (i^2 + 1)
  Fp4  = Fp2[v] / (v^2 - (1 + i))
  Fp8  = Fp4[w] / (w^2 - v)
  Fp24 = Fp8[t] / (t^3 - w)
Internally Fp24 is modelled as Fp2[u]/(u^12 - xi), xi = 1 + i, with u = t:
RELIC coefficient c[a][b][c][l] (a: t-power, b: w-power, c: v-power, l: Fp2
coefficient) is the Fp2 coefficient of u^(a + 3b + 6c).
"""

z = -(2**51) - 2**28 + 2**11 - 1
r = z**8 - z**4 + 1
p = (z - 1)**2 * r // 3 + z
t = z + 1
assert (z - 1)**2 * r % 3 == 0
h1 = (z - 1)**2 // 3
assert p + 1 - t == h1 * r

def inv(a, m=p):
    return pow(a, -1, m)

# ---- Fp2 ------------------------------------------------------------------
class F2:
    __slots__ = ("a", "b")
    def __init__(s, a, b=0): s.a = a % p; s.b = b % p
    def __add__(s, o): return F2(s.a + o.a, s.b + o.b)
    def __sub__(s, o): return F2(s.a - o.a, s.b - o.b)
    def __neg__(s): return F2(-s.a, -s.b)
    def __mul__(s, o):
        if isinstance(o, int): return F2(s.a * o, s.b * o)
        return F2(s.a * o.a - s.b * o.b, s.a * o.b + s.b * o.a)
    def __eq__(s, o): return s.a == o.a and s.b == o.b
    def conj(s): return F2(s.a, -s.b)
    def inv(s):
        n = inv((s.a * s.a + s.b * s.b) % p)
        return F2(s.a * n, -s.b * n)
    def is_zero(s): return s.a == 0 and s.b == 0
    def __pow__(s, e):
        r_ = F2(1); b = s
        while e:
            if e & 1: r_ = r_ * b
            b = b * b; e >>= 1
        return r_
    def __repr__(s): return "F2(%x, %x)" % (s.a, s.b)

XI = F2(1, 1)

# ---- Fp4 = Fp2[v]/(v^2 - xi) ----------------------------------------------
class F4:
    __slots__ = ("a", "b")
    def __init__(s, a, b=None): s.a = a; s.b = b if b is not None else F2(0)
    def __add__(s, o): return F4(s.a + o.a, s.b + o.b)
    def __sub__(s, o): return F4(s.a - o.a, s.b - o.b)
    def __neg__(s): return F4(-s.a, -s.b)
    def __mul__(s, o):
        if isinstance(o, int): return F4(s.a * o, s.b * o)
        return F4(s.a * o.a + s.b * o.b * XI, s.a * o.b + s.b * o.a)
    def __eq__(s, o): return s.a == o.a and s.b == o.b
    def is_zero(s): return s.a.is_zero() and s.b.is_zero()
    def inv(s):
        n = (s.a * s.a - s.b * s.b * XI).inv()
        return F4(s.a * n, -(s.b * n))
    def __pow__(s, e):
        r_ = F4(F2(1)); b = s
        while e:
            if e & 1: r_ = r_ * b
            b = b * b; e >>= 1
        return r_
    def coeffs(s): return [s.a.a, s.a.b, s.b.a, s.b.b]

def F4c(c): return F4(F2(c[0], c[1]), F2(c[2], c[3]))

# ---- Fp24 = Fp2[u]/(u^12 - xi) --------------------------------------------
def relic_index(a, b, c):
    return a + 3 * b + 6 * c

class F24:
    def __init__(s, c=None): s.c = c if c is not None else [F2(0) for _ in range(12)]
    @staticmethod
    def one():
        x = F24(); x.c[0] = F2(1); return x
    def __mul__(s, o):
        acc = [F2(0) for _ in range(23)]
        for i in range(12):
            if s.c[i].is_zero(): continue
            for j in range(12):
                acc[i + j] = acc[i + j] + s.c[i] * o.c[j]
        res = acc[:12]
        for k in range(12, 23):
            res[k - 12] = res[k - 12] + acc[k] * XI
        return F24(res)
    def __eq__(s, o): return all(x == y for x, y in zip(s.c, o.c))
    def conj12(s):
        # x^(p^12): u^(p^12) = -u (u^(p^12-1) = xi^((p^12-1)/12) = -1)
        return F24([s.c[e] if e % 2 == 0 else -s.c[e] for e in range(12)])
    def frob(s, k=1):
        res = [F2(0) for _ in range(12)]
        pk = p**k
        for e in range(12):
            ce = s.c[e] if k % 2 == 0 else s.c[e].conj()
            q, rem = divmod(e * pk, 12)
            res[rem] = ce * FROB_CACHE(k, e)
        return F24(res)
    def __pow__(s, e):
        r_ = F24.one(); b = s
        while e:
            if e & 1: r_ = r_ * b
            b = b * b; e >>= 1
        return r_
    def inv(s):
        # a^-1 = a^(p^24 - 2): slow but simple
        return s ** (p**24 - 2)
    def relic_coeffs(s):
        out = []
        for a in range(3):
            for b in range(2):
                for c in range(2):
                    x = s.c[relic_index(a, b, c)]
                    out += [x.a, x.b]
        return out
    @staticmethod
    def from_relic(v):
        x = F24(); n = 0
        for a in range(3):
            for b in range(2):
                for c in range(2):
                    x.c[relic_index(a, b, c)] = F2(v[n], v[n + 1]); n += 2
        return x

_frob = {}
def FROB_CACHE(k, e):
    if (k, e) not in _frob:
        _frob[(k, e)] = XI ** ((e * p**k) // 12)
    return _frob[(k, e)]

# ---- curves -----------------------------------------------------------------
G1 = (0x118F08CEC4C82DCAA9C240B50EC60AAFF53DA181ABB24F4F1BB96C09C696DA1FFB1794746CF9A0582E5ED2ECB5689C3D57A6140EE29D099619C455279C82E2D3,
      0x86B48A4539E514DBD0754CFE03DDD7A76F9B894AF4F84F523D34D14880E62B69E0BF48700BE85CF53E15BA009DF292E06F4512EB44EB6D3C8BE9388E23BED96)
G2X = F4c([0x0927879267500F31E123685DFE56521992D6D0EEDE96F7EFA385466503C9AC6BB88BA1FA43B53E8B98E9E7834FEB83E1854EF3DC869FC9D41939FF7A1A3B90BB,
           0x11382FDD19D128C8C8C5CEE368EF3897D40035D21BC430B57262479DC3EA06277C7680ACE462DC3780E9140845D431E550106F15748785D7796A1063CFF2CA7F,
           0x122DBC587BBF831B166C137A1D87A5B3236F3A14022BBF90CA7ED890D3FD516E5B5196C7CBB4D77F10CEB26E17A6C9B6BB259BDB5DCCF3A5C4BD8CDA65154E75,
           0x0EFF036115647BC93867F07AF4B118021E1A6F14B13133571643B1066E1528811644E97E22CC6B9DA44B6BBA7D573230E4744D30AA22DD5C826606F4770590B2])
G2Y = F4c([0x083EEC575FAACA96314A20B6F0304968DDB92C3E2547797B366A74C633C9D35BC52CA825CB1F026E5EA2F022DB7D391CF0EEEBDE10BE091BB957691D86FCF59C,
           0x0E2D3654331C73F199D85B944ABA15483C7AF9777AA75EB71883281CCB50B06C87CDB93717BE728509DBC323191747996D4373E80C9A86E84BD094D3F07A6222,
           0x02524E0F4325868A6DDCA6AD2BBAB86DE591215578610D034C30474ED2EF75C8A24B6C1FA06796BFF421FFBB99039AC007977B29C657836FE0560A5377FFBF9F,
           0x0EA98163611E033550F5221EECC454CB6AD046BD547C25D4B75ADA44137C794B8A9B2F2D908C573EA3568FC3467C28960FAB660E49DF297363F3DCA0C7E1D77B])
B = 1
# D-type twist: E': y^2 = x^3 + B/v, i.e. b' = (1/xi) v.
B2 = F4(F2(0), XI.inv())
assert B2.coeffs() == [0, 0, 0xAAAAB7FFF9CE54DFE76F95A7CE0767B65C56424AE8C3F4619750081F008485DB13742DFBE0C507867E5AE3038DD69E97731DE83B746C980509E88C6DC5FE956,
                       0xAAAAB7FFF9CE54DFE76F95A7CE0767B65C56424AE8C3F4619750081F008485DB13742DFBE0C507867E5AE3038DD69E97731DE83B746C980509E88C6DC5FE955]
H2 = 0x32916E9E0188E2252DA44F42F6DC0E90A66E8C7AFA49D50688A07F362BA18A01F6D9317009D55DAF8CFA9159E35E2736DA6417B31C8550DFC6CD766340D92AB85D629676E78E12D5E76AB9FAC536661EEA6615242264E5F6B46EBA0F95191CD226B0CB144CEC686A846DE323CBE0244A3B6E5FFE49BD01599F13AD869FF3DA2E5551FD9C2D885EF8FB95EB7FFD5460EC84FA36A569BCB5BBBC5A21B025CECEEAD08540C0ACCB87D9136ECB9C2CEDC2D465831D76AC3551EE87BCA06B751C18699A1424FF71E791EB953FA79

# --- generic affine EC over a field class ------------------------------------
def ec_add(P, Q, zero, three):
    if P is None: return Q
    if Q is None: return P
    x1, y1 = P; x2, y2 = Q
    if x1 == x2:
        if y1 == y2 and not (y1 == 0 if isinstance(y1, int) else y1.is_zero()):
            lam = (x1 * x1 * 3) * ((y1 * 2).inv() if hasattr(y1, 'inv') else inv(y1 * 2))
        else:
            return None
    else:
        lam = (y2 - y1) * ((x2 - x1).inv() if hasattr(x1, 'inv') else inv(x2 - x1))
    if isinstance(x1, int):
        lam %= p
        x3 = (lam * lam - x1 - x2) % p
        return (x3, (lam * (x1 - x3) - y1) % p)
    x3 = lam * lam - x1 - x2
    return (x3, lam * (x1 - x3) - y1)

def ec_mul(P, k, zero=0):
    if k < 0:
        k = -k
        P = (P[0], (-P[1]) % p if isinstance(P[1], int) else -P[1])
    R = None
    while k:
        if k & 1: R = ec_add(R, P, zero, 3)
        P = ec_add(P, P, zero, 3)
        k >>= 1
    return R

def on_g1(P):
    x, y = P
    return (y * y - x * x * x - B) % p == 0

def on_g2(P):
    x, y = P
    return y * y == x * x * x + B2

if __name__ == "__main__":
    import sys
    print("p =", hex(p), p.bit_length())
    print("r =", hex(r), r.bit_length())
    assert on_g1(G1) and on_g2((G2X, G2Y))
    assert ec_mul(G1, r) is None
    print("G1 ok")
