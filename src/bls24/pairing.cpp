// Copyright (c) 2026 The Navio Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bls24/pairing.h>

#include <vector>

BLS24_NS_BEGIN

namespace {

//! Signed binary NAF of |z| = 2^51 + 2^28 - 2^11 + 1, least significant
//! digit first, with RELIC's fix-up (a leading -1 at index 0 becomes 1, -1;
//! not triggered for this z).
const std::vector<int8_t>& z_naf()
{
    static const std::vector<int8_t> naf = [] {
        std::vector<int8_t> d;
        uint64_t k = params::kZAbs;
        while (k) {
            int8_t di = 0;
            if (k & 1) {
                di = (int8_t)(2 - (int)(k & 3));
                k = di > 0 ? k - 1 : k + 1;
            }
            d.push_back(di);
            k >>= 1;
        }
        return d;
    }();
    return naf;
}

struct G2Proj {
    Fp4 X, Y, Z;
};

struct Line {
    Fp4 l00, l01, l11;
};

//! RELIC pp_dbl_k24_projc_lazyr, D-type. xp3 = 3 x_P, nyp = -y_P.
Line dbl_step(G2Proj& T, const Fp& xp3, const Fp& nyp)
{
    const Fp4 A = T.X.sqr();
    const Fp4 B = T.Y.sqr();
    const Fp4 C = T.Z.sqr();
    const Fp4 D = G2Traits::mul_b3(C); // 3 b' C
    const Fp4 E = (T.X + T.Y).sqr() - A - B;
    const Fp4 F = (T.Y + T.Z).sqr() - B - C;
    const Fp4 G = D.dbl() + D;
    const Fp4 X3 = E * (B - G);
    const Fp4 D2 = D.dbl();
    const Fp4 D2s = D2.sqr();
    const Fp4 Y3 = (B + G).sqr() - (D2s.dbl() + D2s);
    const Fp4 Z3 = (B.dbl().dbl()) * F;
    T = {X3, Y3, Z3};
    Line l;
    l.l00 = (D - B).mul_v();
    l.l11 = A.mul_fp(xp3);
    l.l01 = F.mul_fp(nyp);
    return l;
}

//! RELIC pp_add_k24_projc_lazyr, D-type, with Q affine.
Line add_step(G2Proj& T, const Fp4& qx, const Fp4& qy, const Fp& xp, const Fp& yp)
{
    const Fp4 Bt = T.X - qx * T.Z;
    const Fp4 At = T.Y - qy * T.Z;
    const Fp4 D = Bt.sqr();
    const Fp4 G = T.X * D;
    const Fp4 E = D * Bt;
    const Fp4 F = E + At.sqr() * T.Z;
    const Fp4 H = F - G - G;
    const Fp4 Y3 = At * (G - H) - T.Y * E;
    const Fp4 X3 = Bt * H;
    const Fp4 Z3 = T.Z * E;
    T = {X3, Y3, Z3};
    Line l;
    l.l11 = At.mul_fp(-xp);
    l.l00 = (qx * At - qy * Bt).mul_v();
    l.l01 = Bt.mul_fp(yp);
    return l;
}

} // namespace

Fp24 miller_loop(std::span<const G1> Ps, std::span<const G2> Qs)
{
    struct Pair {
        Fp xp, yp, xp3, nyp;
        Fp4 qx, qy, nqy;
        G2Proj T;
    };
    std::vector<Pair> pairs;
    // Fail closed: mismatched lengths, degenerate triples (0 : 0 : 0) and
    // off-curve inputs give 0, which no final exponentiation maps to 1.
    if (Ps.size() != Qs.size()) return Fp24::zero();
    const size_t n = Ps.size();
    pairs.reserve(n);
    for (size_t i = 0; i < n; ++i) {
        if (!Ps[i].is_on_curve() || !Qs[i].is_on_curve()) return Fp24::zero();
        if (Ps[i].is_infinity() || Qs[i].is_infinity()) continue;
        Fp xp, yp;
        Fp4 qx, qy;
        if (!Ps[i].to_affine(xp, yp) || !Qs[i].to_affine(qx, qy)) return Fp24::zero();
        Pair pr;
        pr.xp = xp;
        pr.yp = yp;
        pr.xp3 = xp.dbl() + xp;
        pr.nyp = -yp;
        pr.qx = qx;
        pr.qy = qy;
        pr.nqy = -qy;
        pr.T = {qx, qy, Fp4::one()};
        pairs.push_back(pr);
    }
    Fp24 f = Fp24::one();
    if (pairs.empty()) return f;
    const auto& s = z_naf();
    const size_t len = s.size();
    bool first = true;
    auto step = [&](int digit) {
        for (auto& pr : pairs) {
            const Line l = dbl_step(pr.T, pr.xp3, pr.nyp);
            f = f.mul_line(l.l00, l.l01, l.l11);
        }
        (void)first;
        if (digit != 0) {
            for (auto& pr : pairs) {
                const Line l = add_step(pr.T, pr.qx, digit > 0 ? pr.qy : pr.nqy, pr.xp, pr.yp);
                f = f.mul_line(l.l00, l.l01, l.l11);
            }
        }
    };
    // top digit s[len-1] = 1 is the initial T = Q
    for (size_t i = len - 1; i-- > 0;) {
        if (!first) f = f.sqr();
        first = false;
        step(s[i]);
    }
    if (params::kZNegative) f = f.conj();
    return f;
}

namespace {

// Karabina's compressed squaring. Over Fp4, Fp24 = Fp4[s]/(s^6 - v) with
// s = t (t^6 = w^2 = v), and the cyclotomic subgroup G_{Phi_24(p)} is
// G_{Phi_6(p^4)}: the same structure as BLS12's Fp12 over Fp2, so the
// formulas of Aranha-Karabina-Longa-Gebotys-Lopez (2011) carry over with
// xi -> v. Their g0..g5 are the coefficients of s^0, s^3, s^1, s^4, s^2,
// s^5, i.e. c0.c0, c0.c1, c1.c0, c1.c1, c2.c0, c2.c1. g2..g5 determine g
// and square among themselves in 6 Fp4 squarings, against 3 Fp8
// squarings for Granger-Scott.
struct CompressedGt {
    Fp4 g2, g3, g4, g5;
};

CompressedGt compress(const Fp24& f) { return {f.c1.c0, f.c1.c1, f.c2.c0, f.c2.c1}; }

CompressedGt compressed_sqr(const CompressedGt& g)
{
    const Fp4 t0 = g.g4.sqr(), t1 = g.g5.sqr();
    const Fp4 b45 = (g.g4 + g.g5).sqr() - t0 - t1; // 2 g4 g5
    const Fp4 t2 = g.g2.sqr(), t3 = g.g3.sqr();
    const Fp4 b23 = (g.g2 + g.g3).sqr() - t2 - t3; // 2 g2 g3
    const Fp4 a45 = t0 + t1.mul_v(), a23 = t2 + t3.mul_v();
    CompressedGt h;
    h.g2 = g.g2.dbl() + (b45.dbl() + b45).mul_v();        // 2 (g2 + 3 v g4 g5)
    h.g3 = (a45.dbl() + a45) - g.g3.dbl();               // 3 (g4^2 + v g5^2) - 2 g3
    h.g4 = (a23.dbl() + a23) - g.g4.dbl();               // 3 (g2^2 + v g3^2) - 2 g4
    h.g5 = g.g5.dbl() + (b23.dbl() + b23);               // 2 (g5 + 3 g2 g3)
    return h;
}

//! Recovers the full elements, sharing one inversion (public data).
void decompress_all(const std::vector<CompressedGt>& in, std::vector<Fp24>& out)
{
    const size_t n = in.size();
    std::vector<Fp4> num(n), den(n), pre(n);
    for (size_t k = 0; k < n; ++k) {
        const CompressedGt& g = in[k];
        if (!g.g2.is_zero()) { // g1 = (v g5^2 + 3 g4^2 - 2 g3) / (4 g2)
            const Fp4 g4s = g.g4.sqr();
            num[k] = g.g5.sqr().mul_v() + g4s.dbl() + g4s - g.g3.dbl();
            den[k] = g.g2.dbl().dbl();
        } else if (!g.g3.is_zero()) { // g1 = 2 g4 g5 / g3
            num[k] = (g.g4 * g.g5).dbl();
            den[k] = g.g3;
        } else { // only the identity has g2 = g3 = 0 here
            num[k] = Fp4::zero();
            den[k] = Fp4::one();
        }
    }
    Fp4 acc = Fp4::one();
    for (size_t k = 0; k < n; ++k) {
        pre[k] = acc;
        acc = acc * den[k];
    }
    Fp4 inv = acc.inv_vartime();
    out.resize(n);
    for (size_t k = n; k-- > 0;) {
        const Fp4 g1 = num[k] * (inv * pre[k]);
        inv = inv * den[k];
        const CompressedGt& g = in[k];
        // g0 = v (2 g1^2 + g2 g5 - 3 g3 g4) + 1
        const Fp4 g34 = g.g3 * g.g4;
        const Fp4 g0 = (g1.sqr().dbl() + g.g2 * g.g5 - g34.dbl() - g34).mul_v() + Fp4::one();
        out[k] = {Fp8{g0, g1}, Fp8{g.g2, g.g3}, Fp8{g.g4, g.g5}};
    }
}

} // namespace

Fp24 gt_pow_z(const Fp24& f)
{
    // f^|z| = prod_i f^(d_i 2^i) over the NAF digits: compressed squarings
    // up to the top digit, the powers at non-zero digits decompressed
    // together, then one multiplication per digit.
    const auto& s = z_naf();
    std::vector<CompressedGt> saved;
    std::vector<int8_t> sign;
    CompressedGt c = compress(f);
    for (size_t i = 1; i < s.size(); ++i) {
        c = compressed_sqr(c);
        if (s[i] != 0) {
            saved.push_back(c);
            sign.push_back(s[i]);
        }
    }
    std::vector<Fp24> full;
    decompress_all(saved, full);
    Fp24 r = s[0] > 0 ? f : s[0] < 0 ? f.conj() : Fp24::one();
    for (size_t k = 0; k < full.size(); ++k) r = r * (sign[k] > 0 ? full[k] : full[k].conj());
    return params::kZNegative ? r.conj() : r;
}

Fp24 final_exponentiation(const Fp24& m)
{
    // easy part: m^((p^12 - 1)(p^4 + 1))
    Fp24 c = m.conj() * m.inv();
    c = c.frob(4) * c;
    // hard part, z-addition chain (Hayashida-Hayasaka-Teruya, as in RELIC)
    Fp24 t1 = gt_pow_z(c) * c.conj();     // c^(z-1)
    Fp24 t0 = gt_pow_z(t1) * t1.conj();   // c^((z-1)^2)
    t1 = gt_pow_z(t0) * t0.frob(1);       // t0^(z+p)
    t0 = gt_pow_z(gt_pow_z(t1)) * t1.frob(2); // t1^(z^2+p^2)
    Fp24 t2 = gt_pow_z(gt_pow_z(gt_pow_z(gt_pow_z(t0))));
    t1 = t2 * t0.frob(4) * t0.conj();     // t0^(z^4+p^4-1)
    return c.cyclotomic_sqr() * c * t1;   // c^3 * t1
}

Fp24 pairing(const G1& P, const G2& Q)
{
    return final_exponentiation(miller_loop(std::span<const G1>(&P, 1), std::span<const G2>(&Q, 1)));
}

Fp24 multi_pairing(std::span<const G1> P, std::span<const G2> Q)
{
    return final_exponentiation(miller_loop(P, Q));
}

bool pairing_check(std::span<const G1> P, std::span<const G2> Q)
{
    return multi_pairing(P, Q).is_one();
}

Fp24 gt_pow_vartime(const Fp24& f, const Fr& k)
{
    const auto e = k.to_canonical();
    Fp24 r = Fp24::one();
    for (int i = (int)Fr::N * 64 - 1; i >= 0; --i) {
        r = r.cyclotomic_sqr();
        if ((e[i / 64] >> (i % 64)) & 1) r = r * f;
    }
    return r;
}

bool gt_in_subgroup_vartime(const Fp24& f)
{
    Fp24 r = Fp24::one();
    for (int i = (int)Fr::N * 64 - 1; i >= 0; --i) {
        r = r.sqr();
        if ((params::kR[i / 64] >> (i % 64)) & 1) r = r * f;
    }
    return r.is_one();
}

BLS24_NS_END
