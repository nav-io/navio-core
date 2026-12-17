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

Fp24 gt_pow_z(const Fp24& f)
{
    const auto& s = z_naf();
    const Fp24 fc = f.conj();
    Fp24 r = f;
    for (size_t i = s.size() - 1; i-- > 0;) {
        r = r.cyclotomic_sqr();
        if (s[i] > 0) r = r * f;
        if (s[i] < 0) r = r * fc;
    }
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
