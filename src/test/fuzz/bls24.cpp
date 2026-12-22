// Copyright (c) 2026 The Navio Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Fuzz targets for the BLS24-509 library (src/bls24). Nothing in consensus
// uses it yet; these guard the parts that will face untrusted input
// (decoding, hashing) and cross-check the constant-time arithmetic.

#include <bls24/bls24.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>
#include <test/fuzz/util.h>
#include <util/check.h>

#include <array>
#include <cstdint>
#include <vector>

using namespace bls24;

namespace {

//! Any 64 fuzzer bytes as a field element: canonical decoding when that
//! succeeds (keeps edge values such as 0 and p - 1 reachable), otherwise the
//! wide reduction.
template <class F>
F ConsumeField(FuzzedDataProvider& fdp)
{
    std::array<uint8_t, F::kBytes> b{};
    const auto v = fdp.ConsumeBytes<uint8_t>(F::kBytes);
    std::copy(v.begin(), v.end(), b.begin());
    F x;
    if (x.from_bytes(b.data())) return x;
    return F::from_bytes_wide(b.data(), b.size());
}

Fp4 ConsumeFp4(FuzzedDataProvider& fdp)
{
    return {{ConsumeField<Fp>(fdp), ConsumeField<Fp>(fdp)}, {ConsumeField<Fp>(fdp), ConsumeField<Fp>(fdp)}};
}

template <class F>
void CheckFieldLaws(const F& a, const F& b, const F& c)
{
    Assert((a + b) - b == a);
    Assert(a - a == F::zero());
    Assert(-(-a) == a);
    Assert(a * b == b * a);
    Assert((a * b) * c == a * (b * c));
    Assert(a * (b + c) == a * b + a * c);
    Assert(a.sqr() == a * a);
    Assert(a.dbl() == a + a);
    Assert(a.half().dbl() == a);
    Assert(a.template mul_with<detail::WidePortable>(b) == a * b);
    if (!a.is_zero()) {
        Assert(a * a.inv() == F::one());
    } else {
        Assert(a.inv().is_zero());
    }
    Assert(a.inv_vartime() == a.inv());
    uint8_t buf[F::kBytes];
    a.to_bytes(buf);
    F back;
    Assert(back.from_bytes(buf) && back == a);
}

} // namespace

FUZZ_TARGET(bls24_fp_arith)
{
    FuzzedDataProvider fdp{buffer.data(), buffer.size()};
    const Fp a = ConsumeField<Fp>(fdp), b = ConsumeField<Fp>(fdp), c = ConsumeField<Fp>(fdp);
    CheckFieldLaws(a, b, c);
    const Fr ra = ConsumeField<Fr>(fdp), rb = ConsumeField<Fr>(fdp), rc = ConsumeField<Fr>(fdp);
    CheckFieldLaws(ra, rb, rc);

    // Small values against integer arithmetic: the Montgomery product of
    // x and y equals the integer x * y, and repeated addition.
    const uint32_t x = fdp.ConsumeIntegral<uint32_t>();
    const uint8_t y = fdp.ConsumeIntegral<uint8_t>();
    Fp acc = Fp::zero();
    for (unsigned i = 0; i < y; ++i) acc = acc + Fp::from_u64(x);
    Assert(acc == Fp::from_u64(x) * Fp::from_u64(y));
    Assert(Fp::from_u64((uint64_t)x * y) == acc);
    Assert(Fr::from_u64((uint64_t)x * y) == Fr::from_u64(x) * Fr::from_u64(y));

    // Square roots and the Legendre symbol.
    Fp s;
    if (fp_sqrt(s, a)) {
        Assert(s.sqr() == a);
        Assert(fp_is_square(a));
    } else {
        Assert(!fp_is_square(a));
    }
    Assert(fp_is_square_vartime(a) == fp_is_square(a));

    // Tower: lazily reduced Fp4 product against the per-coefficient formula,
    // inversion, and square roots.
    const Fp4 u = ConsumeFp4(fdp), v = ConsumeFp4(fdp);
    Assert(u * v == (Fp4{u.c0 * v.c0 + (u.c1 * v.c1).mul_xi(), u.c0 * v.c1 + u.c1 * v.c0}));
    Assert(u.sqr() == u * u);
    if (!u.is_zero()) Assert(u * u.inv() == Fp4::one());
    Assert(u.inv_vartime() == u.inv());
    Fp4 w;
    if (fp4_sqrt(w, u)) {
        Assert(w.sqr() == u);
    } else {
        Assert(!fp4_is_square(u));
    }
    Assert(fp4_is_square_vartime(u) == fp4_is_square(u));
    const Fp2 q = u.c0;
    Fp2 qr;
    Assert(fp2_sqrt(qr, q) == fp_is_square(q.norm()));
    if (fp2_sqrt(qr, q)) Assert(qr.sqr() == q);
}

FUZZ_TARGET(bls24_g1_decode)
{
    FuzzedDataProvider fdp{buffer.data(), buffer.size()};
    std::array<uint8_t, 64> in{};
    const auto v = fdp.ConsumeBytes<uint8_t>(64);
    std::copy(v.begin(), v.end(), in.begin());

    G1 P, Pn;
    const DecodeError e = g1_decode(P, in);
    const DecodeError en = g1_decode(Pn, in, /*check_subgroup=*/false);
    if (e == DecodeError::OK) {
        Assert(en == DecodeError::OK && P == Pn);
        Assert(!P.is_degenerate() && P.is_on_curve());
        Assert(g1_in_subgroup_reference_vartime(P));
        uint8_t out[64];
        Assert(g1_compress(out, P));
        Assert(std::equal(out, out + 64, in.begin()));
    } else if (e == DecodeError::NOT_IN_SUBGROUP) {
        Assert(en == DecodeError::OK && Pn.is_on_curve());
        Assert(!g1_in_subgroup_reference_vartime(Pn));
    } else {
        Assert(en == e);
    }
    // Points on E(Fp) outside G1 must keep failing the check after adding a
    // subgroup element (the complete formulas break down on 2-torsion
    // differences; the result must then be rejected, not accepted).
    if (en == DecodeError::OK) {
        const G1 S = Pn + G1::generator();
        Assert(g1_in_subgroup_vartime(S) == g1_in_subgroup_reference_vartime(S));
        Assert(g1_in_subgroup_vartime(Pn) == g1_in_subgroup_reference_vartime(Pn));
    }
}

FUZZ_TARGET(bls24_g2_decode)
{
    FuzzedDataProvider fdp{buffer.data(), buffer.size()};
    std::array<uint8_t, 256> in{};
    const auto v = fdp.ConsumeBytes<uint8_t>(256);
    std::copy(v.begin(), v.end(), in.begin());

    G2 Q, Qn;
    const DecodeError e = g2_decode(Q, in);
    const DecodeError en = g2_decode(Qn, in, /*check_subgroup=*/false);
    if (e == DecodeError::OK) {
        Assert(en == DecodeError::OK && Q == Qn);
        Assert(!Q.is_degenerate() && Q.is_on_curve());
        Assert(g2_in_subgroup_reference_vartime(Q));
        uint8_t out[256];
        Assert(g2_compress(out, Q));
        Assert(std::equal(out, out + 256, in.begin()));
    } else if (e == DecodeError::NOT_IN_SUBGROUP) {
        Assert(en == DecodeError::OK && Qn.is_on_curve());
        Assert(!g2_in_subgroup_reference_vartime(Qn));
    } else {
        Assert(en == e);
    }
}

FUZZ_TARGET(bls24_scalar_mul)
{
    FuzzedDataProvider fdp{buffer.data(), buffer.size()};
    const Fr k = ConsumeField<Fr>(fdp);
    const Fr s = ConsumeField<Fr>(fdp);
    // the constant-time endomorphism path, the generic fixed window and the
    // variable-time path agree on subgroup points
    const G1 P = G1::generator().mul_vartime(s);
    const G1 a = P.mul(k);
    Assert(a == P.mul_generic(k));
    Assert(a == P.mul_vartime(k));
    if (fdp.ConsumeBool()) {
        const G2 Q = G2::generator().mul_vartime(s);
        const G2 b = Q.mul(k);
        Assert(b == Q.mul_generic(k));
        Assert(b == Q.mul_vartime(k));
    }
}

FUZZ_TARGET(bls24_msm)
{
    // Variable-time MSMs (Straus, Jacobian and batch-affine Pippenger),
    // and the fixed-base tables, against a sum of scalar multiplications,
    // with fuzzer-chosen repeats, negations, identities and scalars.
    FuzzedDataProvider fdp{buffer.data(), buffer.size()};
    const size_t n = fdp.ConsumeIntegralInRange<size_t>(0, 80);
    std::vector<G1> pts;
    std::vector<Fr> ks;
    G1 sum = G1::infinity();
    for (size_t i = 0; i < n && fdp.remaining_bytes(); ++i) {
        G1 P;
        switch (fdp.ConsumeIntegralInRange<int>(0, 3)) {
        case 0: P = G1::generator().mul_vartime(ConsumeField<Fr>(fdp)); break;
        case 1: P = pts.empty() ? G1::infinity() : pts[fdp.ConsumeIntegralInRange<size_t>(0, pts.size() - 1)]; break;
        case 2: P = pts.empty() ? G1::generator() : -pts.back(); break;
        default: P = G1::infinity(); break;
        }
        const Fr k = fdp.ConsumeBool() ? Fr::from_u64(fdp.ConsumeIntegral<uint8_t>()) - Fr::one() : ConsumeField<Fr>(fdp);
        pts.push_back(P);
        ks.push_back(k);
        sum = sum + P.mul_generic(k);
    }
    const auto m = g1_msm_vartime(pts, ks);
    Assert(m && *m == sum);
    const G1FixedBases tab(pts, fdp.ConsumeIntegralInRange<unsigned>(2, 10));
    Assert(tab.size() == pts.size());
    std::vector<size_t> idx(pts.size());
    for (size_t i = 0; i < idx.size(); ++i) idx[i] = i;
    const auto f = tab.msm_vartime(idx, ks);
    Assert(f && *f == sum);
    if (fdp.ConsumeBool() && n <= 12) {
        std::vector<G2> qs;
        std::vector<Fr> ls;
        G2 s2 = G2::infinity();
        for (size_t i = 0; i < n; ++i) {
            const G2 Q = (i % 3 == 2) ? -qs.back() : G2::generator().mul_vartime(ConsumeField<Fr>(fdp));
            qs.push_back(Q);
            ls.push_back(ConsumeField<Fr>(fdp));
            s2 = s2 + Q.mul_generic(ls.back());
        }
        const auto m2 = g2_msm_vartime(qs, ls);
        Assert(m2 && *m2 == s2);
    }
}

FUZZ_TARGET(bls24_hash_to_curve)
{
    FuzzedDataProvider fdp{buffer.data(), buffer.size()};
    // DST may be empty (must be rejected, RFC 9380 section 3.1) or longer
    // than 255 bytes (hashed).
    const auto dst = fdp.ConsumeBytes<uint8_t>(fdp.ConsumeIntegralInRange<size_t>(0, 300));
    const auto msg = ConsumeRandomLengthByteVector<uint8_t>(fdp, 512);
    const auto P = hash_to_g1(msg, dst);
    Assert(P.has_value() == !dst.empty());
    if (P) Assert(P->is_on_curve() && g1_in_subgroup_vartime(*P));
    const auto Pe = encode_to_g1(msg, dst);
    if (Pe) Assert(Pe->is_on_curve() && g1_in_subgroup_vartime(*Pe));
    // the maps themselves on arbitrary field elements, including the
    // exceptional SvdW input 0, whose image (-1, 0) has order 2; clearing
    // the cofactor of any map output must give a valid G1 element
    const Fp u = fdp.ConsumeBool() ? Fp::zero() : ConsumeField<Fp>(fdp);
    const G1 M = map_to_curve_g1(u);
    Assert(M.is_on_curve() && !M.is_infinity());
    const G1 C = g1_clear_cofactor(M);
    Assert(!C.is_degenerate() && C.is_on_curve() && g1_in_subgroup_vartime(C));
    uint8_t enc[64];
    Assert(g1_compress(enc, C));
    if (fdp.ConsumeBool()) {
        const auto Q = hash_to_g2(msg, dst);
        Assert(Q.has_value() == !dst.empty());
        if (Q) Assert(Q->is_on_curve() && g2_in_subgroup_vartime(*Q));
        const Fp4 u4 = fdp.ConsumeBool() ? Fp4::zero() : ConsumeFp4(fdp);
        const G2 N = map_to_curve_g2(u4);
        Assert(N.is_on_curve() && !N.is_infinity());
        const G2 CN = g2_clear_cofactor(N);
        Assert(!CN.is_degenerate() && g2_in_subgroup_vartime(CN));
    }
}
