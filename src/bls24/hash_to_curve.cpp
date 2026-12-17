// Copyright (c) 2026 The Navio Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bls24/hash_to_curve.h>

#include <crypto/sha256.h>
#include <util/check.h>

#include <cstring>
#include <string_view>

BLS24_NS_BEGIN

namespace {

Fp fpc(const params::Limbs<8>& c) { return Fp::from_mont(c); }
Fp4 fp4c(const params::Limbs<8> (&c)[4]) { return {{fpc(c[0]), fpc(c[1])}, {fpc(c[2]), fpc(c[3])}}; }

// Per-field helpers for the generic SvdW routine.
bool is_square(const Fp& a) { return fp_is_square(a); }
bool is_square(const Fp4& a) { return fp4_is_square(a); }
bool sqrt_f(Fp& o, const Fp& a) { return fp_sqrt(o, a); }
bool sqrt_f(Fp4& o, const Fp4& a) { return fp4_sqrt(o, a); }
bool sgn0(const Fp& a) { return a.is_odd(); }
bool sgn0(const Fp4& a) { return fp4_sgn0(a); }

//! RFC 9380 appendix F.1 with A = 0.
template <class F>
void svdw(F& x_out, F& y_out, const F& u, const F& B, const F& Z, const F& c1, const F& c2, const F& c3, const F& c4)
{
    const F one = F::one();
    F tv1 = u.sqr() * c1;
    const F tv2 = one + tv1;
    tv1 = one - tv1;
    const F tv3 = (tv1 * tv2).inv(); // inv0
    const F tv4 = u * tv1 * tv3 * c3;
    const F x1 = c2 - tv4;
    const F gx1 = x1.sqr() * x1 + B;
    const bool e1 = is_square(gx1);
    const F x2 = c2 + tv4;
    const F gx2 = x2.sqr() * x2 + B;
    const bool e2 = is_square(gx2) && !e1;
    F x3 = (tv2.sqr() * tv3).sqr() * c4 + Z;
    F x = x3;
    x.cmov(x1, e1);
    x.cmov(x2, e2);
    const F gx = x.sqr() * x + B;
    F y;
    const bool ok = sqrt_f(y, gx);
    Assert(ok); // SvdW always yields a square
    F ny = -y;
    ny.cmov(y, sgn0(u) == sgn0(y));
    x_out = x;
    y_out = ny;
}

} // namespace

std::vector<uint8_t> expand_message_xmd(std::span<const uint8_t> msg, std::span<const uint8_t> dst_in, size_t len_in_bytes)
{
    constexpr size_t b_in_bytes = CSHA256::OUTPUT_SIZE; // 32
    constexpr size_t s_in_bytes = 64;
    std::vector<uint8_t> dst(dst_in.begin(), dst_in.end());
    if (dst.size() > 255) {
        static constexpr std::string_view kOversize = "H2C-OVERSIZE-DST-";
        uint8_t h[32];
        CSHA256().Write((const uint8_t*)kOversize.data(), kOversize.size()).Write(dst.data(), dst.size()).Finalize(h);
        dst.assign(h, h + 32);
    }
    const size_t ell = (len_in_bytes + b_in_bytes - 1) / b_in_bytes;
    Assert(ell <= 255 && len_in_bytes <= 65535);
    const uint8_t dst_len = (uint8_t)dst.size();
    const uint8_t z_pad[s_in_bytes] = {};
    const uint8_t l_i_b[2] = {(uint8_t)(len_in_bytes >> 8), (uint8_t)len_in_bytes};
    uint8_t b0[32];
    const uint8_t zero = 0;
    CSHA256()
        .Write(z_pad, s_in_bytes)
        .Write(msg.data(), msg.size())
        .Write(l_i_b, 2)
        .Write(&zero, 1)
        .Write(dst.data(), dst.size())
        .Write(&dst_len, 1)
        .Finalize(b0);
    std::vector<uint8_t> out;
    out.reserve(ell * 32);
    uint8_t bi[32];
    const uint8_t one = 1;
    CSHA256().Write(b0, 32).Write(&one, 1).Write(dst.data(), dst.size()).Write(&dst_len, 1).Finalize(bi);
    out.insert(out.end(), bi, bi + 32);
    for (size_t i = 2; i <= ell; ++i) {
        uint8_t x[32];
        for (int j = 0; j < 32; ++j) x[j] = b0[j] ^ bi[j];
        const uint8_t idx = (uint8_t)i;
        CSHA256().Write(x, 32).Write(&idx, 1).Write(dst.data(), dst.size()).Write(&dst_len, 1).Finalize(bi);
        out.insert(out.end(), bi, bi + 32);
    }
    out.resize(len_in_bytes);
    return out;
}

std::vector<Fp> hash_to_field_fp(std::span<const uint8_t> msg, std::span<const uint8_t> dst, size_t count)
{
    const auto bytes = expand_message_xmd(msg, dst, count * kHashToFieldL);
    std::vector<Fp> out(count);
    for (size_t i = 0; i < count; ++i) out[i] = Fp::from_bytes_wide(bytes.data() + i * kHashToFieldL, kHashToFieldL);
    return out;
}

std::vector<Fp4> hash_to_field_fp4(std::span<const uint8_t> msg, std::span<const uint8_t> dst, size_t count)
{
    const auto bytes = expand_message_xmd(msg, dst, count * 4 * kHashToFieldL);
    std::vector<Fp4> out(count);
    for (size_t i = 0; i < count; ++i) {
        for (unsigned j = 0; j < 4; ++j) {
            out[i].coeff(j) = Fp::from_bytes_wide(bytes.data() + (4 * i + j) * kHashToFieldL, kHashToFieldL);
        }
    }
    return out;
}

G1 map_to_curve_g1(const Fp& u)
{
    Fp x, y;
    svdw<Fp>(x, y, u, Fp::one(), fpc(params::kSvdw1Z), fpc(params::kSvdw1C1), fpc(params::kSvdw1C2),
             fpc(params::kSvdw1C3), fpc(params::kSvdw1C4));
    return G1::from_affine(x, y);
}

G2 map_to_curve_g2(const Fp4& u)
{
    Fp4 x, y;
    svdw<Fp4>(x, y, u, G2Traits::b(), fp4c(params::kSvdw2Z), fp4c(params::kSvdw2C1), fp4c(params::kSvdw2C2),
              fp4c(params::kSvdw2C3), fp4c(params::kSvdw2C4));
    return G2::from_affine(x, y);
}

G1 hash_to_g1(std::span<const uint8_t> msg, std::span<const uint8_t> dst)
{
    const auto u = hash_to_field_fp(msg, dst, 2);
    return g1_clear_cofactor(map_to_curve_g1(u[0]) + map_to_curve_g1(u[1]));
}

G2 hash_to_g2(std::span<const uint8_t> msg, std::span<const uint8_t> dst)
{
    const auto u = hash_to_field_fp4(msg, dst, 2);
    return g2_clear_cofactor(map_to_curve_g2(u[0]) + map_to_curve_g2(u[1]));
}

G1 encode_to_g1(std::span<const uint8_t> msg, std::span<const uint8_t> dst)
{
    return g1_clear_cofactor(map_to_curve_g1(hash_to_field_fp(msg, dst, 1)[0]));
}

G2 encode_to_g2(std::span<const uint8_t> msg, std::span<const uint8_t> dst)
{
    return g2_clear_cofactor(map_to_curve_g2(hash_to_field_fp4(msg, dst, 1)[0]));
}

BLS24_NS_END
