// Copyright (c) 2026 The Navio Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Tests of the BLS24-509 library (src/bls24): constants, field and tower
// arithmetic, curve groups, pairing, hash-to-curve, serialization and BLS
// signatures. Known-answer vectors come from RELIC (bls24_kat_relic.json)
// and from the independent Python reference (bls24_kat_h2c.json); every
// vector must match.

#include <test/data/bls24_kat_h2c.json.h>
#include <test/data/bls24_kat_relic.json.h>

#include <bls24/bls24.h>
#include <crypto/sha256.h>
#include <util/strencodings.h>

#include <univalue.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <charconv>
#include <cstdint>
#include <random>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

using namespace bls24;

namespace {
//! The KAT files are JSON objects (read_json only takes arrays).
UniValue parse_kat(std::string_view data)
{
    UniValue v;
    if (!v.read(std::string(data)) || !v.isObject()) throw std::runtime_error("bad KAT json");
    return v;
}


// ---- tiny unsigned big integers (32-bit limbs; only for re-deriving
// constants in tests, so plain and slow) ------------------------------------

struct Big {
    std::vector<uint32_t> d; // little endian
    void strip_leading_zeros()
    {
        while (!d.empty() && d.back() == 0) d.pop_back();
    }
    static Big from_u64(uint64_t x)
    {
        Big b;
        b.d = {(uint32_t)x, (uint32_t)(x >> 32)};
        b.strip_leading_zeros();
        return b;
    }
    static Big from_hex(const std::string& h)
    {
        Big b;
        for (size_t i = h.size(); i > 0;) {
            const size_t start = i >= 8 ? i - 8 : 0;
            uint32_t limb{0};
            const auto [ptr, ec] = std::from_chars(h.data() + start, h.data() + i, limb, 16);
            if (ec != std::errc{} || ptr != h.data() + i) throw std::runtime_error("bad hex in KAT");
            b.d.push_back(limb);
            i = start;
        }
        b.strip_leading_zeros();
        return b;
    }
    template <size_t N>
    static Big from_limbs(const std::array<uint64_t, N>& l)
    {
        Big b;
        for (uint64_t x : l) {
            b.d.push_back((uint32_t)x);
            b.d.push_back((uint32_t)(x >> 32));
        }
        b.strip_leading_zeros();
        return b;
    }
    std::vector<uint64_t> limbs64() const
    {
        std::vector<uint64_t> out((d.size() + 1) / 2, 0);
        for (size_t i = 0; i < d.size(); ++i) out[i / 2] |= (uint64_t)d[i] << (32 * (i % 2));
        return out;
    }
    bool is_zero() const { return d.empty(); }
};
bool operator==(const Big& a, const Big& b) { return a.d == b.d; }
int cmp(const Big& a, const Big& b)
{
    if (a.d.size() != b.d.size()) return a.d.size() < b.d.size() ? -1 : 1;
    for (size_t i = a.d.size(); i-- > 0;)
        if (a.d[i] != b.d[i]) return a.d[i] < b.d[i] ? -1 : 1;
    return 0;
}
Big add(const Big& a, const Big& b)
{
    Big r;
    uint64_t c = 0;
    for (size_t i = 0; i < std::max(a.d.size(), b.d.size()) || c; ++i) {
        const uint64_t s = c + (i < a.d.size() ? a.d[i] : 0) + (i < b.d.size() ? b.d[i] : 0);
        r.d.push_back((uint32_t)s);
        c = s >> 32;
    }
    r.strip_leading_zeros();
    return r;
}
Big sub(const Big& a, const Big& b) // a >= b
{
    Big r;
    int64_t br = 0;
    for (size_t i = 0; i < a.d.size(); ++i) {
        int64_t s = (int64_t)a.d[i] - br - (i < b.d.size() ? b.d[i] : 0);
        br = s < 0;
        r.d.push_back((uint32_t)(s + (br << 32)));
    }
    r.strip_leading_zeros();
    return r;
}
Big mul(const Big& a, const Big& b)
{
    Big r;
    r.d.assign(a.d.size() + b.d.size() + 1, 0);
    for (size_t i = 0; i < a.d.size(); ++i) {
        uint64_t c = 0;
        for (size_t j = 0; j < b.d.size() || c; ++j) {
            const uint64_t t = r.d[i + j] + c + (j < b.d.size() ? (uint64_t)a.d[i] * b.d[j] : 0);
            r.d[i + j] = (uint32_t)t;
            c = t >> 32;
        }
    }
    r.strip_leading_zeros();
    return r;
}
//! quotient and remainder by long division (bitwise; slow, fine for tests)
void divmod(const Big& a, const Big& m, Big& q, Big& r)
{
    q = Big();
    r = Big();
    const size_t bits = a.d.size() * 32;
    q.d.assign(a.d.size(), 0);
    for (size_t i = bits; i-- > 0;) {
        r = add(r, r);
        if ((a.d[i / 32] >> (i % 32)) & 1) r = add(r, Big::from_u64(1));
        if (cmp(r, m) >= 0) {
            r = sub(r, m);
            q.d[i / 32] |= 1u << (i % 32);
        }
    }
    q.strip_leading_zeros();
}
Big mod(const Big& a, const Big& m)
{
    Big q, r;
    divmod(a, m, q, r);
    return r;
}
Big gcd(Big a, Big b)
{
    while (!b.is_zero()) {
        Big r = mod(a, b);
        a = b;
        b = r;
    }
    return a;
}

// ---- randomness and parsing --------------------------------------------------

std::mt19937_64& rng()
{
    static std::mt19937_64 g(0xb1524509);
    return g;
}
std::vector<uint8_t> rand_bytes(size_t n)
{
    std::vector<uint8_t> v(n);
    for (auto& b : v) b = (uint8_t)rng()();
    return v;
}
Fp rand_fp() { auto b = rand_bytes(96); return Fp::from_bytes_wide(b.data(), b.size()); }
Fr rand_fr() { auto b = rand_bytes(96); return Fr::from_bytes_wide(b.data(), b.size()); }
Fp4 rand_fp4() { return {{rand_fp(), rand_fp()}, {rand_fp(), rand_fp()}}; }
Fp24 rand_fp24()
{
    std::array<Fp, 24> c;
    for (auto& x : c) x = rand_fp();
    return Fp24::from_relic_order(c);
}

Fp fp_hex(const std::string& s)
{
    Fp a;
    BOOST_REQUIRE_MESSAGE(a.from_hex(s), "bad fp hex " + s);
    return a;
}
//! Reduces any hex integer modulo r (KAT scalars may be >= r).
Fr fr_hex(const std::string& s)
{
    std::string h = s.size() % 2 ? "0" + s : s;
    const auto b = ParseHex(h);
    return Fr::from_bytes_wide(b.data(), b.size());
}
Fp4 fp4_uv(const UniValue& a)
{
    BOOST_REQUIRE(a.isArray() && a.size() == 4);
    Fp4 x;
    for (unsigned k = 0; k < 4; ++k) x.coeff(k) = fp_hex(a[k].get_str());
    return x;
}
Fp24 fp24_uv(const UniValue& a)
{
    BOOST_REQUIRE(a.isArray() && a.size() == 24);
    std::array<Fp, 24> c;
    for (unsigned k = 0; k < 24; ++k) c[k] = fp_hex(a[k].get_str());
    return Fp24::from_relic_order(c);
}
G1 g1_uv(const UniValue& v)
{
    if (v.isStr()) {
        BOOST_REQUIRE(v.get_str() == "infinity");
        return G1::infinity();
    }
    const G1 P = G1::from_affine(fp_hex(v["x"].get_str()), fp_hex(v["y"].get_str()));
    BOOST_REQUIRE(P.is_on_curve());
    return P;
}
G2 g2_uv(const UniValue& v)
{
    if (v.isStr()) {
        BOOST_REQUIRE(v.get_str() == "infinity");
        return G2::infinity();
    }
    const G2 Q = G2::from_affine(fp4_uv(v["x"]), fp4_uv(v["y"]));
    BOOST_REQUIRE(Q.is_on_curve());
    return Q;
}
std::span<const uint8_t> str_bytes(const std::string& s) { return {(const uint8_t*)s.data(), s.size()}; }

const UniValue& relic_kat()
{
    static const UniValue v = parse_kat(json_tests::bls24_kat_relic);
    return v;
}
const UniValue& h2c_kat()
{
    static const UniValue v = parse_kat(json_tests::bls24_kat_h2c);
    return v;
}

//! A point of E'(Fp4) that is (with overwhelming probability) not in G2.
G2 rand_twist_point()
{
    for (;;) {
        const Fp4 x = rand_fp4();
        Fp4 y;
        if (fp4_sqrt(y, x.sqr() * x + G2Traits::b())) return G2::from_affine(x, y);
    }
}
G1 rand_curve_point()
{
    for (;;) {
        const Fp x = rand_fp();
        Fp y;
        if (fp_sqrt(y, x.sqr() * x + Fp::one())) return G1::from_affine(x, y);
    }
}

//! Miller-Rabin with fixed bases over the field's own arithmetic.
template <class F>
bool miller_rabin(const Big& n)
{
    // n - 1 = d 2^s
    Big d = sub(n, Big::from_u64(1));
    unsigned s = 0;
    while ((d.d[0] & 1) == 0) {
        Big q, r;
        divmod(d, Big::from_u64(2), q, r);
        d = q;
        ++s;
    }
    const auto dl = d.limbs64();
    for (uint64_t base : {2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37}) {
        F x = F::from_u64(base).pow(dl.data(), dl.size());
        if (x == F::one() || x == -F::one()) continue;
        bool comp = true;
        for (unsigned i = 1; i < s && comp; ++i) {
            x = x.sqr();
            if (x == -F::one()) comp = false;
        }
        if (comp) return false;
    }
    return true;
}

} // namespace

BOOST_AUTO_TEST_SUITE(bls24_tests)

// ---- constants ----------------------------------------------------------------

BOOST_AUTO_TEST_CASE(constants)
{
    const UniValue& c = relic_kat()["constants"];
    // p and r from the seed z = -(2^51 + 2^28 - 2^11 + 1)
    const Big zabs = Big::from_u64(params::kZAbs);
    BOOST_CHECK(zabs == add(sub(add(Big::from_hex("8000000000000"), Big::from_hex("10000000")), Big::from_hex("800")), Big::from_u64(1)));
    BOOST_CHECK_EQUAL(c["z"].get_str(), "-800000ffff801");
    const Big z4 = mul(mul(zabs, zabs), mul(zabs, zabs));
    const Big r = add(sub(mul(z4, z4), z4), Big::from_u64(1)); // z^8 - z^4 + 1 (even powers)
    BOOST_CHECK(r == Big::from_limbs(params::kR));
    BOOST_CHECK(r == Big::from_hex(c["r"].get_str()));
    // p = (z - 1)^2 r / 3 + z, with z - 1 = -(|z| + 1)
    const Big zm1 = add(zabs, Big::from_u64(1));
    Big q, rem;
    divmod(mul(mul(zm1, zm1), r), Big::from_u64(3), q, rem);
    BOOST_CHECK(rem.is_zero());
    const Big p = sub(q, zabs);
    BOOST_CHECK(p == Big::from_limbs(params::kP));
    BOOST_CHECK(p == Big::from_hex(c["p"].get_str()));
    // #E(Fp) = p + 1 - t = p - z = h1 r with h1 = (z - 1)^2 / 3
    const Big pmz = add(p, zabs);
    divmod(mul(zm1, zm1), Big::from_u64(3), q, rem);
    BOOST_CHECK(rem.is_zero());
    const Big h1 = q;
    BOOST_CHECK(h1 == Big::from_hex(c["h1"].get_str()));
    BOOST_CHECK(mul(h1, r) == pmz);
    BOOST_CHECK(gcd(h1, r) == Big::from_u64(1));
    BOOST_CHECK_EQUAL(params::kG1HEff, params::kZAbs + 1); // 1 - z
    // primality
    BOOST_CHECK(miller_rabin<Fp>(p));
    BOOST_CHECK(miller_rabin<Fr>(r));
    BOOST_CHECK(mod(p, Big::from_u64(8)) == Big::from_u64(3));
    // Montgomery constants
    BOOST_CHECK_EQUAL((uint64_t)(params::kPInv * params::kP[0]), (uint64_t)-1);
    BOOST_CHECK_EQUAL((uint64_t)(params::kRInv * params::kR[0]), (uint64_t)-1);
    BOOST_CHECK(Fp::one().to_hex() == "1");
    BOOST_CHECK(Fr::one().to_hex() == "1");
    BOOST_CHECK(Fp::from_u64(2).inv() * Fp::from_u64(2) == Fp::one());

    // generators: equal to RELIC's, on the curve, of order r
    const G1 g1 = G1::generator();
    const G2 g2 = G2::generator();
    BOOST_CHECK(g1 == g1_uv(c["g1_gen"]));
    BOOST_CHECK(g2 == g2_uv(c["g2_gen"]));
    BOOST_CHECK(g1.is_on_curve() && g2.is_on_curve());
    BOOST_CHECK(g1_in_subgroup_reference_vartime(g1) && !g1.is_infinity());
    BOOST_CHECK(g2_in_subgroup_reference_vartime(g2) && !g2.is_infinity());

    // the twist: b' = 1/v (D type), equal to RELIC's
    const Fp4 b2 = G2Traits::b();
    BOOST_CHECK(b2 == fp4_uv(c["g2_b"]));
    BOOST_CHECK(b2.mul_v() == Fp4::one());
    BOOST_CHECK(G2Traits::mul_b3(Fp4::one()) == b2 + b2 + b2);
    const Fp4 a = rand_fp4();
    BOOST_CHECK(G2Traits::mul_b3(a) == a * (b2 + b2 + b2));
    // xi = 1 + i is neither a square nor a cube in Fp2 (so the tower is a field)
    const Fp2 xi{Fp::one(), Fp::one()};
    BOOST_CHECK(!fp2_is_square(xi));
    // #E'(Fp4) = h2 r kills random twist points, and gcd(#E'(Fp4), p - z) = r,
    // which makes psi(Q) == [z]Q a complete G2 membership test.
    const Big h2 = Big::from_hex(c["h2"].get_str());
    const Big n2 = mul(h2, r);
    const auto n2l = n2.limbs64();
    for (int i = 0; i < 3; ++i) {
        BOOST_CHECK(rand_twist_point().mul_limbs_vartime(n2l.data(), n2l.size()).is_infinity());
    }
    BOOST_CHECK(gcd(n2, pmz) == r);
    BOOST_CHECK(!mod(n2, mul(r, r)).is_zero()); // r^2 does not divide #E'(Fp4)

    // GLV: beta is a primitive cube root of unity and phi = [-z^4] on G1
    const Fp beta = Fp::from_mont(params::kBeta);
    BOOST_CHECK(beta != Fp::one() && beta.sqr() * beta == Fp::one());
    G1 t = g1;
    for (int i = 0; i < 4; ++i) t = t.mul_u64_vartime(params::kZAbs);
    BOOST_CHECK(g1_endo(g1) == -t);
    // psi = [z] on G2, and psi matches the stated constants
    BOOST_CHECK(g2_psi(g2) == g2.mul_by_z_vartime());
    {
        // kFrobV = xi^((p-1)/2), kPsiX = xi^((p-1)/6), kPsiY = xi^((p-3)/4)
        auto fp2pow = [](Fp2 b, const Big& e) {
            Fp2 r2 = Fp2::one();
            const auto l = e.limbs64();
            for (size_t i = l.size() * 64; i-- > 0;) {
                r2 = r2.sqr();
                if ((l[i / 64] >> (i % 64)) & 1) r2 = r2 * b;
            }
            return r2;
        };
        Big e1, e2, e3, rr;
        divmod(sub(p, Big::from_u64(1)), Big::from_u64(2), e1, rr);
        divmod(sub(p, Big::from_u64(1)), Big::from_u64(6), e2, rr);
        divmod(sub(p, Big::from_u64(3)), Big::from_u64(4), e3, rr);
        BOOST_CHECK(fp2pow(xi, e1) == (Fp2{Fp::from_mont(params::kFrobV[0]), Fp::from_mont(params::kFrobV[1])}));
        BOOST_CHECK(fp2pow(xi, e2) == (Fp2{Fp::from_mont(params::kPsiX[0]), Fp::from_mont(params::kPsiX[1])}));
        BOOST_CHECK(fp2pow(xi, e3) == (Fp2{Fp::from_mont(params::kPsiY[0]), Fp::from_mont(params::kPsiY[1])}));
    }
    // SvdW constants satisfy their definitions
    {
        const Fp Z = Fp::from_mont(params::kSvdw1Z);
        BOOST_CHECK(Z == Fp::from_u64(2));
        BOOST_CHECK(Z == fp_hex(h2c_kat()["suite"]["svdw_z_g1"].get_str()));
        const Fp gZ = Z.sqr() * Z + Fp::one();
        BOOST_CHECK(Fp::from_mont(params::kSvdw1C1) == gZ);
        BOOST_CHECK(Fp::from_mont(params::kSvdw1C2).dbl() == -Z);
        const Fp c3 = Fp::from_mont(params::kSvdw1C3);
        BOOST_CHECK(c3.sqr() == -(gZ * Z.sqr() * Fp::from_u64(3)) && !c3.is_odd());
        BOOST_CHECK(c3 == fp_hex(h2c_kat()["suite"]["svdw_c3_g1"].get_str()));
        BOOST_CHECK(Fp::from_mont(params::kSvdw1C4) * Z.sqr() * Fp::from_u64(3) == -(gZ.dbl().dbl()));
    }
    {
        auto f4 = [](const params::Limbs<8>(&l)[4]) { return Fp4{{Fp::from_mont(l[0]), Fp::from_mont(l[1])}, {Fp::from_mont(l[2]), Fp::from_mont(l[3])}}; };
        const Fp4 Z = f4(params::kSvdw2Z);
        BOOST_CHECK(Z == Fp4::from_fp(Fp::from_u64(2)));
        BOOST_CHECK(Z == fp4_uv(h2c_kat()["suite"]["svdw_z_g2"]));
        const Fp4 gZ = Z.sqr() * Z + b2;
        BOOST_CHECK(f4(params::kSvdw2C1) == gZ);
        BOOST_CHECK(f4(params::kSvdw2C2).dbl() == -Z);
        const Fp4 c3 = f4(params::kSvdw2C3);
        const Fp4 three = Fp4::from_fp(Fp::from_u64(3));
        BOOST_CHECK(c3.sqr() == -(gZ * Z.sqr() * three) && !fp4_sgn0(c3));
        BOOST_CHECK(c3 == fp4_uv(h2c_kat()["suite"]["svdw_c3_g2"]));
        BOOST_CHECK(f4(params::kSvdw2C4) * Z.sqr() * three == -(gZ.dbl().dbl()));
    }
}

// ---- prime fields ---------------------------------------------------------------

BOOST_AUTO_TEST_CASE(fp_fr_arithmetic)
{
    for (int i = 0; i < 200; ++i) {
        const Fp a = rand_fp(), b = rand_fp(), c = rand_fp();
        BOOST_CHECK((a + b) * c == a * c + b * c);
        BOOST_CHECK(a - b + b == a);
        BOOST_CHECK(a.sqr() == a * a);
        BOOST_CHECK(-a + a == Fp::zero());
        // portable and int128 multiply agree
        BOOST_CHECK(a.mul_with<detail::WidePortable>(b) == a * b);
#if defined(__SIZEOF_INT128__)
        BOOST_CHECK(a.mul_with<detail::WideInt128>(b) == a * b);
#endif
        if (!a.is_zero()) BOOST_CHECK(a * a.inv() == Fp::one());
        // sqrt / legendre
        const Fp s = a.sqr();
        Fp root;
        BOOST_CHECK(fp_is_square(s));
        BOOST_CHECK(fp_sqrt(root, s) && root.sqr() == s);
        const bool sq = fp_is_square(a);
        BOOST_CHECK_EQUAL(sq, fp_sqrt(root, a));
        // byte round trip
        uint8_t buf[64];
        a.to_bytes(buf);
        Fp a2;
        BOOST_CHECK(a2.from_bytes(buf) && a2 == a);
        BOOST_CHECK(fp_hex(a.to_hex()) == a);

        const Fr x = rand_fr(), y = rand_fr();
        BOOST_CHECK(x.mul_with<detail::WidePortable>(y) == x * y);
        if (!x.is_zero()) BOOST_CHECK(x * x.inv() == Fr::one());
        uint8_t sb[52];
        x.to_bytes(sb);
        Fr x2;
        BOOST_CHECK(x2.from_bytes(sb) && x2 == x);
    }
    BOOST_CHECK(Fp::zero().inv() == Fp::zero());
    Fp n1 = -Fp::one();
    BOOST_CHECK(!fp_is_square(n1)); // p = 3 mod 4
    // the portable multiply against edge limbs
    {
        Fp m = -Fp::one();
        BOOST_CHECK(m.mul_with<detail::WidePortable>(m) == Fp::one());
        uint64_t lo, hi;
        detail::WidePortable::mul(~0ULL, ~0ULL, lo, hi);
        BOOST_CHECK(lo == 1 && hi == ~0ULL - 1);
        uint64_t carry = ~0ULL;
        const uint64_t l = detail::WidePortable::mac(~0ULL, ~0ULL, ~0ULL, carry);
        BOOST_CHECK(l == ~0ULL && carry == ~0ULL);
    }
    // canonical decoding rejects values >= modulus
    {
        uint8_t buf[64];
        const auto pl = params::kP;
        for (int i = 0; i < 64; ++i) buf[i] = (uint8_t)(pl[(63 - i) / 8] >> (8 * ((63 - i) % 8)));
        Fp t;
        BOOST_CHECK(!t.from_bytes(buf));
        buf[63] -= 1; // p - 1
        BOOST_CHECK(t.from_bytes(buf) && t == -Fp::one());
        uint8_t rb[52];
        Fr::zero().to_bytes(rb);
        const auto rl = params::kR;
        for (int i = 0; i < 52; ++i) rb[i] = (uint8_t)(rl[(51 - i) / 8] >> (8 * ((51 - i) % 8)));
        Fr u;
        BOOST_CHECK(!u.from_bytes(rb));
        BOOST_CHECK(!t.from_hex("zz"));
    }
    // wide reduction: value(A || B) = value(A) 2^(8|B|) + value(B), uniform in length
    for (int i = 0; i < 50; ++i) {
        const auto A = rand_bytes(40), B = rand_bytes(56);
        std::vector<uint8_t> AB = A;
        AB.insert(AB.end(), B.begin(), B.end());
        const Fr wa = Fr::from_bytes_wide(A.data(), A.size());
        const Fr wb = Fr::from_bytes_wide(B.data(), B.size());
        Fr shift = Fr::one();
        for (int k = 0; k < 8 * 56; ++k) shift = shift.dbl();
        BOOST_CHECK(Fr::from_bytes_wide(AB.data(), AB.size()) == wa * shift + wb);
        const auto C = rand_bytes(64);
        const Fp wc = Fp::from_bytes_wide(C.data(), C.size());
        Fp check = Fp::zero();
        for (uint8_t byte : C) check = check * Fp::from_u64(256) + Fp::from_u64(byte);
        BOOST_CHECK(wc == check);
    }
    // r itself and r + 5 reduce to 0 and 5
    BOOST_CHECK(fr_hex(relic_kat()["constants"]["r"].get_str()).is_zero());
    BOOST_CHECK(fr_hex("100000ffff870ff91ce195db5b6f3ebd1e08c94c9e193b724ed58b907ff7c311a80d7cabc647746ae3ecb627c943998457fe006") == Fr::from_u64(5));
}

BOOST_AUTO_TEST_CASE(field_kats)
{
    for (const UniValue& v : relic_kat()["fp"].getValues()) {
        const Fp a = fp_hex(v["a"].get_str()), b = fp_hex(v["b"].get_str());
        BOOST_CHECK(a + b == fp_hex(v["add"].get_str()));
        BOOST_CHECK(a - b == fp_hex(v["sub"].get_str()));
        BOOST_CHECK(a * b == fp_hex(v["mul"].get_str()));
        BOOST_CHECK(b.inv() == fp_hex(v["inv_b"].get_str()));
        BOOST_CHECK_EQUAL(fp_is_square(a), v["is_square_a"].get_bool());
        Fp s;
        BOOST_CHECK_EQUAL(fp_sqrt(s, a), v["is_square_a"].get_bool());
        if (!v["sqrt_a"].isNull()) {
            const Fp ks = fp_hex(v["sqrt_a"].get_str());
            BOOST_CHECK(s == ks || s == -ks);
        }
    }
    for (const UniValue& v : relic_kat()["fp4"].getValues()) {
        const Fp4 a = fp4_uv(v["a"]), b = fp4_uv(v["b"]);
        BOOST_CHECK(a * b == fp4_uv(v["mul"]));
        BOOST_CHECK(a.sqr() == fp4_uv(v["sqr_a"]));
        BOOST_CHECK(b.inv() == fp4_uv(v["inv_b"]));
        BOOST_CHECK(a.frob() == fp4_uv(v["frob1_a"]));
        BOOST_CHECK_EQUAL(fp4_is_square(a), v["is_square_a"].get_bool());
        Fp4 s;
        BOOST_CHECK_EQUAL(fp4_sqrt(s, a), v["is_square_a"].get_bool());
        if (!v["sqrt_a"].isNull()) {
            const Fp4 ks = fp4_uv(v["sqrt_a"]);
            BOOST_CHECK(s == ks || s == -ks);
        }
    }
    for (const UniValue& v : relic_kat()["fp24"].getValues()) {
        const Fp24 a = fp24_uv(v["a"]), b = fp24_uv(v["b"]);
        BOOST_CHECK(a * b == fp24_uv(v["mul"]));
        BOOST_CHECK(a.sqr() == fp24_uv(v["sqr_a"]));
        BOOST_CHECK(a.inv() == fp24_uv(v["inv_a"]));
        BOOST_CHECK(a.frob(1) == fp24_uv(v["frob1_a"]));
        BOOST_CHECK(a.conj() == fp24_uv(v["conj_a"]));
        // byte round trip in RELIC order
        const auto bytes = a.to_bytes();
        Fp24 a2;
        BOOST_CHECK(a2.from_bytes(bytes.data()) && a2 == a);
    }
}

BOOST_AUTO_TEST_CASE(tower_properties)
{
    // Frobenius equals x^p and composes; cyclotomic squaring on GT-like elements
    const auto pl = params::kP;
    const Fp24 a = rand_fp24(), b = rand_fp24();
    Fp24 ap = Fp24::one();
    for (size_t i = 8 * 64; i-- > 0;) {
        ap = ap.sqr();
        if ((pl[i / 64] >> (i % 64)) & 1) ap = ap * a;
    }
    BOOST_CHECK(a.frob(1) == ap);
    BOOST_CHECK(a.frob(1).frob(1) == a.frob(2));
    BOOST_CHECK(a.frob(2).frob(2) == a.frob(4));
    BOOST_CHECK((a * b).frob(1) == a.frob(1) * b.frob(1));
    BOOST_CHECK(a.frob(4).frob(4).frob(4) == a.conj());
    BOOST_CHECK(a * a.inv() == Fp24::one());
    BOOST_CHECK(a.sqr() == a * a);
    // element of the cyclotomic subgroup: a^((p^12 - 1)(p^4 + 1))
    Fp24 c = a.conj() * a.inv();
    c = c.frob(4) * c;
    BOOST_CHECK(c.cyclotomic_sqr() == c.sqr());
    BOOST_CHECK(c.conj() * c == Fp24::one());
    // sparse line multiplication equals the dense product
    const Fp4 l00 = rand_fp4(), l01 = rand_fp4(), l11 = rand_fp4();
    Fp24 L = Fp24::zero();
    L.c0.c0 = l00;
    L.c0.c1 = l01;
    L.c1.c1 = l11;
    BOOST_CHECK(a.mul_line(l00, l01, l11) == a * L);
    // Fp4 / Fp2 roots
    for (int i = 0; i < 20; ++i) {
        const Fp4 x = rand_fp4();
        Fp4 r4;
        BOOST_CHECK(fp4_sqrt(r4, x.sqr()) && r4.sqr() == x.sqr());
        BOOST_CHECK_EQUAL(fp4_is_square(x), fp4_sqrt(r4, x));
        BOOST_CHECK(x.frob().frob().frob().frob() == x);
        const Fp2 y{rand_fp(), rand_fp()};
        Fp2 r2;
        BOOST_CHECK(fp2_sqrt(r2, y.sqr()) && r2.sqr() == y.sqr());
    }
    // pure Fp4 elements in Fp2 and Fp2 * v
    Fp4 r4;
    const Fp2 nonsq{Fp::one(), Fp::one()};
    BOOST_CHECK(fp4_sqrt(r4, Fp4{nonsq, Fp2::zero()}) && r4.sqr() == (Fp4{nonsq, Fp2::zero()}));
}

// ---- groups -------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(group_kats)
{
    const UniValue& k = relic_kat();
    const G1 g1 = G1::generator();
    const G2 g2 = G2::generator();
    for (const UniValue& v : k["g1_mul"].getValues()) {
        const Fr s = fr_hex(v["k"].get_str());
        const G1 want = g1_uv(v["kG"]);
        BOOST_CHECK(g1.mul(s) == want);
        BOOST_CHECK(g1.mul_vartime(s) == want);
    }
    for (const UniValue& v : k["g2_mul"].getValues()) {
        const Fr s = fr_hex(v["k"].get_str());
        const G2 want = g2_uv(v["kG"]);
        BOOST_CHECK(g2.mul(s) == want);
        BOOST_CHECK(g2.mul_vartime(s) == want);
    }
    for (const UniValue& v : k["g1_add"].getValues()) {
        BOOST_CHECK(g1_uv(v["P"]) + g1_uv(v["Q"]) == g1_uv(v["P+Q"]));
    }
    for (const UniValue& v : k["g2_add"].getValues()) {
        BOOST_CHECK(g2_uv(v["P"]) + g2_uv(v["Q"]) == g2_uv(v["P+Q"]));
    }
    for (const UniValue& v : k["g2_psi"].getValues()) {
        BOOST_CHECK(g2_psi(g2_uv(v["P"])) == g2_uv(v["relic_ep4_frb_1"]));
    }
    for (const UniValue& v : k["g1_clear_cofactor"].getValues()) {
        BOOST_CHECK(g1_clear_cofactor(g1_uv(v["P"])) == g1_uv(v["relic_ep_mul_cof"]));
    }
    for (const UniValue& v : k["g2_clear_cofactor"].getValues()) {
        BOOST_CHECK(g2_clear_cofactor(g2_uv(v["P"])) == g2_uv(v["relic_ep4_mul_cof"]));
    }
}

BOOST_AUTO_TEST_CASE(lazy_reduction_edges)
{
    // Fp4 multiplication reduces lazily; hit its bounds with coefficients
    // 0 and p - 1 in every combination and compare with the reduced formula.
    const Fp m1 = -Fp::one();
    for (unsigned ma = 0; ma < 16; ++ma) {
        for (unsigned mb = 0; mb < 16; ++mb) {
            auto mk = [&](unsigned m) {
                auto c = [&](unsigned bit) { return (m >> bit) & 1 ? m1 : Fp::zero(); };
                return Fp4{{c(0), c(1)}, {c(2), c(3)}};
            };
            const Fp4 a = mk(ma), b = mk(mb);
            const Fp4 want{a.c0 * b.c0 + (a.c1 * b.c1).mul_xi(), a.c0 * b.c1 + a.c1 * b.c0};
            BOOST_CHECK(a * b == want);
        }
    }
    for (int i = 0; i < 64; ++i) {
        const Fp x = rand_fp();
        BOOST_CHECK(x.half().dbl() == x);
    }
    BOOST_CHECK(m1.half().dbl() == m1);
    BOOST_CHECK(Fp::one().half().dbl() == Fp::one());
}

//! Skips asm_matches_portable, visibly, where it would compare the portable
//! code with itself (no assembly in this build, or a CPU without ADX/BMI2).
static boost::test_tools::assertion_result FpAsmEnabled(boost::unit_test::test_unit_id)
{
    boost::test_tools::assertion_result r(Fp::asm_enabled());
    r.message() << "Fp assembly not in use on this build/CPU";
    return r;
}

BOOST_AUTO_TEST_CASE(asm_matches_portable, *boost::unit_test::precondition(FpAsmEnabled))
{
    // The assembly base-field routines against the C++ ones: random values,
    // 0, 1, p - 1 and wide values at the top of the redc domain [0, p R).
    using W = detail::WideDefault;
    const Fp m1 = -Fp::one();
    std::vector<Fp> vals{Fp::zero(), Fp::one(), m1, m1 - Fp::one(), Fp::from_u64(2)};
    for (int i = 0; i < 64; ++i) vals.push_back(rand_fp());
    for (const Fp& a : vals) {
        for (const Fp& b : vals) {
            BOOST_CHECK(a * b == a.mul_with<W>(b));
            BOOST_CHECK(Fp::mul_wide(a, b) == Fp::mul_wide_with<W>(a, b));
            const Fp::Wide t = Fp::mul_wide_with<W>(a, b);
            BOOST_CHECK(Fp::reduce(t) == Fp::reduce_with<W>(t));
        }
        BOOST_CHECK(a.sqr() == a.mul_with<W>(a));
    }
    // wide inputs: low half arbitrary, high half anything below p
    for (int i = 0; i < 2000; ++i) {
        Fp::Wide t;
        for (auto& l : t) l = rng()();
        Fp hi;
        for (unsigned k = 0; k < 8; ++k) hi.v[k] = t[8 + k];
        hi.v[7] &= (uint64_t{1} << 60) - 1; // < 2^508 < p
        if (i % 3 == 0) hi = m1;            // p - 1
        if (i % 5 == 0) for (unsigned k = 0; k < 8; ++k) t[k] = ~uint64_t{0};
        for (unsigned k = 0; k < 8; ++k) t[8 + k] = hi.v[k];
        BOOST_CHECK(Fp::reduce(t) == Fp::reduce_with<W>(t));
    }
}

BOOST_AUTO_TEST_CASE(msm_ct_matches_vartime)
{
    const G1 g1 = G1::generator();
    BOOST_CHECK(!g1_msm_ct(std::vector<G1>{g1}, std::vector<Fr>{}).has_value());
    BOOST_CHECK(g1_msm_ct({}, {})->is_infinity());
    // Edge scalars and points: 0, 1, -1, the identity, P and -P together.
    const Fr m1 = -Fr::one();
    const G1 p = g1.mul(rand_fr());
    {
        std::vector<G1> ps{p, p, -p, G1::infinity(), g1, p};
        std::vector<Fr> ks{Fr::zero(), Fr::one(), Fr::one(), rand_fr(), m1, m1};
        G1 want = G1::infinity();
        for (size_t i = 0; i < ps.size(); ++i) want += ps[i].mul_generic(ks[i]);
        BOOST_CHECK(*g1_msm_ct(ps, ks) == want);
        BOOST_CHECK(*g1_msm_ct(ps, ks) == *g1_msm_vartime(ps, ks));
    }
    for (size_t n : {1, 2, 7, 33, 129}) {
        std::vector<G1> ps;
        std::vector<Fr> ks;
        for (size_t i = 0; i < n; ++i) {
            ps.push_back(g1.mul(rand_fr()));
            ks.push_back(rand_fr());
        }
        BOOST_CHECK(*g1_msm_ct(ps, ks) == *g1_msm_vartime(ps, ks));
    }
}

BOOST_AUTO_TEST_CASE(vartime_paths_match_reference)
{
    // Variable-time inversion against Fermat.
    const Fp m1 = -Fp::one();
    for (const Fp& a : {Fp::zero(), Fp::one(), m1, Fp::from_u64(2), rand_fp(), rand_fp()}) {
        BOOST_CHECK(a.inv_vartime() == a.inv());
    }
    for (int i = 0; i < 32; ++i) {
        const Fp a = rand_fp();
        BOOST_CHECK(a.inv_vartime() == a.inv());
        const Fr x = rand_fr();
        BOOST_CHECK(x.inv_vartime() == x.inv());
        const Fp4 y = rand_fp4();
        BOOST_CHECK(y.inv_vartime() * y == Fp4::one());
    }
    BOOST_CHECK((-Fr::one()).inv_vartime() == -Fr::one());
    // Jacobi-symbol residue tests against the Legendre exponentiations
    for (const Fp& a : {Fp::zero(), Fp::one(), m1, Fp::from_u64(2), Fp::from_u64(4)}) {
        BOOST_CHECK_EQUAL(fp_is_square_vartime(a), fp_is_square(a));
    }
    for (int i = 0; i < 64; ++i) {
        const Fp a = rand_fp();
        BOOST_CHECK_EQUAL(fp_is_square_vartime(a), fp_is_square(a));
        BOOST_CHECK(fp_is_square_vartime(a.sqr()));
        const Fp4 b = rand_fp4();
        BOOST_CHECK_EQUAL(fp4_is_square_vartime(b), fp4_is_square(b));
        BOOST_CHECK(fp4_is_square_vartime(b.sqr()));
        // square roots (either root) for squares, failure for non-squares
        Fp2 r2;
        const Fp2 c{rand_fp(), rand_fp()};
        BOOST_CHECK_EQUAL(fp2_sqrt(r2, c), fp_is_square(c.norm()));
        BOOST_CHECK(fp2_sqrt(r2, c.sqr()) && (r2 == c || r2 == -c));
        Fp4 r4;
        BOOST_CHECK_EQUAL(fp4_sqrt(r4, b), fp4_is_square(b));
        BOOST_CHECK(fp4_sqrt(r4, b.sqr()) && (r4 == b || r4 == -b));
    }

    // mul_vartime / MSM against the generic complete-formula ladder, on
    // both the Straus and the Pippenger sizes, with identity inputs, equal
    // and opposite points (the Jacobian exceptional cases) and zero scalars.
    const G1 g1 = G1::generator();
    const G2 g2 = G2::generator();
    for (const Fr& k : {Fr::zero(), Fr::one(), -Fr::one(), Fr::from_u64(2), rand_fr()}) {
        BOOST_CHECK(g1.mul_vartime(k) == g1.mul_generic(k));
        BOOST_CHECK(g2.mul_vartime(k) == g2.mul_generic(k));
    }
    BOOST_CHECK(G1::infinity().mul_vartime(rand_fr()).is_infinity());
    for (size_t n : {0, 1, 2, 5, 20, 64, 150, 300}) {
        std::vector<G1> ps;
        std::vector<G2> qs;
        std::vector<Fr> ks;
        G1 want1 = G1::infinity();
        G2 want2 = G2::infinity();
        for (size_t i = 0; i < n; ++i) {
            G1 p = g1.mul(rand_fr());
            G2 q = g2.mul(rand_fr());
            if (i % 5 == 1) p = ps[i - 1];               // repeat
            if (i % 5 == 2) p = -ps[i - 1];              // negation
            if (i % 11 == 4) p = G1::infinity();
            if (i % 5 == 1) q = qs[i - 1];
            if (i % 13 == 6) q = G2::infinity();
            if (i % 9 == 7) p = G1{p.X * Fp::from_u64(5), p.Y * Fp::from_u64(5), p.Z * Fp::from_u64(5)};
            Fr k = rand_fr();
            if (i % 7 == 3) k = Fr::zero();
            if (i % 5 == 1) k = ks[i - 1];               // same scalar: equal digits
            if (i % 17 == 9) k = -Fr::one();
            ps.push_back(p);
            qs.push_back(q);
            ks.push_back(k);
            want1 += p.mul_generic(k);
            want2 += q.mul_generic(k);
        }
        BOOST_CHECK(*g1_msm_vartime(ps, ks) == want1);
        if (n <= 64) BOOST_CHECK(*g2_msm_vartime(qs, ks) == want2);
    }
    // a degenerate input propagates (fails closed)
    {
        std::vector<G1> ps{g1, G1{Fp::zero(), Fp::zero(), Fp::zero()}};
        std::vector<Fr> ks{Fr::one(), Fr::one()};
        BOOST_CHECK(g1_msm_vartime(ps, ks)->is_degenerate());
    }
    // Repeated scalars, as for the range-proof Gi terms (all times -z): the
    // MSM merges the terms sharing a scalar, here with equal and opposite
    // points among them, plus one group that sums to the identity, in
    // between terms with scalars of their own.
    {
        const Fr k = rand_fr(), k2 = rand_fr();
        std::vector<G1> ps;
        std::vector<G2> qs;
        std::vector<Fr> ks;
        ps.reserve(203);
        qs.reserve(83);
        ks.reserve(203);
        G1 want1 = G1::infinity();
        G2 want2 = G2::infinity();
        for (size_t i = 0; i < 200; ++i) {
            G1 p = i % 4 == 0 ? g1 : g1.mul(rand_fr());
            if (i % 9 == 5) p = -ps[i - 1];
            const Fr ki = i % 10 == 7 ? rand_fr() : k;
            ps.push_back(p);
            ks.push_back(ki);
            want1 += p.mul_generic(ki);
            if (i < 80) {
                G2 q = i % 4 == 0 ? g2 : g2.mul(rand_fr());
                if (i % 9 == 5) q = -qs[i - 1];
                qs.push_back(q);
                want2 += q.mul_generic(ki);
            }
        }
        const G1 p = g1.mul(rand_fr());
        const G2 q = g2.mul(rand_fr());
        for (const G1& t : {p, -p, p.dbl() - p.dbl()}) {
            ps.push_back(t);
            ks.push_back(k2);
        }
        for (const G2& t : {q, -q, q - q}) qs.push_back(t);
        std::vector<Fr> ks_q(ks.begin(), ks.begin() + 80);
        ks_q.insert(ks_q.end(), 3, k2);
        BOOST_CHECK(*g1_msm_vartime(ps, ks) == want1);
        BOOST_CHECK(*g2_msm_vartime(qs, ks_q) == want2);
    }

    // Equal and opposite points under different scalars. Scalars k and k + 1
    // split into GLV/GLS sub-scalars that agree in all but the lowest window
    // (bar a rare carry), so in the Pippenger windows the two terms land in
    // the same bucket: equal points must double there, opposite ones cancel
    // and leave the bucket empty for the next point. (Equal scalars would be
    // merged before the buckets, see merge_equal_scalars, so they cannot
    // exercise this.) The terms come first, before the random filler, so
    // each pair meets in otherwise empty buckets; the filler makes the MSM
    // large enough for the batch-affine buckets (kAffineMin terms).
    for (int rep = 0; rep < 4; ++rep) {
        std::vector<G1> ps;
        std::vector<G2> qs;
        std::vector<Fr> ks;
        G1 want1 = G1::infinity();
        G2 want2 = G2::infinity();
        const auto push = [&](const G1& p, const G2& q, const Fr& k) {
            ps.push_back(p);
            qs.push_back(q);
            ks.push_back(k);
            want1 += p.mul_generic(k);
            want2 += q.mul_generic(k);
        };
        const Fr one = Fr::one();
        const G1 p0 = g1.mul(rand_fr()), p1 = g1.mul(rand_fr()), p2 = g1.mul(rand_fr());
        const G2 q0 = g2.mul(rand_fr()), q1 = g2.mul(rand_fr()), q2 = g2.mul(rand_fr());
        const Fr k0 = rand_fr(), k1 = rand_fr(), k2 = rand_fr();
        push(p0, q0, k0);
        push(p0, q0, k0 + one); // doubling
        push(p1, q1, k1);
        push(-p1, -q1, k1 + one); // cancellation
        push(p2, q2, k2);
        push(-p2, -q2, k2 + one);       // cancellation ...
        push(p2, q2, k2 + one + one);   // ... then the emptied bucket is reused
        push(-p2, -q2, k2 + one + one + one);
        for (int i = 0; i < 120; ++i) push(g1.mul(rand_fr()), g2.mul(rand_fr()), rand_fr());
        BOOST_CHECK(*g1_msm_vartime(ps, ks) == want1);
        BOOST_CHECK(*g2_msm_vartime(qs, ks) == want2);
        // The constant-time MSM gives the same sum.
        BOOST_CHECK(*g1_msm_ct(ps, ks) == want1);
    }

    // Subgroup checks against [r]P == 0 on cofactor-torsion points [r]R,
    // and cofactor clearing against the complete-formula versions.
    for (int i = 0; i < 6; ++i) {
        const G1 R = rand_curve_point();
        const G2 S = rand_twist_point();
        const G1 T1 = R.mul_limbs_vartime(params::kR.data(), params::kR.size());
        const G2 T2 = S.mul_limbs_vartime(params::kR.data(), params::kR.size());
        const G1 P = g1.mul(rand_fr());
        const G2 Q = g2.mul(rand_fr());
        for (const G1& X : {R, T1, P, P + T1, R.dbl(), P.dbl() + R.dbl()}) {
            if (X.is_degenerate()) continue;
            BOOST_CHECK_EQUAL(g1_in_subgroup_vartime(X), g1_in_subgroup_reference_vartime(X));
        }
        for (const G2& X : {S, T2, Q, Q + T2}) {
            BOOST_CHECK_EQUAL(g2_in_subgroup_vartime(X), g2_in_subgroup_reference_vartime(X));
        }
        BOOST_CHECK(g1_clear_cofactor(R) == R.dbl().mul_u64_vartime(params::kG1HEff / 2));
        const G2 xS = S.mul_by_z_vartime(), x2S = xS.mul_by_z_vartime();
        const G2 x3S = x2S.mul_by_z_vartime(), x4S = x3S.mul_by_z_vartime();
        G2 want = x4S - x3S - S;
        want += g2_psi(x3S - x2S);
        want += g2_psi(g2_psi(x2S - xS));
        want += g2_psi(g2_psi(g2_psi(xS - S)));
        want += g2_psi(g2_psi(g2_psi(g2_psi(S.dbl()))));
        BOOST_CHECK(g2_clear_cofactor(S) == want);
    }
}

BOOST_AUTO_TEST_CASE(fixed_base_msm)
{
    // G1FixedBases against the generic MSM: subsets, repeated indices, zero
    // scalars, the identity as a base, and several window sizes.
    const G1 g1 = G1::generator();
    std::vector<G1> bases;
    bases.reserve(40);
    for (int i = 0; i < 40; ++i) bases.push_back(g1.mul(rand_fr()));
    bases[5] = G1::infinity();
    bases[6] = -bases[7];
    for (unsigned c : {2u, 5u, 9u}) {
        const G1FixedBases tab(bases, c);
        BOOST_REQUIRE_EQUAL(tab.size(), bases.size());
        for (size_t n : {0, 1, 3, 17, 60}) {
            std::vector<size_t> idx;
            std::vector<Fr> ks;
            std::vector<G1> pts;
            idx.reserve(n);
            ks.reserve(n);
            pts.reserve(n);
            for (size_t t = 0; t < n; ++t) {
                const size_t i = (t * 7 + c) % bases.size();
                idx.push_back(t % 4 == 3 ? idx[t - 1] : i);
                ks.push_back(t % 6 == 2 ? Fr::zero() : (t % 6 == 4 ? -Fr::one() : rand_fr()));
                pts.push_back(bases[idx.back()]);
            }
            BOOST_CHECK(*tab.msm_vartime(idx, ks) == *g1_msm_vartime(pts, ks));
        }
        const std::vector<size_t> bad{bases.size()};
        const std::vector<Fr> one{Fr::one()};
        BOOST_CHECK(!tab.msm_vartime(bad, one));
        BOOST_CHECK(!tab.msm_vartime(std::vector<size_t>{0, 1}, one));
    }
    const std::vector<G1> with_degenerate{g1, G1{Fp::zero(), Fp::zero(), Fp::zero()}};
    BOOST_CHECK_EQUAL(G1FixedBases(with_degenerate).size(), 0U);
}

BOOST_AUTO_TEST_CASE(ct_endomorphism_mul)
{
    // The constant-time GLV/GLS multiplication against the generic
    // fixed-window one, on edge scalars around r, the GLV lattice and the
    // base-|z| digit boundaries, plus random ones.
    const Fr zabs = Fr::from_u64(params::kZAbs);
    const Fr z4 = zabs.sqr().sqr();
    std::vector<Fr> ks = {Fr::zero(), Fr::one(), Fr::from_u64(2), -Fr::one(), -Fr::from_u64(2),
                          z4, z4 - Fr::one(), z4 + Fr::one(), z4.dbl() - Fr::one(), z4.dbl(), -z4,
                          z4.sqr(), z4.sqr() - Fr::one(), -z4.dbl() + Fr::one()};
    Fr zi = Fr::one();
    for (int i = 1; i <= 8; ++i) {
        zi = zi * zabs;
        ks.push_back(zi);
        ks.push_back(zi - Fr::one());
        ks.push_back(-zi);
    }
    for (int i = 0; i < 6; ++i) {
        const Fr c = Fr::from_u64(rng()() >> 40);
        ks.push_back(z4 * c);                       // lattice multiples (a = 0)
        ks.push_back(z4 * c + z4 - Fr::one());      // a = z^4 - 1
        ks.push_back(rand_fr());
    }
    const Big bz4 = Big::from_limbs(params::kZ4);
    const Big bzabs = Big::from_u64(params::kZAbs);
    Big two205 = Big::from_u64(1);
    for (int i = 0; i < 205; ++i) two205 = add(two205, two205);
    const G1 g1 = G1::generator().mul_generic(rand_fr());
    const G2 g2 = G2::generator().mul_generic(rand_fr());
    for (const Fr& k : ks) {
        const Big bk = Big::from_limbs(k.to_canonical());
        std::array<uint64_t, 4> a, b;
        g1_glv_split(k, a, b);
        const Big ba = Big::from_limbs(a), bb = Big::from_limbs(b);
        BOOST_CHECK(add(ba, mul(bb, bz4)) == bk);
        BOOST_CHECK(cmp(ba, add(bz4, bz4)) < 0);
        BOOST_CHECK(cmp(bb, two205) < 0);
        std::array<uint64_t, 8> d;
        g2_gls_digits(k, d);
        Big acc;
        for (int i = 7; i >= 0; --i) {
            BOOST_CHECK(d[i] < params::kZAbs);
            acc = add(mul(acc, bzabs), Big::from_u64(d[i]));
        }
        BOOST_CHECK(acc == bk);
        BOOST_CHECK(g1.mul(k) == g1.mul_generic(k));
        BOOST_CHECK(g2.mul(k) == g2.mul_generic(k));
        BOOST_CHECK(g1.mul(k) == g1.mul_vartime(k));
        BOOST_CHECK(g2.mul(k) == g2.mul_vartime(k));
    }
    BOOST_CHECK(G1::infinity().mul(rand_fr()).is_infinity());
    BOOST_CHECK(G2::infinity().mul(rand_fr()).is_infinity());
}

BOOST_AUTO_TEST_CASE(group_properties)
{
    const G1 g1 = G1::generator();
    const G2 g2 = G2::generator();
    // group law, identities, exceptional cases of the complete formulas
    BOOST_CHECK((g1 + G1::infinity()) == g1);
    BOOST_CHECK((g1 - g1).is_infinity());
    BOOST_CHECK(g1 + g1 == g1.dbl());
    BOOST_CHECK(G1::infinity().dbl().is_infinity());
    BOOST_CHECK((g2 - g2).is_infinity());
    BOOST_CHECK(g2 + g2 == g2.dbl());
    BOOST_CHECK(g1.mul(Fr::zero()).is_infinity());
    BOOST_CHECK(g2.mul(Fr::one()) == g2);
    BOOST_CHECK(g1.mul(-Fr::one()) == -g1);
    for (int i = 0; i < 8; ++i) {
        const Fr a = rand_fr(), b = rand_fr();
        // constant-time and variable-time paths agree
        BOOST_CHECK(g1.mul(a) == g1.mul_vartime(a));
        BOOST_CHECK(g2.mul(a) == g2.mul_vartime(a));
        BOOST_CHECK(g1.mul(a) + g1.mul(b) == g1.mul(a + b));
        BOOST_CHECK(g2.mul(a).mul(b) == g2.mul(a * b));
        const G1 P = g1.mul(a);
        const G2 Q = g2.mul(b);
        BOOST_CHECK(P.is_on_curve() && Q.is_on_curve());
        BOOST_CHECK(g1_in_subgroup_vartime(P) && g2_in_subgroup_vartime(Q));
        // subgroup checks reject cofactor / twist points, fast == reference
        const G1 R = rand_curve_point();
        const G2 S = rand_twist_point();
        BOOST_CHECK_EQUAL(g1_in_subgroup_vartime(R), g1_in_subgroup_reference_vartime(R));
        BOOST_CHECK_EQUAL(g2_in_subgroup_vartime(S), g2_in_subgroup_reference_vartime(S));
        BOOST_CHECK(!g1_in_subgroup_vartime(R));
        BOOST_CHECK(!g2_in_subgroup_vartime(S));
        // cofactor clearing lands in the subgroup
        BOOST_CHECK(g1_in_subgroup_reference_vartime(g1_clear_cofactor(R)));
        BOOST_CHECK(g2_in_subgroup_reference_vartime(g2_clear_cofactor(S)));
        BOOST_CHECK(!g2_clear_cofactor(S).is_infinity());
        // a point of small order on E: (0, 1) has order 3, (-1, 0) order 2
        BOOST_CHECK(!g1_in_subgroup_vartime(G1::from_affine(Fp::zero(), Fp::one())));
        BOOST_CHECK(!g1_in_subgroup_vartime(G1::from_affine(-Fp::one(), Fp::zero())));
        // subgroup point plus a 2- or 3-torsion point, and the three 2-torsion points
        const Fp beta = Fp::from_mont(params::kBeta);
        for (const Fp& x : {-Fp::one(), -beta, -beta.sqr()}) {
            const G1 T2 = G1::from_affine(x, Fp::zero());
            BOOST_CHECK(T2.is_on_curve());
            BOOST_CHECK(!g1_in_subgroup_vartime(T2));
            BOOST_CHECK(!g1_in_subgroup_vartime(P + T2));
            BOOST_CHECK(!g1_in_subgroup_reference_vartime(P + T2));
            // the complete formulas break down on P - Q of order 2: the result
            // is the absorbing degenerate triple, never equal to anything
            const G1 D = T2 + G1::infinity();
            BOOST_CHECK(D.is_degenerate() && !(D == D) && !D.is_infinity() && !D.is_on_curve());
            BOOST_CHECK((D + P).is_degenerate() && D.dbl().is_degenerate());
        }
        BOOST_CHECK(!g1_in_subgroup_vartime(P + G1::from_affine(Fp::zero(), Fp::one())));
    }
    // MSM agrees with the naive sum
    for (size_t n : {1, 3, 8, 33, 100}) {
        std::vector<G1> ps;
        std::vector<G2> qs;
        std::vector<Fr> ks;
        G1 want1 = G1::infinity();
        G2 want2 = G2::infinity();
        for (size_t i = 0; i < n; ++i) {
            ps.push_back(g1.mul(rand_fr()));
            qs.push_back(g2.mul(rand_fr()));
            ks.push_back(i % 7 == 3 ? Fr::zero() : rand_fr());
            want1 += ps.back().mul_vartime(ks.back());
            want2 += qs.back().mul_vartime(ks.back());
        }
        BOOST_CHECK(*g1_msm_vartime(ps, ks) == want1);
        if (n <= 33) BOOST_CHECK(*g2_msm_vartime(qs, ks) == want2);
    }
}

// ---- pairing ------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(pairing_kats)
{
    for (const UniValue& v : relic_kat()["pairing"].getValues()) {
        const G1 P = g1_uv(v["P"]);
        const G2 Q = g2_uv(v["Q"]);
        BOOST_CHECK(P == G1::generator().mul(fr_hex(v["a"].get_str())));
        BOOST_CHECK(Q == G2::generator().mul(fr_hex(v["b"].get_str())));
        const Fp24 f = miller_loop(std::span<const G1>(&P, 1), std::span<const G2>(&Q, 1));
        BOOST_CHECK(f == fp24_uv(v["miller_loop"])); // same formulas as RELIC
        BOOST_CHECK(final_exponentiation(f) == fp24_uv(v["e"]));
        BOOST_CHECK(pairing(P, Q) == fp24_uv(v["e"]));
    }
    for (const UniValue& v : relic_kat()["final_exp"].getValues()) {
        BOOST_CHECK(final_exponentiation(fp24_uv(v["f"])) == fp24_uv(v["pp_exp_k24"]));
    }
}

BOOST_AUTO_TEST_CASE(pairing_properties)
{
    const G1 g1 = G1::generator();
    const G2 g2 = G2::generator();
    const Fp24 e = pairing(g1, g2);
    BOOST_CHECK(!e.is_one()); // non-degenerate
    BOOST_CHECK(gt_in_subgroup_vartime(e));
    BOOST_CHECK(gt_pow_z(e) == gt_pow_vartime(e, -fr_hex("800000ffff801")));
    // compressed squaring in gt_pow_z: identity, and elements of the
    // cyclotomic subgroup that are not in GT (easy part of random elements)
    BOOST_CHECK(gt_pow_z(Fp24::one()).is_one());
    for (int i = 0; i < 4; ++i) {
        const Fp24 m = rand_fp24();
        Fp24 cy = m.conj() * m.inv();
        cy = cy.frob(4) * cy;
        const Fp24 z = gt_pow_vartime(cy, fr_hex("800000ffff801")).conj(); // cy^z, z < 0
        BOOST_CHECK(gt_pow_z(cy) == z);
        BOOST_CHECK(gt_pow_z(cy.conj()) == z.conj());
    }
    for (int i = 0; i < 3; ++i) {
        const Fr a = rand_fr(), b = rand_fr();
        const Fp24 eab = pairing(g1.mul(a), g2.mul(b));
        BOOST_CHECK(eab == gt_pow_vartime(e, a * b));
        BOOST_CHECK(eab == pairing(g1.mul(a * b), g2));
        BOOST_CHECK(eab == pairing(g1, g2.mul(a * b)));
        // multi-pairing equals the product and the check API agrees
        const G1 Ps[3] = {g1.mul(a), g1.mul(b), -g1.mul(a * b + Fr::one())};
        const G2 Qs[3] = {g2.mul(b), g2.mul(a), g2};
        const Fp24 m = multi_pairing(Ps, Qs);
        BOOST_CHECK(m == pairing(Ps[0], Qs[0]) * pairing(Ps[1], Qs[1]) * pairing(Ps[2], Qs[2]));
        // e(aP, bQ) e(bP, aQ) e(-(2ab)P, Q) == 1
        const G1 Ps2[3] = {g1.mul(a), g1.mul(b), -g1.mul(a * b + a * b)};
        BOOST_CHECK(pairing_check(Ps2, Qs));
        BOOST_CHECK(!pairing_check(Ps, Qs));
    }
    // infinity contributes 1
    BOOST_CHECK(pairing(G1::infinity(), g2).is_one());
    BOOST_CHECK(pairing(g1, G2::infinity()).is_one());
    // RELIC's pairing is the cube of the textbook one: e = f^(3 (p^24-1)/r).
    // Consistency with that: e^((r+1)/3 ... ) is not checked; e is in mu_r.
}

// ---- hash to curve -------------------------------------------------------------------

namespace {
//! expand_message_xmd with SHA-256, only to reproduce RELIC's ep_map_dst.
std::vector<uint8_t> expand_message_xmd_sha256(std::span<const uint8_t> msg, std::span<const uint8_t> dst, size_t len)
{
    const size_t ell = (len + 31) / 32;
    const uint8_t dl = (uint8_t)dst.size(), zero = 0, one = 1;
    const uint8_t zpad[64] = {}, lib[2] = {(uint8_t)(len >> 8), (uint8_t)len};
    uint8_t b0[32], bi[32];
    CSHA256().Write(zpad, 64).Write(msg.data(), msg.size()).Write(lib, 2).Write(&zero, 1).Write(dst.data(), dst.size()).Write(&dl, 1).Finalize(b0);
    CSHA256().Write(b0, 32).Write(&one, 1).Write(dst.data(), dst.size()).Write(&dl, 1).Finalize(bi);
    std::vector<uint8_t> out(bi, bi + 32);
    for (size_t i = 2; i <= ell; ++i) {
        uint8_t x[32];
        for (int j = 0; j < 32; ++j) x[j] = b0[j] ^ bi[j];
        const uint8_t idx = (uint8_t)i;
        CSHA256().Write(x, 32).Write(&idx, 1).Write(dst.data(), dst.size()).Write(&dl, 1).Finalize(bi);
        out.insert(out.end(), bi, bi + 32);
    }
    out.resize(len);
    return out;
}
} // namespace


BOOST_AUTO_TEST_CASE(hash_to_curve_kats)
{
    const UniValue& h = h2c_kat();
    BOOST_CHECK_EQUAL(h["suite"]["L"].getInt<int>(), (int)kHashToFieldL);
    size_t n = 0;
    for (const UniValue& grp : h["hash_to_curve"]["G1"].getValues()) {
        const std::string dst = grp["dst"].get_str();
        for (const UniValue& v : grp["vectors"].getValues()) {
            const std::string msg = v["msg"].get_str();
            const auto u = *hash_to_field_fp(str_bytes(msg), str_bytes(dst), 2);
            BOOST_CHECK(u[0] == fp_hex(v["u"][0].get_str()));
            BOOST_CHECK(u[1] == fp_hex(v["u"][1].get_str()));
            BOOST_CHECK(map_to_curve_g1(u[0]) == g1_uv(v["Q0"]));
            BOOST_CHECK(map_to_curve_g1(u[1]) == g1_uv(v["Q1"]));
            const G1 P = *hash_to_g1(str_bytes(msg), str_bytes(dst));
            BOOST_CHECK(P == g1_uv(v["P"]));
            uint8_t enc[64];
            BOOST_REQUIRE(g1_compress(enc, P));
            BOOST_CHECK_EQUAL(HexStr(enc), v["P_compressed"].get_str());
            ++n;
        }
    }
    for (const UniValue& grp : h["hash_to_curve"]["G2"].getValues()) {
        const std::string dst = grp["dst"].get_str();
        for (const UniValue& v : grp["vectors"].getValues()) {
            const std::string msg = v["msg"].get_str();
            const auto u = *hash_to_field_fp4(str_bytes(msg), str_bytes(dst), 2);
            BOOST_CHECK(u[0] == fp4_uv(v["u"][0]));
            BOOST_CHECK(u[1] == fp4_uv(v["u"][1]));
            BOOST_CHECK(map_to_curve_g2(u[0]) == g2_uv(v["Q0"]));
            BOOST_CHECK(map_to_curve_g2(u[1]) == g2_uv(v["Q1"]));
            const G2 P = *hash_to_g2(str_bytes(msg), str_bytes(dst));
            BOOST_CHECK(P == g2_uv(v["P"]));
            uint8_t enc[256];
            BOOST_REQUIRE(g2_compress(enc, P));
            BOOST_CHECK_EQUAL(HexStr(enc), v["P_compressed"].get_str());
            ++n;
        }
    }
    BOOST_CHECK(n >= 20);
    // RELIC's ep_map_dst is the same hash to G1 except for the expander:
    // RELIC uses SHA-256, the suites here SHA-512. With a SHA-256
    // expand_message_xmd (test-only, below) the vectors must match.
    const UniValue& rm = relic_kat()["relic_map"];
    const std::string dst = rm["ep_map_dst_dst"].get_str();
    for (const UniValue& v : rm["ep_map_dst"].getValues()) {
        const auto bytes = expand_message_xmd_sha256(str_bytes(v["msg"].get_str()), str_bytes(dst), 2 * kHashToFieldL);
        const Fp u0 = Fp::from_bytes_wide(bytes.data(), kHashToFieldL);
        const Fp u1 = Fp::from_bytes_wide(bytes.data() + kHashToFieldL, kHashToFieldL);
        const G1 P = g1_mul_heff_half_vartime(map_to_curve_g1(u0).dbl() + map_to_curve_g1(u1).dbl());
        BOOST_CHECK(P == g1_uv(v["P"]));
    }
    // expand_message_xmd(SHA-512): RFC 9380 appendix K.2 (msg "", 32 bytes)
    // and two more lengths against contrib/curve-eval/bls24_ref.py.
    const std::string xdst = "QUUX-V01-CS02-with-expander-SHA512-256";
    BOOST_CHECK_EQUAL(HexStr(*expand_message_xmd(str_bytes(""), str_bytes(xdst), 0x20)),
                      "6b9a7312411d92f921c6f68ca0b6380730a1a4d982c507211a90964c394179ba");
    BOOST_CHECK_EQUAL(HexStr(*expand_message_xmd(str_bytes("abc"), str_bytes(xdst), 0x20)),
                      "0da749f12fbe5483eb066a5f595055679b976e93abe9be6f0f6318bce7aca8dc");
    BOOST_CHECK_EQUAL(HexStr(*expand_message_xmd(str_bytes(""), str_bytes(xdst), 0x80)),
                      "41b037d1734a5f8df225dd8c7de38f851efdb45c372887be655212d07251b921b052b62eaed99b46f72f2ef4cc96bfaf2"
                      "54ebbbec091e1a3b9e4fb5e5b619d2e0c5414800a1d882b62bb5cd1778f098b8eb6cb399d5d9d18f5d5842cf5d13d7eb0"
                      "0a7cff859b605da678b318bd0e65ebff70bec88c753b159a805d2c89c55961");
    // outputs are in the subgroups; oversize DST path runs
    const std::string big_dst(300, 'D');
    const G2 Q = *hash_to_g2(str_bytes("x"), str_bytes(big_dst));
    BOOST_CHECK(g2_in_subgroup_reference_vartime(Q) && !Q.is_infinity());
    BOOST_CHECK(g1_in_subgroup_reference_vartime(*encode_to_g1(str_bytes("x"), str_bytes(dst))));
    BOOST_CHECK_EQUAL(expand_message_xmd(str_bytes("abc"), str_bytes(dst), 100)->size(), 100U);
    // failure cases return nullopt instead of aborting (regression)
    BOOST_CHECK(!expand_message_xmd(str_bytes("abc"), str_bytes(""), 32));          // empty DST (RFC 9380 3.1)
    BOOST_CHECK(!expand_message_xmd(str_bytes("abc"), str_bytes(dst), 255 * 64 + 1)); // ell > 255
    BOOST_CHECK(expand_message_xmd(str_bytes("abc"), str_bytes(dst), 255 * 64));
    BOOST_CHECK(!hash_to_g1(str_bytes("abc"), str_bytes("")));
    BOOST_CHECK(!hash_to_g2(str_bytes("abc"), str_bytes("")));
    BOOST_CHECK(!encode_to_g1(str_bytes("abc"), str_bytes("")));
    BOOST_CHECK(!encode_to_g2(str_bytes("abc"), str_bytes("")));
    BOOST_CHECK(!hash_to_field_fp(str_bytes("abc"), str_bytes(dst), 200)); // 200 * 88 > 255 * 64
}

BOOST_AUTO_TEST_CASE(two_torsion_regressions)
{
    // map_to_curve_g1(0) is the order-2 point (-1, 0) (SvdW exceptional
    // input). Before the fix, clearing its cofactor started from O and hit
    // O + T, which the complete formulas turn into (0 : 0 : 0), and
    // compressing that aborted.
    const G1 T = map_to_curve_g1(Fp::zero());
    BOOST_CHECK(T == G1::from_affine(-Fp::one(), Fp::zero()));
    BOOST_CHECK(T.dbl().is_infinity()); // doubling an order-2 point is fine
    BOOST_CHECK(g1_clear_cofactor(T).is_infinity());
    BOOST_CHECK(!g1_clear_cofactor(T).is_degenerate());
    const Fp beta = Fp::from_mont(params::kBeta);
    const G1 g = G1::generator().mul(Fr::from_u64(12345));
    for (const Fp& x : {-Fp::one(), -beta, -beta.sqr()}) {
        const G1 T2 = G1::from_affine(x, Fp::zero());
        // [1 - z](g + T2) = [1 - z] g, since 1 - z is even
        const G1 C = g1_clear_cofactor(g + T2);
        BOOST_CHECK(!C.is_degenerate() && C == g.mul_u64_vartime(params::kG1HEff));
        BOOST_CHECK(g1_in_subgroup_vartime(C));
        // the generic paths are documented as odd-order only; they still fail
        // closed (degenerate, unequal to everything) rather than lie
        const G1 D = T2.mul_u64_vartime(3);
        BOOST_CHECK(D.is_degenerate() && !(D == T2));
        uint8_t enc[64];
        BOOST_CHECK(!g1_compress(enc, D)); // error, not abort
        // y = 0 has one encoding: S set is rejected even without subgroup check
        BOOST_REQUIRE(g1_compress(enc, T2));
        BOOST_CHECK_EQUAL(enc[0] & 0x20, 0);
        G1 out;
        BOOST_CHECK(g1_decode(out, enc, false) == DecodeError::OK && out == T2);
        enc[0] |= 0x20;
        BOOST_CHECK(g1_decode(out, enc, false) == DecodeError::NON_CANONICAL_SIGN);
        BOOST_CHECK(g1_decode(out, enc, true) == DecodeError::NON_CANONICAL_SIGN);
    }
    // hash_to_g1 doubles before adding: identical u values (Q0 == Q1) and
    // 2-torsion map outputs give valid results
    const auto ok = hash_to_g1(str_bytes("abc"), str_bytes("D"));
    BOOST_CHECK(ok && g1_in_subgroup_vartime(*ok));
    // E'(Fp4) has odd order (h2 odd), so G2 has no analogous issue
    const Big h2 = Big::from_hex(relic_kat()["constants"]["h2"].get_str());
    BOOST_CHECK(!h2.d.empty() && (h2.d[0] & 1) == 1);
}

BOOST_AUTO_TEST_CASE(pairing_fails_closed)
{
    const G1 g1 = G1::generator();
    const G2 g2 = G2::generator();
    // degenerate (0 : 0 : 0) inputs must not be skipped like infinity
    const G1 D = G1::from_affine(-Fp::one(), Fp::zero()) + G1::infinity();
    BOOST_REQUIRE(D.is_degenerate());
    BOOST_CHECK(pairing(D, g2).is_zero());
    BOOST_CHECK(!pairing(D, g2).is_one());
    {
        const G1 Ps[2] = {D, -g1};
        const G2 Qs[2] = {g2, G2::infinity()};
        BOOST_CHECK(!pairing_check(Ps, Qs));
        const G1 Ps2[2] = {g1, -g1};
        const G2 Qs2[2] = {g2, g2};
        BOOST_CHECK(pairing_check(Ps2, Qs2));
    }
    const G2 D2{Fp4::zero(), Fp4::zero(), Fp4::zero()};
    BOOST_CHECK(!pairing(g1, D2).is_one());
    // off-curve inputs
    const G1 off = G1::from_affine(Fp::one(), Fp::one());
    BOOST_CHECK(!off.is_on_curve() && pairing(off, g2).is_zero());
    const G2 off2 = G2::from_affine(Fp4::one(), Fp4::one());
    BOOST_CHECK(!off2.is_on_curve() && pairing(g1, off2).is_zero());
    // infinity still contributes 1
    BOOST_CHECK(pairing(G1::infinity(), g2).is_one());
    BOOST_CHECK(pairing(g1, G2::infinity()).is_one());
    // mismatched lengths fail instead of truncating
    {
        const G1 Ps[2] = {g1, -g1};
        const G2 Qs[1] = {g2};
        BOOST_CHECK(!pairing_check(Ps, Qs));
        BOOST_CHECK(multi_pairing(Ps, Qs).is_zero());
        const G1 Ps0[1] = {G1::infinity()};
        const G2 Qs2[2] = {G2::infinity(), G2::infinity()};
        BOOST_CHECK(!pairing_check(Ps0, Qs2));
    }
    // MSM likewise rejects mismatched lengths
    const G1 pts[2] = {g1, g1};
    const Fr ks[1] = {Fr::one()};
    BOOST_CHECK(!g1_msm_vartime(pts, ks));
    const G2 qpts[1] = {g2};
    const Fr ks2[2] = {Fr::one(), Fr::one()};
    BOOST_CHECK(!g2_msm_vartime(qpts, ks2));
}

// ---- serialization -------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(serialization_kats)
{
    const UniValue& pts = h2c_kat()["points"];
    for (const UniValue& v : pts["G1"]["valid"].getValues()) {
        const auto enc = ParseHex(v["encoding"].get_str());
        G1 P;
        BOOST_CHECK_MESSAGE(g1_decode(P, enc) == DecodeError::OK, v["name"].get_str());
        BOOST_CHECK(P == g1_uv(v["point"]));
        uint8_t out[64];
        BOOST_REQUIRE(g1_compress(out, P));
        BOOST_CHECK(std::equal(out, out + 64, enc.begin()));
    }
    for (const UniValue& v : pts["G1"]["invalid"].getValues()) {
        const auto enc = ParseHex(v["encoding"].get_str());
        G1 P;
        BOOST_CHECK_EQUAL(decode_error_string(g1_decode(P, enc)), v["error"].get_str());
    }
    for (const UniValue& v : pts["G2"]["valid"].getValues()) {
        const auto enc = ParseHex(v["encoding"].get_str());
        G2 Q;
        BOOST_CHECK_MESSAGE(g2_decode(Q, enc) == DecodeError::OK, v["name"].get_str());
        BOOST_CHECK(Q == g2_uv(v["point"]));
        uint8_t out[256];
        BOOST_REQUIRE(g2_compress(out, Q));
        BOOST_CHECK(std::equal(out, out + 256, enc.begin()));
    }
    for (const UniValue& v : pts["G2"]["invalid"].getValues()) {
        const auto enc = ParseHex(v["encoding"].get_str());
        G2 Q;
        BOOST_CHECK_EQUAL(decode_error_string(g2_decode(Q, enc)), v["error"].get_str());
    }
}

BOOST_AUTO_TEST_CASE(serialization_roundtrip)
{
    for (int i = 0; i < 20; ++i) {
        const G1 P = G1::generator().mul(rand_fr());
        const G2 Q = G2::generator().mul(rand_fr());
        uint8_t b1[64], b2[256];
        BOOST_REQUIRE(g1_compress(b1, P));
        BOOST_REQUIRE(g2_compress(b2, Q));
        G1 P2;
        G2 Q2;
        BOOST_CHECK(g1_decompress(P2, b1) && P2 == P);
        BOOST_CHECK(g2_decompress(Q2, b2) && Q2 == Q);
        // the negation differs only in the sign bit
        uint8_t n1[64], n2[256];
        BOOST_REQUIRE(g1_compress(n1, -P));
        BOOST_REQUIRE(g2_compress(n2, -Q));
        BOOST_CHECK_EQUAL(n1[0] ^ b1[0], 0x20);
        BOOST_CHECK_EQUAL(n2[0] ^ b2[0], 0x20);
        BOOST_CHECK(std::equal(n1 + 1, n1 + 64, b1 + 1));
        // flipping a random non-flag bit gives an error or another point
        b1[1 + (rng()() % 63)] ^= 1;
        G1 P3;
        if (g1_decompress(P3, b1)) BOOST_CHECK(P3 != P);
        // twist points not in G2 are rejected by the subgroup check
        const G2 S = rand_twist_point();
        BOOST_REQUIRE(g2_compress(b2, S));
        BOOST_CHECK(g2_decode(Q2, b2) == DecodeError::NOT_IN_SUBGROUP);
        BOOST_CHECK(g2_decode(Q2, b2, /*check_subgroup=*/false) == DecodeError::OK && Q2 == S);
    }
    uint8_t inf[64];
    BOOST_REQUIRE(g1_compress(inf, G1::infinity()));
    G1 I;
    BOOST_CHECK(inf[0] == 0xc0 && g1_decompress(I, inf) && I.is_infinity());
    uint8_t inf2[256];
    BOOST_REQUIRE(g2_compress(inf2, G2::infinity()));
    G2 I2;
    BOOST_CHECK(inf2[0] == 0xc0 && g2_decompress(I2, inf2) && I2.is_infinity());
    inf2[255] = 1;
    BOOST_CHECK(g2_decode(I2, std::span<const uint8_t>(inf2, 256)) == DecodeError::NON_CANONICAL_INFINITY);
    BOOST_CHECK(g2_decode(I2, std::span<const uint8_t>(inf2, 255)) == DecodeError::BAD_LENGTH);
}

// ---- BLS signatures ------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(bls_signatures)
{
    BOOST_CHECK(!sig::KeyGen(rand_bytes(31)));
    const auto ikm = rand_bytes(32);
    const auto sk1 = sig::KeyGen(ikm);
    BOOST_REQUIRE(sk1);
    BOOST_CHECK(*sig::KeyGen(ikm) == *sk1); // deterministic
    const auto sk2 = sig::KeyGen(rand_bytes(48));
    const auto sk3 = sig::KeyGen(rand_bytes(64), str_bytes("info"));
    BOOST_REQUIRE(sk2 && sk3);
    const sig::PublicKey pk1 = sig::SkToPk(*sk1), pk2 = sig::SkToPk(*sk2), pk3 = sig::SkToPk(*sk3);
    BOOST_CHECK(sig::KeyValidate(pk1));
    sig::PublicKey inf{};
    inf[0] = 0xc0;
    BOOST_CHECK(!sig::KeyValidate(inf));

    const std::string m1 = "navio", m2 = "bls24-509";
    const sig::Signature s1 = sig::Sign(*sk1, str_bytes(m1));
    BOOST_CHECK(sig::Verify(pk1, str_bytes(m1), s1));
    BOOST_CHECK(!sig::Verify(pk1, str_bytes(m2), s1));
    BOOST_CHECK(!sig::Verify(pk2, str_bytes(m1), s1));
    sig::Signature bad = s1;
    bad[200] ^= 1;
    BOOST_CHECK(!sig::Verify(pk1, str_bytes(m1), bad));

    // signature = sk * H(m) with the ciphersuite DST
    {
        G2 S;
        BOOST_CHECK(g2_decompress(S, s1.data()));
        const G2 H = *hash_to_g2(str_bytes(m1), str_bytes(std::string(sig::kDstSign)));
        BOOST_CHECK(S == H.mul(*sk1));
    }

    // aggregate verify with distinct and repeated messages
    const sig::Signature s2 = sig::Sign(*sk2, str_bytes(m2));
    const sig::Signature s3 = sig::Sign(*sk3, str_bytes(m1));
    const sig::Signature sigs[3] = {s1, s2, s3};
    const auto agg = sig::Aggregate(sigs);
    BOOST_REQUIRE(agg);
    const sig::PublicKey pks[3] = {pk1, pk2, pk3};
    const std::vector<uint8_t> v1(m1.begin(), m1.end()), v2(m2.begin(), m2.end());
    const std::vector<std::vector<uint8_t>> msgs = {v1, v2, v1};
    BOOST_CHECK(sig::AggregateVerify(pks, msgs, *agg));
    const std::vector<std::vector<uint8_t>> wrong = {v1, v1, v1};
    BOOST_CHECK(!sig::AggregateVerify(pks, wrong, *agg));
    BOOST_CHECK(!sig::AggregateVerify(std::span<const sig::PublicKey>(pks, 2), std::span<const std::vector<uint8_t>>(msgs.data(), 2), *agg));
    BOOST_CHECK(!sig::Aggregate(std::span<const sig::Signature>()));

    // fast aggregate verify: same message
    const sig::Signature f[2] = {sig::Sign(*sk1, str_bytes(m2)), s2};
    const auto fagg = sig::Aggregate(f);
    const sig::PublicKey fpks[2] = {pk1, pk2};
    BOOST_CHECK(fagg && sig::FastAggregateVerify(fpks, str_bytes(m2), *fagg));
    BOOST_CHECK(!sig::FastAggregateVerify(fpks, str_bytes(m1), *fagg));

    // proofs of possession
    const sig::Signature pop1 = sig::PopProve(*sk1);
    BOOST_CHECK(sig::PopVerify(pk1, pop1));
    BOOST_CHECK(!sig::PopVerify(pk2, pop1));
    // a PoP is not a signature on the serialized key under the signing DST
    BOOST_CHECK(!sig::Verify(pk1, pk1, pop1));
}

BOOST_AUTO_TEST_SUITE_END()
