// Copyright (c) 2026 The Navio Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// The BLS24-509 library built with BLS24_FORCE_PORTABLE (no unsigned
// __int128; the multiply 32-bit targets use), linked as the separate target
// bls24_portable. Its symbols live in the inline namespace
// bls24::portable, so it coexists with the default build in test_navio.
// These checks run the whole stack on the portable path against RELIC.

#define BLS24_FORCE_PORTABLE 1

#include <test/data/bls24_kat_relic.json.h>

#include <bls24/bls24.h>

#include <univalue.h>

#include <boost/test/unit_test.hpp>

#include <stdexcept>
#include <string>
#include <string_view>

using namespace bls24;

static_assert(std::is_same_v<detail::WideDefault, detail::WidePortable>);

namespace {
//! The KAT files are JSON objects (read_json only takes arrays).
UniValue parse_kat(std::string_view data)
{
    UniValue v;
    if (!v.read(std::string(data)) || !v.isObject()) throw std::runtime_error("bad KAT json");
    return v;
}

Fp fp_hex(const std::string& s)
{
    Fp a;
    BOOST_REQUIRE(a.from_hex(s));
    return a;
}
Fp4 fp4_uv(const UniValue& a)
{
    Fp4 x;
    for (unsigned k = 0; k < 4; ++k) x.coeff(k) = fp_hex(a[k].get_str());
    return x;
}
Fp24 fp24_uv(const UniValue& a)
{
    std::array<Fp, 24> c;
    for (unsigned k = 0; k < 24; ++k) c[k] = fp_hex(a[k].get_str());
    return Fp24::from_relic_order(c);
}
} // namespace

BOOST_AUTO_TEST_SUITE(bls24_portable_tests)

BOOST_AUTO_TEST_CASE(portable_against_relic)
{
    const UniValue kat = parse_kat(json_tests::bls24_kat_relic);
    for (const UniValue& v : kat["fp"].getValues()) {
        BOOST_CHECK(fp_hex(v["a"].get_str()) * fp_hex(v["b"].get_str()) == fp_hex(v["mul"].get_str()));
        BOOST_CHECK(fp_hex(v["b"].get_str()).inv() == fp_hex(v["inv_b"].get_str()));
    }
    for (const UniValue& v : kat["fp24"].getValues()) {
        BOOST_CHECK(fp24_uv(v["a"]) * fp24_uv(v["b"]) == fp24_uv(v["mul"]));
    }
    for (const UniValue& v : kat["pairing"].getValues()) {
        const G1 P = G1::from_affine(fp_hex(v["P"]["x"].get_str()), fp_hex(v["P"]["y"].get_str()));
        const G2 Q = G2::from_affine(fp4_uv(v["Q"]["x"]), fp4_uv(v["Q"]["y"]));
        BOOST_CHECK(pairing(P, Q) == fp24_uv(v["e"]));
    }
    // a full signature round trip on the portable path
    std::array<uint8_t, 32> ikm{};
    ikm[0] = 7;
    const auto sk = sig::KeyGen(ikm);
    BOOST_REQUIRE(sk);
    const auto pk = sig::SkToPk(*sk);
    const std::string msg = "portable";
    const auto s = sig::Sign(*sk, std::span<const uint8_t>((const uint8_t*)msg.data(), msg.size()));
    BOOST_CHECK(sig::Verify(pk, std::span<const uint8_t>((const uint8_t*)msg.data(), msg.size()), s));
}

BOOST_AUTO_TEST_SUITE_END()
