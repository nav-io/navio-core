// Copyright (c) 2026 The Navio Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <blsct/arith/bls24/curve_signature.h>

#include <bls24/bls_sig.h>
#include <blsct/private_key.h>
#include <blsct/public_key.h>
#include <blsct/public_keys.h>
#include <blsct/signature.h>

#include <algorithm>

namespace blsct {

static_assert(Bls24::Traits::SIG_G2_DST == bls24::sig::kDstSign,
              "CurveTraits<BLS24_509>::SIG_G2_DST must name the suite bls24::sig signs with");
static_assert(std::tuple_size_v<bls24::sig::PublicKey> == CurveSignature<Bls24>::PK_SIZE);
static_assert(std::tuple_size_v<bls24::sig::Signature> == CurveSignature<Bls24>::SIG_SIZE);

namespace {
template <size_t N>
std::array<uint8_t, N> ToArray(const std::vector<uint8_t>& v)
{
    std::array<uint8_t, N> a{};
    if (v.size() == N) std::copy(v.begin(), v.end(), a.begin());
    return a;
}

template <typename PK>
std::vector<uint8_t> Augment(const PK& pk, const std::vector<uint8_t>& msg)
{
    std::vector<uint8_t> aug(pk.begin(), pk.end());
    aug.insert(aug.end(), msg.begin(), msg.end());
    return aug;
}
} // namespace

// ---- BLS12-381: the classes consensus uses -------------------------------

CurveSignature<Blst>::PublicKey CurveSignature<Blst>::SkToPk(const Scalar& sk)
{
    return ToArray<PK_SIZE>(PrivateKey(sk).GetPublicKey().GetVch());
}

CurveSignature<Blst>::Signature CurveSignature<Blst>::CoreSign(const Scalar& sk, const Message& msg)
{
    return ToArray<SIG_SIZE>(PrivateKey(sk).CoreSign(msg).GetVch());
}

bool CurveSignature<Blst>::CoreVerify(const PublicKey& pk, const Message& msg, const Signature& sig)
{
    blsct::PublicKey p;
    blsct::Signature s;
    if (!p.SetVch({pk.begin(), pk.end()}) || !s.SetVch({sig.begin(), sig.end()})) return false;
    return p.CoreVerify(msg, s);
}

CurveSignature<Blst>::Signature CurveSignature<Blst>::Sign(const Scalar& sk, const Message& msg)
{
    return ToArray<SIG_SIZE>(PrivateKey(sk).Sign(msg).GetVch());
}

bool CurveSignature<Blst>::Verify(const PublicKey& pk, const Message& msg, const Signature& sig)
{
    blsct::PublicKey p;
    blsct::Signature s;
    if (!p.SetVch({pk.begin(), pk.end()}) || !s.SetVch({sig.begin(), sig.end()})) return false;
    return p.Verify(msg, s);
}

std::optional<CurveSignature<Blst>::Signature> CurveSignature<Blst>::Aggregate(std::span<const Signature> sigs)
{
    if (sigs.empty()) return std::nullopt;
    std::vector<blsct::Signature> ss(sigs.size());
    for (size_t i = 0; i < sigs.size(); ++i) {
        if (!ss[i].SetVch({sigs[i].begin(), sigs[i].end()})) return std::nullopt;
    }
    return ToArray<SIG_SIZE>(blsct::Signature::Aggregate(ss).GetVch());
}

bool CurveSignature<Blst>::AggregateVerify(std::span<const PublicKey> pks, const std::vector<Message>& msgs, const Signature& sig)
{
    if (pks.empty() || pks.size() != msgs.size()) return false;
    std::vector<blsct::PublicKey> ps(pks.size());
    for (size_t i = 0; i < pks.size(); ++i) {
        if (!ps[i].SetVch({pks[i].begin(), pks[i].end()})) return false;
    }
    blsct::Signature s;
    if (!s.SetVch({sig.begin(), sig.end()})) return false;
    return PublicKeys(ps).VerifyBatch(msgs, s);
}

// ---- BLS24-509: bls24::sig -----------------------------------------------

CurveSignature<Bls24>::PublicKey CurveSignature<Bls24>::SkToPk(const Scalar& sk)
{
    return bls24::sig::SkToPk(sk.GetUnderlying());
}

CurveSignature<Bls24>::Signature CurveSignature<Bls24>::CoreSign(const Scalar& sk, const Message& msg)
{
    return bls24::sig::Sign(sk.GetUnderlying(), std::span<const uint8_t>{msg.data(), msg.size()});
}

bool CurveSignature<Bls24>::CoreVerify(const PublicKey& pk, const Message& msg, const Signature& sig)
{
    return bls24::sig::Verify(pk, std::span<const uint8_t>{msg.data(), msg.size()}, sig);
}

CurveSignature<Bls24>::Signature CurveSignature<Bls24>::Sign(const Scalar& sk, const Message& msg)
{
    const auto aug = Augment(SkToPk(sk), msg);
    return CoreSign(sk, aug);
}

bool CurveSignature<Bls24>::Verify(const PublicKey& pk, const Message& msg, const Signature& sig)
{
    return CoreVerify(pk, Augment(pk, msg), sig);
}

std::optional<CurveSignature<Bls24>::Signature> CurveSignature<Bls24>::Aggregate(std::span<const Signature> sigs)
{
    return bls24::sig::Aggregate(sigs);
}

bool CurveSignature<Bls24>::AggregateVerify(std::span<const PublicKey> pks, const std::vector<Message>& msgs, const Signature& sig)
{
    if (pks.empty() || pks.size() != msgs.size()) return false;
    std::vector<Message> aug;
    aug.reserve(msgs.size());
    for (size_t i = 0; i < msgs.size(); ++i) aug.push_back(Augment(pks[i], msgs[i]));
    return bls24::sig::AggregateVerify(pks, std::span<const Message>{aug.data(), aug.size()}, sig);
}

} // namespace blsct
