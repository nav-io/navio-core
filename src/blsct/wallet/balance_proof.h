// src/blsct/wallet/balance_proof.h
#ifndef NAVIO_BLSCT_WALLET_BALANCE_PROOF_H
#define NAVIO_BLSCT_WALLET_BALANCE_PROOF_H

#include <blsct/range_proof/bulletproofs_plus/range_proof.h>
#include <blsct/range_proof/bulletproofs_plus/range_proof_logic.h>
#include <coins.h>
#include <primitives/transaction.h>
#include <serialize.h>
#include <wallet/wallet.h>

namespace blsct {

class BalanceProof
{
public:
    // Serialized transcript version of the range proof. v1 is the legacy
    // Fiat-Shamir transcript the disclosure calls unsound; v2 binds A before the
    // challenges. New proofs are always built as v2; the byte lets a verifier
    // pick the matching transcript and lets the format evolve without a break.
    static constexpr uint8_t VERSION_V1 = 1;
    static constexpr uint8_t VERSION_V2 = 2;

private:
    std::vector<COutPoint> m_outpoints;
    CAmount m_min_amount;
    bulletproofs_plus::RangeProof<Blst> m_proof;
    blsct::Signature m_signature;
    uint16_t m_index;
    uint8_t m_version{VERSION_V2};

public:
    BalanceProof() = default;
    uint8_t GetVersion() const { return m_version; }
    BalanceProof(const std::vector<COutPoint>& outpoints, CAmount min_amount, const bulletproofs_plus::RangeProof<Blst>& proof, const blsct::Signature& signature)
        : m_outpoints(outpoints), m_min_amount(min_amount), m_proof(proof), m_signature(signature), m_index(0) {}

    BalanceProof(const std::vector<COutPoint>& outpoints, CAmount min_amount, const wallet::CWallet& wallet, const blsct::Message& additional_commitment)
    {
        m_outpoints = outpoints;
        m_min_amount = min_amount;

        // Sum up all commitments from the outputs
        BlstScalar value = 0;
        BlstScalar gamma = 0;

        if (outpoints.empty()) {
            throw std::runtime_error("No outpoints provided");
        }

        const auto& blsct_km = const_cast<wallet::CWallet&>(wallet).GetOrCreateBLSCTKeyMan();
        blsct::PrivateKey private_key;
        bool has_private_key = false;
        uint16_t index = 0;

        for (const auto& outpoint : outpoints) {
            CTxOut out;
            range_proof::RecoveredData<Blst> recoveryData;
            bool has_blsct_output = false;

            if (const wallet::CWalletOutput* wout = wallet.GetWalletOutput(outpoint)) {
                out = *wout->out;
                recoveryData = wout->blsctRecoveryData;
                has_blsct_output = wout->fBLSCTOutput;
            } else if (const wallet::CWalletTx* wtx = wallet.GetWalletTxFromOutpoint(outpoint)) {
                auto txout_iter = std::find_if(wtx->tx->vout.begin(), wtx->tx->vout.end(), [&](const CTxOut& txout) { return txout.GetHash() == outpoint.hash; });
                if (txout_iter == wtx->tx->vout.end()) {
                    throw std::runtime_error("Invalid output index");
                }
                out = *txout_iter;
                recoveryData = wtx->GetBLSCTRecoveryData(outpoint);
                has_blsct_output = txout_iter->HasBLSCTRangeProof();
            } else {
                throw std::runtime_error("Outpoint not found in wallet");
            }

            if (!has_private_key) {
                has_private_key = blsct_km->GetSpendingKeyForOutput(out, private_key);
                m_index = index;
            }
            if (!has_blsct_output) {
                throw std::runtime_error("Outpoint does not have BLSCT range proof");
            }
            value = value + BlstScalar(recoveryData.amount);
            gamma = gamma + BlstScalar(recoveryData.gamma);
            index++;
        }

        // Signing with a default-constructed key would produce a signature
        // under the zero scalar, which Verify() can never match against the
        // output's spending key -- an unverifiable proof reported as a success.
        // GetSpendingKeyForOutput returns false for a locked encrypted wallet,
        // an audit-key wallet and an output the wallet cannot spend, so refuse
        // instead.
        if (!has_private_key) {
            throw std::runtime_error("No spending key available for the given outpoints");
        }

        // Create range proof under the v2 transcript and record the version.
        m_version = VERSION_V2;
        bulletproofs_plus::RangeProofLogic<Blst> prover;
        range_proof::GammaSeed<Blst> nonce(Elements<BlstScalar>{1, gamma});
        std::vector<uint8_t> message;
        m_proof = prover.Prove({1, value}, nonce, message, TokenId(), BlstScalar(min_amount), /*transcript_v2=*/true);
        m_signature = private_key.Sign(additional_commitment);
    }

    const std::vector<COutPoint>& GetOutpoints() const { return m_outpoints; }
    CAmount GetMinAmount() const { return m_min_amount; }
    const bulletproofs_plus::RangeProof<Blst>& GetProof() const { return m_proof; }

    bool Verify(const CCoinsViewCache& view, const blsct::Message& additional_commitment) const
    {
        // The version byte is attacker-controlled (it comes from the proof blob
        // supplied to verifyblsctbalanceproof). Accept ONLY the current version:
        // a lower version would be verified under the legacy transcript the
        // disclosure calls unsound (a downgrade switch), and an unknown higher
        // version must not be silently treated as v2. There is no legacy corpus
        // to support -- pre-release proofs are regenerated.
        if (m_version != VERSION_V2) {
            return false;
        }

        // Sum up all commitments from the outputs
        BlstG1Point sum_commitment;
        BlstG1Point public_key;
        uint16_t index = 0;
        for (const auto& outpoint : m_outpoints) {
            Coin coin;
            if (!view.GetCoin(outpoint, coin)) {
                return false;
            }
            if (!coin.out.HasBLSCTRangeProof()) {
                return false;
            }
            if (index == m_index) {
                public_key = coin.out.blsctData.spendingKey;
            }
            sum_commitment = sum_commitment + coin.out.blsctData.rangeProof.Vs[0];
            index++;
        }

        const_cast<bulletproofs_plus::RangeProof<Blst>&>(m_proof).Vs.Clear();
        const_cast<bulletproofs_plus::RangeProof<Blst>&>(m_proof).Vs.Add(sum_commitment);

        // Create a range proof with seed for verification, under the transcript
        // the proof's version byte records.
        bulletproofs_plus::RangeProofWithSeed<Blst> proof(m_proof, TokenId(), BlstScalar(m_min_amount));
        proof.transcript_v2 = (m_version >= VERSION_V2);
        std::vector<bulletproofs_plus::RangeProofWithSeed<Blst>> proofs;
        proofs.push_back(proof);

        // Verify the range proof
        bulletproofs_plus::RangeProofLogic<Blst> prover;
        return prover.Verify(proofs) && blsct::PublicKey(public_key).Verify(additional_commitment, m_signature);
    }

    // Version byte FIRST so a decoder can dispatch on it before reading the rest
    // (a v1 reader that predates the byte cannot parse this; pre-release proofs
    // must be regenerated -- balance proofs are ephemeral attestations).
    SERIALIZE_METHODS(BalanceProof, obj)
    {
        READWRITE(obj.m_version, obj.m_outpoints, obj.m_min_amount, obj.m_proof, obj.m_signature, obj.m_index);
    }
};

} // namespace blsct

#endif // NAVIO_BLSCT_WALLET_BALANCE_PROOF_H
