// Copyright (c) 2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php.

#include <blsct/arith/blst/blst_g1point.h>
#include <blsct/curve.h>
#include <blsct/eip_2333/bls12_381_keygen.h>
#include <blsct/wallet/hdchain.h>
#include <test/util/logging.h>
#include <test/util/setup_common.h>
#include <util/strencodings.h>
#include <wallet/test/util.h>
#include <wallet/wallet.h>
#include <wallet/walletdb.h>

#include <boost/test/unit_test.hpp>

#include <set>
#include <string>

namespace wallet {

BOOST_AUTO_TEST_SUITE(walletload_tests)

class DummyDescriptor final : public Descriptor
{
private:
    std::string desc;

public:
    explicit DummyDescriptor(const std::string& descriptor) : desc(descriptor){};
    ~DummyDescriptor() = default;

    std::string ToString(bool compat_format) const override { return desc; }
    std::optional<OutputType> GetOutputType() const override { return OutputType::UNKNOWN; }

    bool IsRange() const override { return false; }
    bool IsSolvable() const override { return false; }
    bool IsSingleType() const override { return true; }
    bool ToPrivateString(const SigningProvider& provider, std::string& out) const override { return false; }
    bool ToNormalizedString(const SigningProvider& provider, std::string& out, const DescriptorCache* cache = nullptr) const override { return false; }
    bool Expand(int pos, const SigningProvider& provider, std::vector<CScript>& output_scripts, FlatSigningProvider& out, DescriptorCache* write_cache = nullptr) const override { return false; };
    bool ExpandFromCache(int pos, const DescriptorCache& read_cache, std::vector<CScript>& output_scripts, FlatSigningProvider& out) const override { return false; }
    void ExpandPrivate(int pos, const SigningProvider& provider, FlatSigningProvider& out) const override {}
    std::optional<int64_t> ScriptSize() const override { return {}; }
    std::optional<int64_t> MaxSatisfactionWeight(bool) const override { return {}; }
    std::optional<int64_t> MaxSatisfactionElems() const override { return {}; }
};

BOOST_FIXTURE_TEST_CASE(wallet_load_descriptors, TestingSetup)
{
    std::unique_ptr<WalletDatabase> database = CreateMockableWalletDatabase();
    {
        // Write unknown active descriptor
        WalletBatch batch(*database, false);
        std::string unknown_desc = "trx(tpubD6NzVbkrYhZ4Y4S7m6Y5s9GD8FqEMBy56AGphZXuagajudVZEnYyBahZMgHNCTJc2at82YX6s8JiL1Lohu5A3v1Ur76qguNH4QVQ7qYrBQx/86'/1'/0'/0/*)#8pn8tzdt";
        WalletDescriptor wallet_descriptor(std::make_shared<DummyDescriptor>(unknown_desc), 0, 0, 0, 0);
        BOOST_CHECK(batch.WriteDescriptor(uint256(), wallet_descriptor));
        BOOST_CHECK(batch.WriteActiveScriptPubKeyMan(static_cast<uint8_t>(OutputType::UNKNOWN), uint256(), false));
    }

    {
        // Now try to load the wallet and verify the error.
        const std::shared_ptr<CWallet> wallet(new CWallet(m_node.chain.get(), "", std::move(database)));
        BOOST_CHECK_EQUAL(wallet->LoadWallet(), DBErrors::UNKNOWN_DESCRIPTOR);
    }

    // Test 2
    // Now write a valid descriptor with an invalid ID.
    // As the software produces another ID for the descriptor, the loading process must be aborted.
    database = CreateMockableWalletDatabase();

    // Verify the error
    bool found = false;
    DebugLogHelper logHelper("The descriptor ID calculated by the wallet differs from the one in DB", [&](const std::string* s) {
        found = true;
        return false;
    });

    {
        // Write valid descriptor with invalid ID
        WalletBatch batch(*database, false);
        std::string desc = "wpkh([d34db33f/84h/0h/0h]xpub6DJ2dNUysrn5Vt36jH2KLBT2i1auw1tTSSomg8PhqNiUtx8QX2SvC9nrHu81fT41fvDUnhMjEzQgXnQjKEu3oaqMSzhSrHMxyyoEAmUHQbY/0/*)#cjjspncu";
        WalletDescriptor wallet_descriptor(std::make_shared<DummyDescriptor>(desc), 0, 0, 0, 0);
        BOOST_CHECK(batch.WriteDescriptor(uint256::ONE, wallet_descriptor));
    }

    {
        // Now try to load the wallet and verify the error.
        const std::shared_ptr<CWallet> wallet(new CWallet(m_node.chain.get(), "", std::move(database)));
        BOOST_CHECK_EQUAL(wallet->LoadWallet(), DBErrors::CORRUPT);
        BOOST_CHECK(found); // The error must be logged
    }
}

// Output records are read without the G1 subgroup check only when the output
// still hashes to its outpoint, which vouches for every point in it. A
// stripped output cannot, so it is checked, and a point outside the subgroup
// is reported as corruption.
BOOST_FIXTURE_TEST_CASE(wallet_load_checks_unverifiable_output_points, TestingSetup)
{
    const BlstG1Point good = BlstG1Point::Rand();
    // x = 4 with the smaller y: on the curve, but not in the prime-order
    // subgroup (the cofactor is not 1).
    std::vector<unsigned char> off_subgroup(48, 0);
    off_subgroup[0] = 0x80;
    off_subgroup.back() = 0x04;
    BlstG1Point bad;
    BOOST_REQUIRE(bad.SetVchUnchecked(off_subgroup));
    BOOST_REQUIRE(!BlstG1Point{}.SetVch(off_subgroup));

    const auto load = [&](const BlstG1Point& spending_key, bool keyed_by_hash) {
        CTxOut out;
        out.scriptPubKey = CScript() << OP_TRUE;
        out.blsctData.spendingKey = spending_key;
        out.blsctData.blindingKey = good;
        out.blsctData.ephemeralKey = good;
        out.blsctData.viewTag = 1;
        const COutPoint outpoint{keyed_by_hash ? out.GetHash() : uint256::ONE};
        std::unique_ptr<WalletDatabase> database = CreateMockableWalletDatabase();
        {
            WalletBatch batch(*database, false);
            BOOST_REQUIRE(batch.WriteOutput(outpoint, CWalletOutput(std::make_shared<const CTxOut>(out), TxStateInactive{})));
        }
        const std::shared_ptr<CWallet> wallet(new CWallet(m_node.chain.get(), "", std::move(database)));
        return wallet->LoadWallet();
    };

    const DBErrors clean = load(good, /*keyed_by_hash=*/false);
    BOOST_CHECK(clean != DBErrors::CORRUPT);
    BOOST_CHECK_EQUAL(load(good, /*keyed_by_hash=*/true), clean);
    BOOST_CHECK_EQUAL(load(bad, /*keyed_by_hash=*/false), DBErrors::CORRUPT);
    BOOST_CHECK_EQUAL(load(bad, /*keyed_by_hash=*/true), clean);
}

// Transaction records are read without the G1 subgroup check, and only kept
// when the transaction still hashes to its record's key. One that does not is
// read again with the check, so a point outside the subgroup is reported as
// corruption rather than as a transaction to rescan.
BOOST_FIXTURE_TEST_CASE(wallet_load_checks_unverifiable_tx_points, TestingSetup)
{
    const BlstG1Point good = BlstG1Point::Rand();
    // x = 4 with the smaller y: on the curve, but not in the prime-order
    // subgroup (the cofactor is not 1).
    std::vector<unsigned char> off_subgroup(48, 0);
    off_subgroup[0] = 0x80;
    off_subgroup.back() = 0x04;
    BlstG1Point bad;
    BOOST_REQUIRE(bad.SetVchUnchecked(off_subgroup));
    BOOST_REQUIRE(!BlstG1Point{}.SetVch(off_subgroup));

    const auto load = [&](const BlstG1Point& spending_key, bool keyed_by_hash) {
        CTxOut out;
        out.scriptPubKey = CScript() << OP_TRUE;
        out.blsctData.spendingKey = spending_key;
        out.blsctData.blindingKey = good;
        out.blsctData.ephemeralKey = good;
        out.blsctData.viewTag = 1;
        CMutableTransaction mtx;
        mtx.vin.emplace_back(COutPoint{uint256::ONE});
        mtx.vout.push_back(out);
        const CWalletTx wtx{MakeTransactionRef(std::move(mtx)), TxStateInactive{}};
        const uint256 key{keyed_by_hash ? wtx.GetHash().ToUint256() : uint256::ONE};
        std::unique_ptr<WalletDatabase> database = CreateMockableWalletDatabase();
        BOOST_REQUIRE(database->MakeBatch()->Write(std::make_pair(DBKeys::TX, key), wtx));
        const std::shared_ptr<CWallet> wallet(new CWallet(m_node.chain.get(), "", std::move(database)));
        return wallet->LoadWallet();
    };

    const DBErrors clean = load(good, /*keyed_by_hash=*/false);
    BOOST_CHECK(clean != DBErrors::CORRUPT);
    BOOST_CHECK_EQUAL(load(bad, /*keyed_by_hash=*/false), DBErrors::CORRUPT);
    BOOST_CHECK_EQUAL(load(bad, /*keyed_by_hash=*/true), load(good, /*keyed_by_hash=*/true));
}

BOOST_FIXTURE_TEST_CASE(wallet_load_external_signer, TestingSetup)
{
    // External signer support has been removed, but the flag stays known so
    // that such a wallet is refused explicitly rather than as an unknown flag.
    std::unique_ptr<WalletDatabase> database = CreateMockableWalletDatabase();
    {
        WalletBatch batch(*database, false);
        BOOST_CHECK(batch.WriteWalletFlags(WALLET_FLAG_DESCRIPTORS | WALLET_FLAG_DISABLE_PRIVATE_KEYS | WALLET_FLAG_EXTERNAL_SIGNER));
    }

    bool found = false;
    DebugLogHelper logHelper("This wallet uses an external signer, which this build no longer supports", [&](const std::string* s) {
        found = true;
        return false;
    });

    const std::shared_ptr<CWallet> wallet(new CWallet(m_node.chain.get(), "", std::move(database)));
    BOOST_CHECK_EQUAL(wallet->LoadWallet(), DBErrors::EXTERNAL_SIGNER_SUPPORT_REQUIRED);
    BOOST_CHECK(found); // The error must be logged
}

std::set<std::string> RecordTypes(WalletDatabase& db)
{
    std::set<std::string> types;
    std::unique_ptr<DatabaseBatch> batch = db.MakeBatch(false);
    BOOST_CHECK(batch);
    std::unique_ptr<DatabaseCursor> cursor = batch->GetNewCursor();
    BOOST_CHECK(cursor);
    while (true) {
        DataStream ssKey{};
        DataStream ssValue{};
        DatabaseCursor::Status status = cursor->Next(ssKey, ssValue);
        assert(status != DatabaseCursor::Status::FAIL);
        if (status == DatabaseCursor::Status::DONE) break;
        std::string type;
        ssKey >> type;
        types.insert(type);
    }
    return types;
}

bool HasAnyRecordOfType(WalletDatabase& db, const std::string& key)
{
    return RecordTypes(db).contains(key);
}

template<typename... Args>
SerializeData MakeSerializeData(const Args&... args)
{
    DataStream s{};
    SerializeMany(s, args...);
    return {s.begin(), s.end()};
}

BOOST_FIXTURE_TEST_CASE(wallet_load_ckey, TestingSetup)
{
    SerializeData ckey_record_key;
    SerializeData ckey_record_value;
    MockableData records;

    {
        // Context setup.
        // Create and encrypt legacy wallet
        std::shared_ptr<CWallet> wallet(new CWallet(m_node.chain.get(), "", CreateMockableWalletDatabase()));
        LOCK(wallet->cs_wallet);
        auto legacy_spkm = wallet->GetOrCreateLegacyScriptPubKeyMan();
        BOOST_CHECK(legacy_spkm->SetupGeneration(true));

        // Retrieve a key
        CTxDestination dest = *Assert(legacy_spkm->GetNewDestination(OutputType::LEGACY));
        CKeyID key_id = GetKeyForDestination(*legacy_spkm, dest);
        CKey first_key;
        BOOST_CHECK(legacy_spkm->GetKey(key_id, first_key));

        // Encrypt the wallet
        BOOST_CHECK(wallet->EncryptWallet("encrypt"));
        wallet->Flush();

        // Store a copy of all the records
        records = GetMockableDatabase(*wallet).m_records;

        // Get the record for the retrieved key
        ckey_record_key = MakeSerializeData(DBKeys::CRYPTED_KEY, first_key.GetPubKey());
        ckey_record_value = records.at(ckey_record_key);
    }

    {
        // First test case:
        // Erase all the crypted keys from db and unlock the wallet.
        // The wallet will only re-write the crypted keys to db if any checksum is missing at load time.
        // So, if any 'ckey' record re-appears on db, then the checksums were not properly calculated, and we are re-writing
        // the records every time that 'CWallet::Unlock' gets called, which is not good.

        // Load the wallet and check that is encrypted
        std::shared_ptr<CWallet> wallet(new CWallet(m_node.chain.get(), "", CreateMockableWalletDatabase(records)));
        BOOST_CHECK_EQUAL(wallet->LoadWallet(), DBErrors::LOAD_OK);
        BOOST_CHECK(wallet->IsCrypted());
        BOOST_CHECK(HasAnyRecordOfType(wallet->GetDatabase(), DBKeys::CRYPTED_KEY));

        // Now delete all records and check that the 'Unlock' function doesn't re-write them
        BOOST_CHECK(wallet->GetLegacyScriptPubKeyMan()->DeleteRecords());
        BOOST_CHECK(!HasAnyRecordOfType(wallet->GetDatabase(), DBKeys::CRYPTED_KEY));
        BOOST_CHECK(wallet->Unlock("encrypt"));
        BOOST_CHECK(!HasAnyRecordOfType(wallet->GetDatabase(), DBKeys::CRYPTED_KEY));
    }

    {
        // Second test case:
        // Verify that loading up a 'ckey' with no checksum triggers a complete re-write of the crypted keys.

        // Cut off the 32 byte checksum from a ckey record
        records[ckey_record_key].resize(ckey_record_value.size() - 32);

        // Load the wallet and check that is encrypted
        std::shared_ptr<CWallet> wallet(new CWallet(m_node.chain.get(), "", CreateMockableWalletDatabase(records)));
        BOOST_CHECK_EQUAL(wallet->LoadWallet(), DBErrors::LOAD_OK);
        BOOST_CHECK(wallet->IsCrypted());
        BOOST_CHECK(HasAnyRecordOfType(wallet->GetDatabase(), DBKeys::CRYPTED_KEY));

        // Now delete all ckey records and check that the 'Unlock' function re-writes them
        // (this is because the wallet, at load time, found a ckey record with no checksum)
        BOOST_CHECK(wallet->GetLegacyScriptPubKeyMan()->DeleteRecords());
        BOOST_CHECK(!HasAnyRecordOfType(wallet->GetDatabase(), DBKeys::CRYPTED_KEY));
        BOOST_CHECK(wallet->Unlock("encrypt"));
        BOOST_CHECK(HasAnyRecordOfType(wallet->GetDatabase(), DBKeys::CRYPTED_KEY));
    }

    {
        // Third test case:
        // Verify that loading up a 'ckey' with an invalid checksum throws an error.

        // Cut off the 32 byte checksum from a ckey record
        records[ckey_record_key].resize(ckey_record_value.size() - 32);
        // Fill in the checksum space with 0s
        records[ckey_record_key].resize(ckey_record_value.size());

        std::shared_ptr<CWallet> wallet(new CWallet(m_node.chain.get(), "", CreateMockableWalletDatabase(records)));
        BOOST_CHECK_EQUAL(wallet->LoadWallet(), DBErrors::CORRUPT);
    }

    {
        // Fourth test case:
        // Verify that loading up a 'ckey' with an invalid pubkey throws an error
        CPubKey invalid_key;
        BOOST_CHECK(!invalid_key.IsValid());
        SerializeData key = MakeSerializeData(DBKeys::CRYPTED_KEY, invalid_key);
        records[key] = ckey_record_value;

        std::shared_ptr<CWallet> wallet(new CWallet(m_node.chain.get(), "", CreateMockableWalletDatabase(records)));
        BOOST_CHECK_EQUAL(wallet->LoadWallet(), DBErrors::CORRUPT);
    }
}

BOOST_FIXTURE_TEST_CASE(wallet_blsct_seedphrase_extension, TestingSetup)
{
    const std::vector<unsigned char> entropy = ParseHex("68a79eaca2324873eacc50cb9c6eca8cc68ea5d936f98787c60c7ebc74e6ce7c");

    auto seed_id_for = [&](const std::string& seedphrase_extension) {
        std::shared_ptr<CWallet> wallet(new CWallet(m_node.chain.get(), "", CreateMockableWalletDatabase()));
        wallet->InitWalletFlags(wallet::WALLET_FLAG_BLSCT);
        LOCK(wallet->cs_wallet);
        auto blsct_km = wallet->GetOrCreateBLSCTKeyMan();
        BOOST_REQUIRE(blsct_km->SetupGeneration(entropy, blsct::IMPORT_MNEMONIC, true, seedphrase_extension));
        return blsct_km->GetHDChain().seed_id;
    };

    auto id_plain = seed_id_for("");
    auto id_pass = seed_id_for("passphrase");

    // Derivation is deterministic for a given mnemonic + extension
    BOOST_CHECK(id_plain == seed_id_for(""));
    BOOST_CHECK(id_pass == seed_id_for("passphrase"));

    // The extension changes the derived keys
    BOOST_CHECK(id_plain != id_pass);
    BOOST_CHECK(id_pass != seed_id_for("other"));

    // An empty extension keeps the legacy direct-from-entropy derivation
    auto legacy = blsct::PrivateKey(BLS12_381_KeyGen::derive_master_SK(entropy));
    BOOST_CHECK(id_plain == legacy.GetPublicKey().GetID());
}

BOOST_FIXTURE_TEST_CASE(wallet_load_blsct_with_legacy_records, TestingSetup)
{
    // BLSCT wallets used to be created with a LegacyScriptPubKeyMan holding a
    // transparent HD seed. New ones are not, but those files must still load.
    MockableData records;
    CKeyID legacy_seed_id;
    {
        std::shared_ptr<CWallet> wallet(new CWallet(m_node.chain.get(), "", CreateMockableWalletDatabase()));
        wallet->InitWalletFlags(wallet::WALLET_FLAG_BLSCT);
        LOCK(wallet->cs_wallet);
        BOOST_REQUIRE(wallet->GetOrCreateBLSCTKeyMan()->SetupGeneration({}, blsct::IMPORT_MASTER_KEY, true));
        auto legacy_spkm = wallet->GetOrCreateLegacyScriptPubKeyMan();
        BOOST_REQUIRE(legacy_spkm->SetupGeneration(true));
        legacy_seed_id = legacy_spkm->GetHDChain().seed_id;
        wallet->Flush();
        records = GetMockableDatabase(*wallet).m_records;
    }
    BOOST_REQUIRE(HasAnyRecordOfType(*CreateMockableWalletDatabase(records), DBKeys::HDCHAIN));
    BOOST_REQUIRE(HasAnyRecordOfType(*CreateMockableWalletDatabase(records), DBKeys::KEY));

    std::shared_ptr<CWallet> wallet(new CWallet(m_node.chain.get(), "", CreateMockableWalletDatabase(records)));
    BOOST_CHECK_EQUAL(wallet->LoadWallet(), DBErrors::LOAD_OK);
    LOCK(wallet->cs_wallet);
    BOOST_CHECK(wallet->IsWalletFlagSet(WALLET_FLAG_BLSCT));
    BOOST_CHECK(wallet->IsLegacy());
    auto legacy_spkm = wallet->GetLegacyScriptPubKeyMan();
    BOOST_REQUIRE(legacy_spkm);
    BOOST_CHECK(legacy_spkm->GetHDChain().seed_id == legacy_seed_id);
    BOOST_CHECK(wallet->GetBLSCTKeyMan() && wallet->GetBLSCTKeyMan()->CanGenerateKeys());
}

BOOST_FIXTURE_TEST_CASE(wallet_load_verif_crypted_blsct, TestingSetup)
{
    // The test duplicates the db so each case has its own db instance.
    int NUMBER_OF_TESTS = 7;
    std::vector<std::unique_ptr<WalletDatabase>> dbs;
    std::unique_ptr<WalletDatabase> plain_db;
    blsct::PrivateKey viewKey, spendKey, tokenKey;
    blsct::DoublePublicKey dest;

    auto get_db = [](std::vector<std::unique_ptr<WalletDatabase>>& dbs) {
        std::unique_ptr<WalletDatabase> db = std::move(dbs.back());
        dbs.pop_back();
        return db;
    };

    { // Context setup.
        // Create and encrypt blsct wallet
        std::shared_ptr<CWallet> wallet(new CWallet(m_node.chain.get(), "", CreateMockableWalletDatabase()));
        wallet->InitWalletFlags(wallet::WALLET_FLAG_BLSCT);
        LOCK(wallet->cs_wallet);
        auto blsct_km = wallet->GetOrCreateBLSCTKeyMan();
        BOOST_CHECK(blsct_km->SetupGeneration({}, blsct::IMPORT_MASTER_KEY, true));

        // Get the keys in the wallet before encryption
        auto masterKeysMetadata = blsct_km->GetHDChain();
        blsct::SubAddress recvAddress = blsct_km->GetSubAddress();
        dest = recvAddress.GetKeys();
        viewKey = blsct_km->viewKey;
        BOOST_CHECK(viewKey.IsValid());
        BOOST_CHECK(blsct_km->GetKey(masterKeysMetadata.spend_id, spendKey));
        BOOST_CHECK(blsct_km->GetKey(masterKeysMetadata.token_id, tokenKey));

        plain_db = DuplicateMockDatabase(wallet->GetDatabase());

        // Encrypt the wallet and duplicate database
        BOOST_CHECK(wallet->EncryptWallet("encrypt"));
        wallet->Flush();

        for (int i = 0; i < NUMBER_OF_TESTS; i++) {
            dbs.emplace_back(DuplicateMockDatabase(wallet->GetDatabase()));
        }
    }

    {
        // First test case:
        // Erase all the crypted keys from db and unlock the wallet.
        // The wallet will only re-write the crypted keys to db if any checksum is missing at load time.
        // So, if any 'cblsctkey' record re-appears on db, then the checksums were not properly calculated, and we are re-writing
        // the records every time that 'CWallet::Unlock' gets called, which is not good.

        // Load the wallet and check that is encrypted

        std::shared_ptr<CWallet> wallet(new CWallet(m_node.chain.get(), "", get_db(dbs)));

        BOOST_CHECK_EQUAL(wallet->LoadWallet(), DBErrors::LOAD_OK);
        BOOST_CHECK(wallet->IsCrypted());
        BOOST_CHECK(HasAnyRecordOfType(wallet->GetDatabase(), DBKeys::CRYPTED_BLSCTKEY));

        // Now delete all records and check that the 'Unlock' function doesn't re-write them
        BOOST_CHECK(wallet->GetBLSCTKeyMan()->DeleteRecords());
        BOOST_CHECK(!HasAnyRecordOfType(wallet->GetDatabase(), DBKeys::CRYPTED_BLSCTKEY));
        // No BLSCT record of any type may survive DeleteRecords.
        for (const auto& type : RecordTypes(wallet->GetDatabase())) {
            const bool blsct = type.starts_with("blsct") || type.starts_with("cblsct") ||
                               type == DBKeys::VIEWKEY || type == DBKeys::SPENDKEY;
            BOOST_CHECK_MESSAGE(!blsct, "record type left behind: " << type);
        }
        BOOST_CHECK(wallet->Unlock("encrypt"));
        BOOST_CHECK(!HasAnyRecordOfType(wallet->GetDatabase(), DBKeys::CRYPTED_BLSCTKEY));
    }

    {
        // Second test case:
        // Verify that loading up a 'cblsctkey' with no checksum triggers a complete re-write of the crypted keys.
        std::unique_ptr<WalletDatabase> db = get_db(dbs);
        {
            std::unique_ptr<DatabaseBatch> batch = db->MakeBatch(false);
            std::pair<std::vector<unsigned char>, uint256> value;
            BOOST_CHECK(batch->Read(std::make_pair(DBKeys::CRYPTED_BLSCTKEY, spendKey.GetPublicKey()), value));

            const auto key = std::make_pair(DBKeys::CRYPTED_BLSCTKEY, spendKey.GetPublicKey());
            BOOST_CHECK(batch->Write(key, value.first, /*fOverwrite=*/true));
        }

        // Load the wallet and check that is encrypted
        std::shared_ptr<CWallet> wallet(new CWallet(m_node.chain.get(), "", std::move(db)));
        BOOST_CHECK_EQUAL(wallet->LoadWallet(), DBErrors::LOAD_OK);
        BOOST_CHECK(wallet->IsCrypted());
        BOOST_CHECK(HasAnyRecordOfType(wallet->GetDatabase(), DBKeys::CRYPTED_BLSCTKEY));

        // Now delete all cblsctkey records and check that the 'Unlock' function re-writes them
        // (this is because the wallet, at load time, found a cblsctkey record with no checksum)
        BOOST_CHECK(wallet->GetBLSCTKeyMan()->DeleteKeys());
        BOOST_CHECK(!HasAnyRecordOfType(wallet->GetDatabase(), DBKeys::CRYPTED_BLSCTKEY));
        BOOST_CHECK(wallet->Unlock("encrypt"));
        BOOST_CHECK(HasAnyRecordOfType(wallet->GetDatabase(), DBKeys::CRYPTED_BLSCTKEY));
    }

    {
        // Third test case:
        // Verify that loading up a 'cblsctkey' with an invalid checksum throws an error.
        std::unique_ptr<WalletDatabase> db = get_db(dbs);
        {
            std::unique_ptr<DatabaseBatch> batch = db->MakeBatch(false);
            std::vector<unsigned char> crypted_data;
            BOOST_CHECK(batch->Read(std::make_pair(DBKeys::CRYPTED_BLSCTKEY, spendKey.GetPublicKey()), crypted_data));

            // Write an invalid checksum
            std::pair<std::vector<unsigned char>, uint256> value = std::make_pair(crypted_data, uint256::ONE);
            const auto key = std::make_pair(DBKeys::CRYPTED_BLSCTKEY, spendKey.GetPublicKey());
            BOOST_CHECK(batch->Write(key, value, /*fOverwrite=*/true));
        }

        std::shared_ptr<CWallet> wallet(new CWallet(m_node.chain.get(), "", std::move(db)));
        BOOST_CHECK_EQUAL(wallet->LoadWallet(), DBErrors::CORRUPT);
    }

    {
        // Fourth test case:
        // Verify that loading up a 'cblsctkey' with an invalid pubkey throws an error
        std::unique_ptr<WalletDatabase> db = get_db(dbs);
        {
            CPubKey invalid_key;
            BOOST_CHECK(!invalid_key.IsValid());
            const auto key = std::make_pair(DBKeys::CRYPTED_KEY, invalid_key);
            std::pair<std::vector<unsigned char>, uint256> value;
            BOOST_CHECK(db->MakeBatch(false)->Write(key, value, /*fOverwrite=*/true));
        }

        std::shared_ptr<CWallet> wallet(new CWallet(m_node.chain.get(), "", std::move(db)));
        BOOST_CHECK_EQUAL(wallet->LoadWallet(), DBErrors::CORRUPT);
    }

    {
        // Fifth test case:
        // Verify that keys and addresses are not re-generated after encryption
        std::unique_ptr<WalletDatabase> db = get_db(dbs);
        std::shared_ptr<CWallet> wallet(new CWallet(m_node.chain.get(), "", std::move(db)));
        BOOST_CHECK_EQUAL(wallet->LoadWallet(), DBErrors::LOAD_OK);

        blsct::PrivateKey viewKey2, spendKey2, tokenKey2;
        auto blsct_km = wallet->GetBLSCTKeyMan();
        BOOST_CHECK(blsct_km != nullptr);

        // Get the keys in the wallet before encryption
        auto masterKeysMetadata = blsct_km->GetHDChain();
        blsct::SubAddress recvAddress = blsct_km->GetSubAddress();
        blsct::DoublePublicKey dest2 = recvAddress.GetKeys();
        viewKey2 = blsct_km->viewKey;
        BOOST_CHECK(viewKey.IsValid());
        BOOST_CHECK(!blsct_km->GetKey(masterKeysMetadata.spend_id, spendKey2));
        BOOST_CHECK(!blsct_km->GetKey(masterKeysMetadata.token_id, tokenKey2));
        BOOST_CHECK(wallet->Unlock("encrypt"));
        BOOST_CHECK(blsct_km->GetKey(masterKeysMetadata.spend_id, spendKey2));
        BOOST_CHECK(blsct_km->GetKey(masterKeysMetadata.token_id, tokenKey2));

        BOOST_CHECK(dest == dest2);
        BOOST_CHECK(viewKey == viewKey2);
        BOOST_CHECK(spendKey == spendKey2);
        BOOST_CHECK(tokenKey == tokenKey2);
    }

    {
        // Sixth test case:
        // Verify a wallet with a plaintext mnemonic entropy record loads successfully.
        std::shared_ptr<CWallet> wallet(new CWallet(m_node.chain.get(), "", std::move(plain_db)));
        BOOST_CHECK_EQUAL(wallet->LoadWallet(), DBErrors::LOAD_OK);
        auto blsct_km = wallet->GetBLSCTKeyMan();
        BOOST_CHECK(blsct_km != nullptr);
        BOOST_CHECK(blsct_km->HasMnemonicEntropy());
        BOOST_CHECK_EQUAL(blsct_km->GetMnemonicEntropy().size(), 32);
    }

    {
        // Seventh test case:
        // Reject plaintext mnemonic entropy records that do not contain 32 bytes.
        std::unique_ptr<WalletDatabase> db = get_db(dbs);
        {
            std::unique_ptr<DatabaseBatch> batch = db->MakeBatch(false);
            BOOST_CHECK(batch);
            BOOST_CHECK(batch->Write(DBKeys::BLSCTMNEMONIC, std::vector<unsigned char>(31, 0x42), true));
        }

        bool found = false;
        DebugLogHelper logHelper("BLSCT mnemonic entropy has invalid size", [&](const std::string* s) {
            found = true;
            return false;
        });

        std::shared_ptr<CWallet> wallet(new CWallet(m_node.chain.get(), "", std::move(db)));
        BOOST_CHECK_EQUAL(wallet->LoadWallet(), DBErrors::CORRUPT);
        BOOST_CHECK(found);
    }

    {
        // Eighth test case:
        // Reject crypted mnemonic entropy records that are not the expected size.
        std::unique_ptr<WalletDatabase> db = get_db(dbs);
        {
            std::unique_ptr<DatabaseBatch> batch = db->MakeBatch(false);
            BOOST_CHECK(batch);
            std::vector<unsigned char> crypted_entropy;
            BOOST_CHECK(batch->Read(DBKeys::CRYPTED_BLSCTMNEMONIC, crypted_entropy));
            BOOST_CHECK(crypted_entropy.size() > 0);
            crypted_entropy.pop_back();
            BOOST_CHECK(batch->Write(DBKeys::CRYPTED_BLSCTMNEMONIC, crypted_entropy, true));
        }

        bool found = false;
        DebugLogHelper logHelper("BLSCT crypted mnemonic entropy has invalid size", [&](const std::string* s) {
            found = true;
            return false;
        });

        std::shared_ptr<CWallet> wallet(new CWallet(m_node.chain.get(), "", std::move(db)));
        BOOST_CHECK_EQUAL(wallet->LoadWallet(), DBErrors::CORRUPT);
        BOOST_CHECK(found);
    }
}

BOOST_FIXTURE_TEST_CASE(wallet_load_blsct_unsupported_curve, TestingSetup)
{
    // A BLSCT HD chain tagged with a curve this build does not support was
    // written by a newer version: the wallet must load as TOO_NEW, also when
    // the chain's key records (that curve's sizes) sit next to it and would
    // fail to parse as BLS12-381 on their own.
    MockableData records;
    blsct::HDChain chain;
    {
        std::shared_ptr<CWallet> wallet(new CWallet(m_node.chain.get(), "", CreateMockableWalletDatabase()));
        wallet->InitWalletFlags(wallet::WALLET_FLAG_BLSCT);
        LOCK(wallet->cs_wallet);
        BOOST_REQUIRE(wallet->GetOrCreateBLSCTKeyMan()->SetupGeneration({}, blsct::IMPORT_MASTER_KEY, true));
        chain = wallet->GetBLSCTKeyMan()->GetHDChain();
        wallet->Flush();
        records = GetMockableDatabase(*wallet).m_records;
    }
    BOOST_REQUIRE(HasAnyRecordOfType(*CreateMockableWalletDatabase(records), DBKeys::BLSCTHDCHAIN));

    // A blsctkey record sized for BLS24-509 (64-byte G1 public key, 52-byte scalar).
    const auto write_bls24_key = [](WalletDatabase& db) {
        auto batch = db.MakeBatch();
        BOOST_REQUIRE(batch->Write(std::make_pair(DBKeys::BLSCTKEY, std::vector<unsigned char>(64, 0xa5)),
                                   std::make_pair(std::vector<unsigned char>(52, 0x5a), uint256{})));
    };
    const auto tag_chain = [&](WalletDatabase& db, blsct::CurveId curve = blsct::CurveId::BLS24_509) {
        blsct::HDChain tagged{chain};
        tagged.nVersion = blsct::HDChain::VERSION_HD_CURVE_TAG;
        tagged.curve = curve;
        BOOST_REQUIRE(db.MakeBatch()->Write(DBKeys::BLSCTHDCHAIN, tagged));
    };
    // A transaction record that does not parse, as that curve's would not.
    // It is loaded after the legacy records, so only LoadWallet's own stop
    // keeps it from turning TOO_NEW into CORRUPT.
    const auto write_bad_tx = [](WalletDatabase& db) {
        BOOST_REQUIRE(db.MakeBatch()->Write(std::make_pair(DBKeys::TX, uint256::ONE), uint8_t{0}));
    };

    {
        // Sanity: on a BLS12-381 chain the foreign key record is corruption.
        auto db = CreateMockableWalletDatabase(records);
        write_bls24_key(*db);
        std::shared_ptr<CWallet> wallet(new CWallet(m_node.chain.get(), "", std::move(db)));
        BOOST_CHECK_EQUAL(wallet->LoadWallet(), DBErrors::CORRUPT);
    }
    {
        auto db = CreateMockableWalletDatabase(records);
        tag_chain(*db);
        std::shared_ptr<CWallet> wallet(new CWallet(m_node.chain.get(), "", std::move(db)));
        BOOST_CHECK_EQUAL(wallet->LoadWallet(), DBErrors::TOO_NEW);
    }
    {
        auto db = CreateMockableWalletDatabase(records);
        tag_chain(*db);
        write_bls24_key(*db);
        std::shared_ptr<CWallet> wallet(new CWallet(m_node.chain.get(), "", std::move(db)));
        BOOST_CHECK_EQUAL(wallet->LoadWallet(), DBErrors::TOO_NEW);
    }
    {
        // Sanity: on a BLS12-381 chain the unparseable transaction is corruption.
        auto db = CreateMockableWalletDatabase(records);
        write_bad_tx(*db);
        std::shared_ptr<CWallet> wallet(new CWallet(m_node.chain.get(), "", std::move(db)));
        BOOST_CHECK_EQUAL(wallet->LoadWallet(), DBErrors::CORRUPT);
    }
    {
        auto db = CreateMockableWalletDatabase(records);
        tag_chain(*db);
        write_bad_tx(*db);
        std::shared_ptr<CWallet> wallet(new CWallet(m_node.chain.get(), "", std::move(db)));
        BOOST_CHECK_EQUAL(wallet->LoadWallet(), DBErrors::TOO_NEW);
    }
    {
        // A curve id no build knows yet fails to parse, and loads as TOO_NEW
        // too rather than CORRUPT.
        const auto unknown_curve{static_cast<blsct::CurveId>(0x7f)};
        BOOST_REQUIRE(!blsct::CurveIdFromByte(static_cast<uint8_t>(unknown_curve)));
        auto db = CreateMockableWalletDatabase(records);
        tag_chain(*db, unknown_curve);
        std::shared_ptr<CWallet> wallet(new CWallet(m_node.chain.get(), "", std::move(db)));
        BOOST_CHECK_EQUAL(wallet->LoadWallet(), DBErrors::TOO_NEW);
    }
}

BOOST_AUTO_TEST_SUITE_END()
} // namespace wallet
