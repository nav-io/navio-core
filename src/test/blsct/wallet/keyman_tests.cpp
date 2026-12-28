// Copyright (c) 2023 The Navio developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <blsct/wallet/hdchain.h>
#include <blsct/wallet/helpers.h>
#include <blsct/wallet/rpc.h>
#include <blsct/wallet/txfactory.h>
#include <blsct/wallet/verification.h>
#include <test/blsct/refusing_spawner.h>
#include <test/util/random.h>
#include <test/util/setup_common.h>
#include <txdb.h>
#include <wallet/receive.h>
#include <wallet/test/util.h>
#include <wallet/wallet.h>

#include <boost/test/unit_test.hpp>

#include <utility>

BOOST_AUTO_TEST_SUITE(blsct_keyman_tests)

// TODO: Make sure that WALLET_FLAG_BLSCT is set for the mockable wallet
BOOST_FIXTURE_TEST_CASE(wallet_test, TestingSetup)
{
    auto wallet = std::make_unique<wallet::CWallet>(m_node.chain.get(), "", wallet::CreateMockableWalletDatabase());
    wallet->InitWalletFlags(wallet::WALLET_FLAG_BLSCT);

    LOCK(wallet->cs_wallet);
    auto blsct_km = wallet->GetOrCreateBLSCTKeyMan();
    blsct_km->SetHDSeed(BlstScalar(uint256(uint64_t{1})));
    BOOST_CHECK(blsct_km->NewSubAddressPool());
    BOOST_CHECK(blsct_km->NewSubAddressPool(-1));

    std::vector<std::string> expectedAddresses = {
        "nav14h85k6mf4l5fu3j4v0nuuswjwrz5entvzcw9jl3s8uknsndu0pfzaze4992n36uq7hpcy8yeuu854p0gmhq4m2u0tf5znazc527cxy4j7c39qxlc89wg4nca8pazkecx0p6wmu3pwrma3ercgrk8s7k4759q2thyq5",
        "nav1kq8zphgry92d02j7sm460c8xv88avuxcqlxrl7unxva9c4uawuvskx3s3pd6g3nychcq0ksy0tlpmgyt35384dnqdtudafa00yrjpcsffef404xur6cegkm98llf5xptkj6napgqk6g9dpa0x24qe4cgaqj2j0wl9p",
        "nav1s48u8dtxseguw6s7ecewph2szrxwy3fzx47rzdtppgzrnxrp0p0peetjx5h2f6gpwy3ar65tmw4p39z30pzt0t6san07th0694pffc0f6dghnskfujfanzwjdzep8fn0ezdeg7ejmvulj8nymrzkw8wdvqc3mqvnpw",
        "nav1k34crux0s5urxtcndupcd37ehkakkz6da8n5ghmx388vfynhqa4k9zmrp8qmyw485ujvpkjwcasqhq5rqpxrkvhm0tg3ap3er8eycgwu5ew5xq5u84vzxsaqgc37ud67g5j9jvynlqacx78zl6l2flw82g02a3z4g5",
        "nav13qq8el3522u4jxd4e8y54du9d5fqlqlcmz8n90k8hc6e72dqky99ajgfarmd3puzx9zz9hazr99zrggharvuh9ulg9ugnu6nf5hfvq9mw03nv2g9xz9v2vnvn6uumrwxcv93ae54kuzjmz49g4mx0u2pzqftvrhu8f",
        "nav1kh6n54xfhq0nmsr8rrqsff8xtegr8hvsdsvn2sdtk3w25w9fkescwqeqlnasm9ngcr895ycxx4ave2m5crya7hgyydhsa66ct995lrvywpgseu8cq4yjwcjm7dkh367pg3dhtxnwsfsct7my5tzu0c8jwsst6luayt",
        "nav15gxjtgw289m82any2fn75gdh09cyte4c6qlzrms7wr4a4vyqdd8epl2qncrhspdflru3kcc4kdpzrrqtcvrq3qzxdjrh3l2lqr9v5jnjw22ut4axj9czcajj8pfyy0mm99n0q8088z99uame7ckrk8k3yvp7dxdw8q",
        "nav1j08knwnjcuukjl88vyt06c2h7unqjurflvtqaa9ljw08mz6swp2je7zg962u5qke9dc3cnhz3rkfdg0uhyw3zw6jk2akd08krzxqms74lcm9paapjygl3kglru3gaumy682qysl2hy6cgujqs9ugfxvqzcza5h00tj",
        "nav15vn8346nl5ttuu28w7dhwetq5vlu8tv3dgdqdhks769ye9gd9ssaszk5unwtejp6vftw82936k20m93sc4z9z29zz4f2rneexfw770ducywzxt3wp6vc7c3lhgxn2jxxufv74hwppcxd3prcn2yf2qgk6sg4u3f74j",
        "nav1kag0sqeuzz64stxmc5ztrafqvyx7lv4k09leasauyku5eg6zdsh23nyauzwrszyqysj02ecqmzkdrdym02w7u5y6ed7ptwe5adqyqufnqfj5hqve2et935gw8p8jculfnr66qpk8u86f35zaxs053920gsyneqtgdc"};

    for (size_t i = 0; i < 10; i++) {
        auto recvAddress = blsct::SubAddress(std::get<blsct::DoublePublicKey>(blsct_km->GetNewDestination(0).value()));
        BOOST_CHECK(recvAddress.GetString() == expectedAddresses[i]);
    }
}

namespace {
// Set up a BLSCT wallet with a defined view key and a fresh subaddress keypool,
// ready for GetNewDestination()/IsMineMode().
std::unique_ptr<wallet::CWallet> MakeBLSCTWallet(interfaces::Chain* chain)
{
    auto wallet = std::make_unique<wallet::CWallet>(chain, "", wallet::CreateMockableWalletDatabase());
    wallet->InitWalletFlags(wallet::WALLET_FLAG_BLSCT);
    LOCK(wallet->cs_wallet);
    auto blsct_km = wallet->GetOrCreateBLSCTKeyMan();
    BOOST_REQUIRE(blsct_km->SetupGeneration({}, blsct::IMPORT_MASTER_KEY, true));
    return wallet;
}

std::string DrawDestination(blsct::KeyMan* km, const int64_t account)
{
    auto dest = km->GetNewDestination(account);
    BOOST_REQUIRE(dest.has_value());
    return blsct::SubAddress(std::get<blsct::DoublePublicKey>(dest.value())).GetString();
}

// A locked wallet must still be able to hand out its change and staking
// destinations. Those accounts are pinned to sub-address index 0, which is pure
// view-key derivation and needs no spending key -- but before the pool draw was
// removed for them, a locked wallet with an emptied pool hit "Keypool ran out"
// instead, and value() on that error result asserts.
BOOST_FIXTURE_TEST_CASE(negative_accounts_are_available_while_locked, TestingSetup)
{
    auto wallet = MakeBLSCTWallet(m_node.chain.get());
    LOCK(wallet->cs_wallet);
    auto km = wallet->GetOrCreateBLSCTKeyMan();

    const auto before_lock = DrawDestination(km, blsct::CHANGE_ACCOUNT);

    BOOST_REQUIRE(wallet->EncryptWallet("passphrase"));
    BOOST_REQUIRE(wallet->Lock());
    BOOST_REQUIRE(wallet->IsLocked());

    // Empty the account's pool while locked: NewSubAddressPool erases the
    // existing records and its top-up cannot refill them without the
    // encryption key. This is the state that used to fail the draw.
    BOOST_REQUIRE(!km->NewSubAddressPool(blsct::CHANGE_ACCOUNT));
    BOOST_CHECK_EQUAL(km->GetSubAddressPoolSize(blsct::CHANGE_ACCOUNT), 0);

    // The destination is still derivable, still index 0, and still the same one.
    BOOST_CHECK_EQUAL(DrawDestination(km, blsct::CHANGE_ACCOUNT), before_lock);

    // And it stays recognisable as ours -- index 0 was registered at wallet
    // setup and nothing erases mapSubAddresses, which is what the locked-wallet
    // guard in GetSubAddressFromPool checks before handing the address out.
    BOOST_CHECK_EQUAL(DrawDestination(km, blsct::STAKING_ACCOUNT),
                      DrawDestination(km, blsct::STAKING_ACCOUNT));

    // The other side of that guard: an account SetupGeneration never registered
    // has no index 0 in mapSubAddresses, and a locked wallet cannot add one
    // (TopUpAccount needs the encryption key). Derivation still succeeds -- it
    // is view-key only -- so without the guard the draw would hand out an
    // address the wallet cannot recognise as its own. The assertions above pass
    // with the guard deleted, because CHANGE_ACCOUNT and STAKING_ACCOUNT are
    // both registered at setup; this one is what fails.
    BOOST_CHECK(!km->GetNewDestination(int64_t{-5}).has_value());
}

// The negative accounts are single-destination by design: BLSCT outputs are
// stealth-derived, so repeated payments to one sub-address are unlinkable on
// chain, and a small sub-address set keeps wallet sync cheap. Receive accounts
// must still advance. Either way the reserve pool must not leak an index per
// draw.
BOOST_FIXTURE_TEST_CASE(negative_accounts_are_single_destination, TestingSetup)
{
    auto wallet = MakeBLSCTWallet(m_node.chain.get());
    LOCK(wallet->cs_wallet);
    auto km = wallet->GetOrCreateBLSCTKeyMan();

    for (const int64_t account : {blsct::CHANGE_ACCOUNT, blsct::STAKING_ACCOUNT}) {
        const auto first = DrawDestination(km, account);
        for (int i = 0; i < 4; i++) {
            BOOST_CHECK_EQUAL(DrawDestination(km, account), first);
        }
        // ...and the draws must not drain the pool: negative accounts never
        // draw from it at all, so it stays at the top-up target instead of
        // losing an index per call. That target is one entry, not
        // m_keypool_size: nothing can consume a pooled index for an account
        // pinned to index 0.
        BOOST_CHECK_EQUAL(km->GetSubAddressPoolSize(account), 1);
    }

    // The one entry is index 0 itself -- the destination the account hands
    // out. Without it GetNewDestination returns nothing, since it refuses to
    // hand back a hashId that IsMine cannot see.
    for (const int64_t account : {blsct::CHANGE_ACCOUNT, blsct::STAKING_ACCOUNT}) {
        const CKeyID hash_id = km->GetSubAddress({account, 0}).GetKeys().GetID();
        BOOST_CHECK(WITH_LOCK(km->cs_KeyStore, return km->HaveSubAddress(hash_id)));
    }

    // Receive accounts keep the full pool: they do draw from it, one index per
    // destination.
    BOOST_CHECK_EQUAL(km->GetSubAddressPoolSize(0), wallet->m_keypool_size);

    // Receive addresses do advance -- reusing one of those would link payments
    // made by different senders to the same wallet.
    std::set<std::string> seen;
    for (int i = 0; i < 5; i++) {
        BOOST_CHECK(seen.insert(DrawDestination(km, 0)).second);
    }
    BOOST_CHECK_EQUAL(seen.size(), 5U);
}

// Mirror the branch-key derivation used by the createblsctrawtransaction /
// importblsctscript atomic-swap paths: the blinded per-output spending pubkey
// baked into one HTLC branch of the script.
blsct::PublicKey DeriveBranchKey(const blsct::DoublePublicKey& dpk, const BlstScalar& blindingKey)
{
    BlstG1Point vk, sk;
    BOOST_REQUIRE(dpk.GetViewKey(vk));
    BOOST_REQUIRE(dpk.GetSpendKey(sk));
    auto rV = vk * blindingKey;
    return blsct::PublicKey(sk + blsct::PrivateKey(BlstScalar(rV.GetHashWithSalt(0))).GetPoint());
}
} // namespace

// An atomic-swap HTLC output is blinded to a single address (address_a, the
// hashlock/redeem branch). The output is therefore cryptographically
// recognizable by exactly one party's view key: the swap initiator selling nav
// (address_b, the timelock/refund branch) can neither match the viewTag nor
// reconstruct its branch nonce from the output alone, so it is otherwise blind
// to its own refund output. createblsctrawtransaction closes this gap by
// auto-registering the HTLC script as watch-only with address_a's recovery
// nonce when the swap is built. This test reproduces that end state and asserts
// the refund initiator then (a) classifies the output as watch-only and (b)
// recovers the amount — WITHOUT a manual importblsctscript call.
BOOST_FIXTURE_TEST_CASE(htlc_watch_only_registration_detects_refund_output, TestingSetup)
{
    SeedInsecureRand(SeedRand::ZEROS);

    auto wallet_a = MakeBLSCTWallet(m_node.chain.get()); // redeem branch (address_a) — output is blinded here
    auto wallet_b = MakeBLSCTWallet(m_node.chain.get()); // refund branch (address_b) — swap initiator
    auto wallet_c = MakeBLSCTWallet(m_node.chain.get()); // unrelated third party

    LOCK(wallet_a->cs_wallet);
    LOCK(wallet_b->cs_wallet);
    LOCK(wallet_c->cs_wallet);
    auto km_a = wallet_a->GetOrCreateBLSCTKeyMan();
    auto km_b = wallet_b->GetOrCreateBLSCTKeyMan();
    auto km_c = wallet_c->GetOrCreateBLSCTKeyMan();

    auto addr_a = std::get<blsct::DoublePublicKey>(km_a->GetNewDestination(0).value());
    auto addr_b = std::get<blsct::DoublePublicKey>(km_b->GetNewDestination(0).value());

    const BlstScalar blindingKey(uint256(uint64_t{0x5eed})); // shared, known blinding key
    const std::vector<unsigned char> hash_bytes(32, 0x11);

    auto keyA = DeriveBranchKey(addr_a, blindingKey).GetVch();
    auto keyB = DeriveBranchKey(addr_b, blindingKey).GetVch();
    BOOST_REQUIRE_EQUAL(keyA.size(), blsct::PublicKey::SIZE);
    BOOST_REQUIRE_EQUAL(keyB.size(), blsct::PublicKey::SIZE);

    CScript htlc_script = blsct::BuildHTLCScript(hash_bytes, keyA, keyB, /*locktime=*/100);

    // Build the funding output exactly like the atomic_swap createblsctrawtransaction
    // path: blinded to address_a, HTLC script as scriptPubKey, spendingKey nullified.
    auto unsigned_output = blsct::CreateOutput(std::make_pair(addr_a, htlc_script), 42 * COIN, "swap", TokenId(), blindingKey);
    CTxOut txout = unsigned_output.out;
    txout.blsctData.spendingKey = BlstG1Point();

    // Pre-condition: without registration, the refund initiator is blind to the
    // output — it is not the party the output is blinded to. (The redeem party,
    // address_a, still owns its branch subaddress and detects it.)
    BOOST_CHECK_EQUAL(km_b->IsMineMode(txout), wallet::ISMINE_NO);
    BOOST_CHECK_EQUAL(km_a->IsMineMode(txout), wallet::ISMINE_WATCH_ONLY);

    // The recovery nonce createblsctrawtransaction auto-registers for the script:
    // address_a's shared secret, which decrypts the amount for any participant.
    BlstG1Point addr_a_view_key;
    BOOST_REQUIRE(addr_a.GetViewKey(addr_a_view_key));
    blsct::PublicKey recovery_nonce(addr_a_view_key * blindingKey);

    // Registering only on wallet_b models auto-registration firing on the
    // initiator's wallet as it builds the swap.
    BOOST_CHECK(km_b->AddWatchOnly(htlc_script, recovery_nonce));

    // Post-condition: the refund initiator now sees its own refund output as
    // watch-only, with no importblsctscript call.
    BOOST_CHECK_EQUAL(km_b->IsMineMode(txout), wallet::ISMINE_WATCH_ONLY);
    BOOST_CHECK(km_b->IsMine(txout));

    // ...and can recover the amount using the registered nonce.
    auto recovered = km_b->RecoverOutputsWithNonce({txout}, recovery_nonce.GetG1Point());
    BOOST_REQUIRE(recovered.is_completed);
    BOOST_REQUIRE(!recovered.amounts.empty());
    BOOST_CHECK_EQUAL(recovered.amounts[0].amount, 42 * COIN);

    // A wallet that never registered the script must not claim the output.
    BOOST_CHECK_EQUAL(km_c->IsMineMode(txout), wallet::ISMINE_NO);
    BOOST_CHECK(!km_c->IsMine(txout));
}

// A locked encrypted wallet must behave like a watch wallet for incoming BLSCT
// outputs: detection and amount recovery work (view key is stored in the
// clear), while spending-key derivation reports unavailable instead of
// throwing. Regression test for the AddToWallet crash where a bridged output
// arriving while the wallet was locked threw "GetSpendingKey: could not access
// the spend key" out of AppInit() and shut the node down.
BOOST_FIXTURE_TEST_CASE(locked_wallet_spending_key_unavailable_no_throw, TestingSetup)
{
    auto wallet = MakeBLSCTWallet(m_node.chain.get());
    LOCK(wallet->cs_wallet);
    auto blsct_km = wallet->GetOrCreateBLSCTKeyMan();

    auto dest = std::get<blsct::DoublePublicKey>(blsct_km->GetNewDestination(0).value());
    auto unsigned_output = blsct::CreateOutput(dest, 42 * COIN, "memo");
    const CTxOut& txout = unsigned_output.out;

    BOOST_REQUIRE(blsct_km->IsMine(txout));

    // Unencrypted wallet derives the spending key.
    blsct::PrivateKey key_before;
    BOOST_REQUIRE(blsct_km->GetSpendingKeyForOutput(txout, key_before));
    BOOST_REQUIRE(key_before.IsValid());

    BOOST_REQUIRE(wallet->EncryptWallet("passphrase"));
    BOOST_REQUIRE(wallet->Lock());
    BOOST_REQUIRE(wallet->IsLocked());

    // Locked: detection and amount recovery still work off the view key...
    BOOST_CHECK(blsct_km->IsMine(txout));
    auto recovered = blsct_km->RecoverOutputs({txout});
    BOOST_REQUIRE(recovered.is_completed);
    BOOST_REQUIRE(!recovered.amounts.empty());
    BOOST_CHECK_EQUAL(recovered.amounts[0].amount, 42 * COIN);

    // ...but spending-key derivation reports unavailable rather than throwing.
    blsct::PrivateKey key_locked;
    BOOST_CHECK(!blsct_km->GetSpendingKeyForOutput(txout, key_locked));

    // Unlocked again: derivation recovers and matches the pre-encryption key.
    BOOST_REQUIRE(wallet->Unlock("passphrase"));
    blsct::PrivateKey key_after;
    BOOST_REQUIRE(blsct_km->GetSpendingKeyForOutput(txout, key_after));
    BOOST_CHECK(key_after.IsValid());
    BOOST_CHECK(key_after.GetScalar() == key_before.GetScalar());
}

// "No spend key to derive from" means private keys disabled AND no HD seed:
// either alone must not turn a derivation into a quiet "unavailable".
BOOST_FIXTURE_TEST_CASE(only_audit_key_wallet_lacks_spend_key_by_design, TestingSetup)
{
    auto seeded = MakeBLSCTWallet(m_node.chain.get());
    auto broken = std::make_unique<wallet::CWallet>(m_node.chain.get(), "", wallet::CreateMockableWalletDatabase());
    broken->InitWalletFlags(wallet::WALLET_FLAG_BLSCT);
    LOCK2(seeded->cs_wallet, broken->cs_wallet);

    // A wallet created with private keys disabled by an older release holds a
    // seed, and can still derive.
    auto km = seeded->GetOrCreateBLSCTKeyMan();
    const auto dest = std::get<blsct::DoublePublicKey>(km->GetNewDestination(0).value());
    const CTxOut out = blsct::CreateOutput(dest, 42 * COIN, "").out;
    seeded->SetWalletFlag(wallet::WALLET_FLAG_DISABLE_PRIVATE_KEYS);
    BOOST_CHECK(!km->LacksSpendKeyByDesign());
    blsct::PrivateKey key;
    BOOST_CHECK(km->GetSpendingKeyForOutput(out, key));

    // Audit keys without the flag: the spend key should be there, so its
    // absence stays loud.
    std::vector<unsigned char> audit_key = km->GetPrivateViewKey().GetScalar().GetVch();
    const std::vector<unsigned char> spend = km->GetPublicSpendingKey().GetVch();
    audit_key.insert(audit_key.end(), spend.begin(), spend.end());
    auto km_broken = broken->GetOrCreateBLSCTKeyMan();
    BOOST_REQUIRE(km_broken->SetupGeneration(audit_key, blsct::IMPORT_VIEW_KEY));
    BOOST_CHECK_THROW(km_broken->GetSpendingKeyForOutput(out, key), std::runtime_error);

    broken->SetWalletFlag(wallet::WALLET_FLAG_DISABLE_PRIVATE_KEYS);
    BOOST_CHECK(!km_broken->GetSpendingKeyForOutput(out, key));
}

// O-5: the v1->v2 recovery fallback. An output whose range proof was built
// under the v2 transcript must still recover its amount through
// KeyMan::RecoverOutputs, which tries v1 first and retries the misses under v2.
// This is the fix for the wallet losing v2 change/rewards above the activation
// height; without the v2 retry the v2 amount below would not be recovered.
BOOST_FIXTURE_TEST_CASE(recover_outputs_transcript_v2_fallback, TestingSetup)
{
    auto wallet = std::make_unique<wallet::CWallet>(m_node.chain.get(), "", wallet::CreateMockableWalletDatabase());
    wallet->InitWalletFlags(wallet::WALLET_FLAG_BLSCT);
    LOCK(wallet->cs_wallet);
    auto blsct_km = wallet->GetOrCreateBLSCTKeyMan();
    blsct_km->SetHDSeed(BlstScalar(uint256(uint64_t{1})));
    BOOST_CHECK(blsct_km->NewSubAddressPool());

    auto dest = std::get<blsct::DoublePublicKey>(blsct_km->GetNewDestination(0).value());

    // v1 output recovers (legacy transcript path).
    auto out_v1 = blsct::CreateOutput(dest, 42 * COIN, "v1", TokenId(), BlstScalar::Rand(),
                                      blsct::NORMAL, 0, /*fAllowZeroValueRangeProof=*/false,
                                      /*transcript_v2=*/false);
    auto rec_v1 = blsct_km->RecoverOutputs({out_v1.out});
    BOOST_REQUIRE(rec_v1.is_completed);
    BOOST_REQUIRE(!rec_v1.amounts.empty());
    BOOST_CHECK_EQUAL(rec_v1.amounts[0].amount, 42 * COIN);

    // v2 output recovers only because the fallback retries under v2.
    auto out_v2 = blsct::CreateOutput(dest, 77 * COIN, "v2", TokenId(), BlstScalar::Rand(),
                                      blsct::NORMAL, 0, /*fAllowZeroValueRangeProof=*/false,
                                      /*transcript_v2=*/true);
    auto rec_v2 = blsct_km->RecoverOutputs({out_v2.out});
    BOOST_REQUIRE(rec_v2.is_completed);
    BOOST_REQUIRE(!rec_v2.amounts.empty());
    BOOST_CHECK_EQUAL(rec_v2.amounts[0].amount, 77 * COIN);

    // A batch straddling both transcripts recovers every output, and each id
    // maps to its own amount (the by-id mapping the C API relies on when it
    // appends the v2 retry's results out of order).
    auto rec_mixed = blsct_km->RecoverOutputs({out_v1.out, out_v2.out});
    BOOST_REQUIRE(rec_mixed.is_completed);
    BOOST_REQUIRE_EQUAL(rec_mixed.amounts.size(), 2U);
    std::map<size_t, CAmount> by_id;
    for (const auto& a : rec_mixed.amounts) by_id[a.id] = a.amount;
    BOOST_CHECK_EQUAL(by_id[0], 42 * COIN);  // index 0 was the v1 output
    BOOST_CHECK_EQUAL(by_id[1], 77 * COIN);  // index 1 was the v2 output
}

// A wallet without a view key (blank, or private keys disabled) can still hold
// watched outputs: asking about one must answer "not ours", not throw.
BOOST_FIXTURE_TEST_CASE(keyless_wallet_owns_no_subaddress, TestingSetup)
{
    auto wallet = MakeBLSCTWallet(m_node.chain.get());
    auto keyless = std::make_unique<wallet::CWallet>(m_node.chain.get(), "", wallet::CreateMockableWalletDatabase());
    keyless->InitWalletFlags(wallet::WALLET_FLAG_BLSCT);
    LOCK2(wallet->cs_wallet, keyless->cs_wallet);
    auto km = wallet->GetOrCreateBLSCTKeyMan();
    auto km_keyless = keyless->GetOrCreateBLSCTKeyMan();

    const auto dest = std::get<blsct::DoublePublicKey>(km->GetNewDestination(0).value());
    const CTxOut out = blsct::CreateOutput(dest, 42 * COIN, "").out;

    BOOST_CHECK(!km_keyless->HaveViewKey());
    BOOST_CHECK(!km_keyless->GetHashId(out).has_value());
    BOOST_CHECK(!km_keyless->OutputIsChange(out));
    BOOST_CHECK(std::holds_alternative<CNoDestination>(km_keyless->GetDestination(out)));
    blsct::PrivateKey key;
    BOOST_CHECK(!km_keyless->GetSpendingKeyForOutput(out, key));
    BOOST_CHECK(!km_keyless->GetSpendingKeyForOutput(out, blsct::SubAddressIdentifier{0, 0}, key));
    // Exporting the key itself still fails loudly.
    BOOST_CHECK_THROW(km_keyless->GetPrivateViewKey(), std::runtime_error);
}

// The memoized ownership entry points (GetExpectedNonce + the nonce-taking
// overloads of IsMineMode/MarkUnusedSubAddress) must agree with the
// self-contained ones for every output kind the wallet scan can meet.
BOOST_FIXTURE_TEST_CASE(memoized_ownership_checks_match, TestingSetup)
{
    auto wallet = MakeBLSCTWallet(m_node.chain.get());
    auto other = MakeBLSCTWallet(m_node.chain.get());
    LOCK2(wallet->cs_wallet, other->cs_wallet);
    auto km = wallet->GetOrCreateBLSCTKeyMan();
    auto km_other = other->GetOrCreateBLSCTKeyMan();

    const auto dest = std::get<blsct::DoublePublicKey>(km->GetNewDestination(0).value());
    const auto dest_other = std::get<blsct::DoublePublicKey>(km_other->GetNewDestination(0).value());

    const CTxOut owned = blsct::CreateOutput(dest, 42 * COIN, "").out;
    const CTxOut foreign = blsct::CreateOutput(dest_other, 42 * COIN, "").out;

    // Owned output: the nonce engages, the tag derived from it matches the
    // output's, the hash id derived from it matches the view-key derivation,
    // and the memoized path agrees with the self-contained one.
    const auto nonce = km->GetExpectedNonce(owned);
    BOOST_REQUIRE(nonce.has_value());
    BOOST_CHECK_EQUAL(static_cast<uint16_t>(blsct::ViewTagFromNonce(*nonce)), owned.blsctData.viewTag);
    BOOST_CHECK(blsct::CalculateHashId(*nonce, owned.blsctData.spendingKey) == km->GetHashId(owned));
    BOOST_CHECK(km->GetHashId(owned, *nonce) == km->GetHashId(owned));
    BOOST_CHECK(km->IsMineMode(owned) == km->IsMineMode(owned, nonce));
    BOOST_CHECK(km->IsMineMode(owned, nonce) != wallet::ISMINE_NO);

    // Foreign output: the nonce engages (it is a valid BLSCT output) but the
    // tag mismatch makes both entry points report not-ours.
    const auto nonce_foreign = km->GetExpectedNonce(foreign);
    BOOST_REQUIRE(nonce_foreign.has_value());
    BOOST_CHECK(km->IsMineMode(foreign) == km->IsMineMode(foreign, nonce_foreign));
    BOOST_CHECK(km->IsMineMode(foreign, nonce_foreign) == wallet::ISMINE_NO);

    // Zero blinding key: no nonce, and a nullopt nonce fails the BLSCT checks
    // without EC work, exactly like the self-contained path.
    CTxOut zero_blinding = owned;
    zero_blinding.blsctData.blindingKey = BlstG1Point();
    BOOST_CHECK(!km->GetExpectedNonce(zero_blinding).has_value());
    BOOST_CHECK(km->IsMineMode(zero_blinding) == km->IsMineMode(zero_blinding, std::nullopt));

    // MarkUnusedSubAddress: memoized and self-contained variants find the same
    // destination for an owned output and nothing for a foreign one.
    const auto marked_direct = km->MarkUnusedSubAddress(owned);
    const auto marked_nonce = km->MarkUnusedSubAddress(owned, *nonce);
    BOOST_REQUIRE(marked_direct.has_value());
    BOOST_REQUIRE(marked_nonce.has_value());
    BOOST_CHECK(marked_direct->dest == marked_nonce->dest);
    BOOST_CHECK(!km->MarkUnusedSubAddress(foreign).has_value());
}

// The derivation cache behind GetExpectedNonce/GetHashId/GetDestination/
// GetSubAddress must return exactly what the uncached derivations give, on
// first use and on a hit, and must not serve values derived from a view or
// spend key the wallet no longer has.
BOOST_FIXTURE_TEST_CASE(derivation_cache_matches_and_tracks_keys, TestingSetup)
{
    auto wallet = MakeBLSCTWallet(m_node.chain.get());
    LOCK(wallet->cs_wallet);
    auto km = wallet->GetOrCreateBLSCTKeyMan();

    const auto dest = std::get<blsct::DoublePublicKey>(km->GetNewDestination(0).value());
    const CTxOut owned = blsct::CreateOutput(dest, 7 * COIN, "").out;
    const blsct::PrivateKey view_key = km->viewKey;
    const blsct::PublicKey spend_key = km->spendPublicKey;

    const BlstG1Point expected_nonce = blsct::CalculateNonce(owned.blsctData.blindingKey, view_key.GetScalar());
    const CKeyID expected_id = blsct::CalculateHashId(owned.blsctData.blindingKey, owned.blsctData.spendingKey, view_key.GetScalar());
    const blsct::SubAddress expected_sub = blsct::DeriveSubAddress(view_key, spend_key, {0, 0});

    for (int round = 0; round < 2; ++round) { // miss, then hit
        BOOST_CHECK(km->GetExpectedNonce(owned) == expected_nonce);
        BOOST_CHECK(km->GetHashId(owned) == expected_id);
        BOOST_CHECK(km->GetHashId(owned, expected_nonce) == expected_id);
        BOOST_CHECK(km->GetSubAddress({0, 0}).GetKeys() == expected_sub.GetKeys());
        BOOST_CHECK(km->IsMineMode(owned) != wallet::ISMINE_NO);
        BOOST_CHECK(km->GetDestination(owned) == CTxDestination(dest));
    }
    // The answers above came from the cache the second time round.
    const auto sizes = km->GetDerivationCacheSizes();
    BOOST_CHECK_EQUAL(sizes.nonces, 1U);
    BOOST_CHECK_EQUAL(sizes.hash_ids, 1U);
    BOOST_CHECK_GE(sizes.sub_addresses, 1U);

    // The same blinding key with another spending key shares the cached
    // nonce, but not the hash id.
    CTxOut respent = owned;
    respent.blsctData.spendingKey = blsct::PrivateKey(BlstScalar::Rand(true)).GetPoint();
    const CKeyID respent_id = blsct::CalculateHashId(owned.blsctData.blindingKey, respent.blsctData.spendingKey, view_key.GetScalar());
    BOOST_CHECK(respent_id != expected_id);
    for (int round = 0; round < 2; ++round) {
        BOOST_CHECK(km->GetHashId(respent) == respent_id);
        BOOST_CHECK(km->GetHashId(owned) == expected_id);
    }

    // A different view key: the cached nonce and subaddress belong to the old
    // key and must not be served.
    const blsct::PrivateKey other_view{BlstScalar::Rand(true)};
    BOOST_REQUIRE(km->LoadViewKey(other_view, other_view.GetPublicKey()));
    BOOST_CHECK(km->GetExpectedNonce(owned) == blsct::CalculateNonce(owned.blsctData.blindingKey, other_view.GetScalar()));
    BOOST_CHECK(km->GetSubAddress({0, 0}).GetKeys() == blsct::DeriveSubAddress(other_view, spend_key, {0, 0}).GetKeys());
    BOOST_CHECK(km->IsMineMode(owned) == wallet::ISMINE_NO);

    // Back to the wallet's key: ownership comes back.
    BOOST_REQUIRE(km->LoadViewKey(view_key, view_key.GetPublicKey()));
    BOOST_CHECK(km->GetExpectedNonce(owned) == expected_nonce);
    BOOST_CHECK(km->IsMineMode(owned) != wallet::ISMINE_NO);
    BOOST_CHECK(km->GetDestination(owned) == CTxDestination(dest));

    // A different spend key: the cached subaddress was derived from the old
    // one and must not be served.
    BOOST_CHECK(km->GetSubAddress({0, 0}).GetKeys() == expected_sub.GetKeys());
    const blsct::PublicKey other_spend{blsct::PrivateKey(BlstScalar::Rand(true)).GetPoint()};
    BOOST_REQUIRE(km->LoadSpendKey(other_spend));
    BOOST_CHECK(km->GetSubAddress({0, 0}).GetKeys() == blsct::DeriveSubAddress(view_key, other_spend, {0, 0}).GetKeys());
    BOOST_REQUIRE(km->LoadSpendKey(spend_key));
    BOOST_CHECK(km->GetSubAddress({0, 0}).GetKeys() == expected_sub.GetKeys());
}

// A sync or rescan derives the nonce of every output it sees, nearly all of
// them other people's. Only an output whose view tag matches can be ours, so
// only those may enter the cache; otherwise it would grow with the chain.
BOOST_FIXTURE_TEST_CASE(derivation_cache_skips_foreign_outputs, TestingSetup)
{
    blsct::DoublePublicKey foreign_dest;
    {
        auto other = MakeBLSCTWallet(m_node.chain.get());
        LOCK(other->cs_wallet);
        foreign_dest = std::get<blsct::DoublePublicKey>(other->GetOrCreateBLSCTKeyMan()->GetNewDestination(0).value());
    }
    auto wallet = MakeBLSCTWallet(m_node.chain.get());
    LOCK(wallet->cs_wallet);
    auto km = wallet->GetOrCreateBLSCTKeyMan();
    const BlstScalar view = km->viewKey.GetScalar();

    const auto before = km->GetDerivationCacheSizes();
    size_t tag_matches{0};
    for (int i = 0; i < 64; ++i) {
        const CTxOut out = blsct::CreateOutput(foreign_dest, COIN, "").out;
        // What AddToWalletIfInvolvingMe asks about each scanned output.
        const auto nonce = km->GetExpectedNonce(out);
        BOOST_REQUIRE(nonce);
        BOOST_CHECK(*nonce == blsct::CalculateNonce(out.blsctData.blindingKey, view));
        BOOST_CHECK(!km->MarkUnusedSubAddress(out, *nonce));
        BOOST_CHECK_EQUAL(km->IsMineMode(out, nonce), wallet::ISMINE_NO);
        BOOST_CHECK(km->GetHashId(out) == blsct::CalculateHashId(out.blsctData.blindingKey, out.blsctData.spendingKey, view));
        // One in 2^16 foreign outputs shares our tag by chance; those are cached.
        if (out.blsctData.viewTag == static_cast<uint16_t>(blsct::ViewTagFromNonce(*nonce))) ++tag_matches;
    }
    auto after = km->GetDerivationCacheSizes();
    BOOST_CHECK_EQUAL(after.nonces, before.nonces + tag_matches);
    BOOST_CHECK_EQUAL(after.hash_ids, before.hash_ids + tag_matches);

    // Our own output is cached.
    const auto dest = std::get<blsct::DoublePublicKey>(km->GetNewDestination(0).value());
    const CTxOut owned = blsct::CreateOutput(dest, COIN, "").out;
    BOOST_CHECK(km->IsMineMode(owned) != wallet::ISMINE_NO);
    after = km->GetDerivationCacheSizes();
    BOOST_CHECK_EQUAL(after.nonces, before.nonces + tag_matches + 1);
    BOOST_CHECK_EQUAL(after.hash_ids, before.hash_ids + tag_matches + 1);
}

// The cache warmed at wallet load serves what a direct derivation gives, for
// the wallet's own outputs only, however many threads it gets or is refused.
BOOST_FIXTURE_TEST_CASE(derivation_cache_warm_up, TestingSetup)
{
    blsct::DoublePublicKey foreign_dest;
    {
        auto other = MakeBLSCTWallet(m_node.chain.get());
        LOCK(other->cs_wallet);
        foreign_dest = std::get<blsct::DoublePublicKey>(other->GetOrCreateBLSCTKeyMan()->GetNewDestination(0).value());
    }
    auto wallet = MakeBLSCTWallet(m_node.chain.get());
    LOCK(wallet->cs_wallet);
    auto km = wallet->GetOrCreateBLSCTKeyMan();
    const blsct::PrivateKey view_key = km->viewKey;
    const BlstScalar view = view_key.GetScalar();

    std::vector<CTxOut> owned;
    owned.reserve(6);
    for (int i = 0; i < 6; ++i) {
        const auto dest = std::get<blsct::DoublePublicKey>(km->GetNewDestination(0).value());
        owned.push_back(blsct::CreateOutput(dest, (i + 1) * COIN, "").out);
    }
    std::vector<blsct::KeyMan::OutputKeys> outputs;
    outputs.reserve(owned.size() + 1 + 6);
    for (const CTxOut& out : owned) {
        outputs.push_back({out.blsctData.blindingKey, out.blsctData.spendingKey, out.blsctData.viewTag});
    }
    // An output of ours without a spending key: its nonce only.
    const CTxOut nonce_only = blsct::CreateOutput(std::get<blsct::DoublePublicKey>(km->GetNewDestination(0).value()), COIN, "").out;
    blsct::KeyMan::OutputKeys nonce_only_keys{nonce_only.blsctData.blindingKey, BlstG1Point{}, nonce_only.blsctData.viewTag};
    outputs.push_back(std::move(nonce_only_keys));
    // Other people's outputs, which are not cached unless the tag matches by
    // chance.
    size_t foreign_matches{0};
    for (int i = 0; i < 6; ++i) {
        const CTxOut out = blsct::CreateOutput(foreign_dest, COIN, "").out;
        outputs.push_back({out.blsctData.blindingKey, out.blsctData.spendingKey, out.blsctData.viewTag});
        if (out.blsctData.viewTag == static_cast<uint16_t>(blsct::ViewTagFromNonce(blsct::CalculateNonce(out.blsctData.blindingKey, view)))) ++foreign_matches;
    }

    size_t attempts{0};
    const std::vector<std::pair<size_t, blsct::Common::ThreadSpawner>> runs{
        {1, blsct::Common::SpawnThread},
        {4, blsct::Common::SpawnThread},
        {4, RefusingSpawner(/*allowed=*/0, attempts)},
        {4, RefusingSpawner(/*allowed=*/1, attempts)},
    };
    for (const auto& [threads, spawn] : runs) {
        attempts = 0;
        // Start from an empty cache: reloading the view key moves the key
        // epoch, which drops it.
        BOOST_REQUIRE(km->LoadViewKey(view_key, view_key.GetPublicKey()));
        BOOST_REQUIRE_EQUAL(km->GetDerivationCacheSizes().nonces, 0U);
        BOOST_REQUIRE_EQUAL(km->GetDerivationCacheSizes().hash_ids, 0U);

        const auto cached = km->WarmDerivationCache(outputs, threads, spawn);
        BOOST_REQUIRE(cached);
        BOOST_CHECK_EQUAL(*cached, owned.size() + 1 + foreign_matches);
        const auto warmed = km->GetDerivationCacheSizes();
        BOOST_CHECK_EQUAL(warmed.nonces, owned.size() + 1 + foreign_matches);
        BOOST_CHECK_EQUAL(warmed.hash_ids, owned.size() + foreign_matches);

        // These answers now come from the warmed entries, so a wrong one
        // fails here, and one stored under the wrong key is missed and
        // derived again, which the size check below catches.
        for (const CTxOut& out : owned) {
            BOOST_CHECK(km->GetExpectedNonce(out) == blsct::CalculateNonce(out.blsctData.blindingKey, view));
            BOOST_CHECK(km->GetHashId(out) == blsct::CalculateHashId(out.blsctData.blindingKey, out.blsctData.spendingKey, view));
            BOOST_CHECK(km->IsMineMode(out) != wallet::ISMINE_NO);
        }
        BOOST_CHECK(km->GetExpectedNonce(nonce_only) == blsct::CalculateNonce(nonce_only.blsctData.blindingKey, view));
        const auto served = km->GetDerivationCacheSizes();
        BOOST_CHECK_EQUAL(served.nonces, warmed.nonces);
        BOOST_CHECK_EQUAL(served.hash_ids, warmed.hash_ids);
    }

    // Without a view key there is nothing to derive.
    auto watch_only = std::make_unique<wallet::CWallet>(m_node.chain.get(), "", wallet::CreateMockableWalletDatabase());
    watch_only->InitWalletFlags(wallet::WALLET_FLAG_BLSCT | wallet::WALLET_FLAG_DISABLE_PRIVATE_KEYS);
    LOCK(watch_only->cs_wallet);
    BOOST_CHECK(!watch_only->GetOrCreateBLSCTKeyMan()->WarmDerivationCache(outputs, 1));
}

// Locks down the one-time key derivation the deriveblsctonetimekey RPC exposes
// for externally constructed destinations (e.g. adaptor-swap outputs locked to
// a combined key that no wallet owns). An output paid to destination (V, S)
// with blinding key b carries ephemeralKey = b*G1 and one-time spending key
// S + H(b*V)*G1; the claimant, holding the view scalar v and the combined
// spend scalar s, must reconstruct the same key material from on-chain data
// alone: nonce = v*ephemeralKey, tweak = H(nonce), private key = s + tweak.
BOOST_FIXTURE_TEST_CASE(external_destination_one_time_key_derivation, TestingSetup)
{
    const BlstScalar v(uint256(uint64_t{0x1111}));  // shared view scalar
    const BlstScalar s1(uint256(uint64_t{0x2222})); // party 1 spend share
    const BlstScalar s2(uint256(uint64_t{0x3333})); // party 2 spend share
    const auto V = blsct::PrivateKey(v).GetPoint();
    const auto S = blsct::PrivateKey(s1).GetPoint() + blsct::PrivateKey(s2).GetPoint();
    const blsct::DoublePublicKey dest(V, S);

    const BlstScalar blindingKey(uint256(uint64_t{0x4444})); // sender-side only
    auto unsigned_output = blsct::CreateOutput(dest, 42 * COIN, "", TokenId(), blindingKey);
    const CTxOut& txout = unsigned_output.out;

    // Claimant side: everything below uses only (v, s1+s2) and on-chain data.
    const BlstG1Point nonce = txout.blsctData.ephemeralKey * v;
    const BlstScalar tweak(nonce.GetHashWithSalt(0));

    // tweak_point lets a claimant verify the output key by point addition.
    BOOST_CHECK(txout.blsctData.spendingKey == S + blsct::PrivateKey(tweak).GetPoint());

    // The full one-time private key signs for the output's spending key.
    const BlstScalar one_time = s1 + s2 + tweak;
    BOOST_CHECK(blsct::PrivateKey(one_time).GetPoint() == txout.blsctData.spendingKey);

    // The view tag computed from the reconstructed nonce matches the output.
    HashWriter hasher{};
    hasher << nonce;
    BOOST_CHECK_EQUAL(hasher.GetHash().GetUint64(0) & 0xFFFF, txout.blsctData.viewTag);

    // The same nonce opens the range proof (amount recovery path).
    auto wallet = MakeBLSCTWallet(m_node.chain.get());
    LOCK(wallet->cs_wallet);
    auto km = wallet->GetOrCreateBLSCTKeyMan();
    auto recovered = km->RecoverOutputsWithNonce({txout}, nonce);
    BOOST_REQUIRE(recovered.is_completed);
    BOOST_REQUIRE(!recovered.amounts.empty());
    BOOST_CHECK_EQUAL(recovered.amounts[0].amount, 42 * COIN);
}

// importblsctdestination: a wallet that watches DoublePublicKey(v*G1, S)
// classifies outputs paid to it as watch-only and recovers their amount, and
// nothing else.
BOOST_FIXTURE_TEST_CASE(watched_destination_detects_output, TestingSetup)
{
    const BlstScalar v(uint256(uint64_t{0x1111}));
    const auto S = blsct::PrivateKey(BlstScalar(uint256(uint64_t{0x2222}))).GetPoint();
    const blsct::DoublePublicKey dest(blsct::PrivateKey(v).GetPoint(), S);

    auto unsigned_output = blsct::CreateOutput(dest, 42 * COIN, "", TokenId(), BlstScalar(uint256(uint64_t{0x4444})));
    const CTxOut& txout = unsigned_output.out;

    // Same view key, different spend point: must not match.
    const auto S_other = blsct::PrivateKey(BlstScalar(uint256(uint64_t{0x5555}))).GetPoint();
    auto other_output = blsct::CreateOutput(blsct::DoublePublicKey(blsct::PrivateKey(v).GetPoint(), S_other),
                                            7 * COIN, "", TokenId(), BlstScalar(uint256(uint64_t{0x6666})));

    auto wallet = MakeBLSCTWallet(m_node.chain.get());
    LOCK(wallet->cs_wallet);
    auto km = wallet->GetOrCreateBLSCTKeyMan();

    BOOST_CHECK_EQUAL(km->IsMineMode(txout), wallet::ISMINE_NO);
    BOOST_CHECK(!km->HaveWatchOnly());

    const auto added = km->AddWatchedDestination(v, S, "swap");
    BOOST_REQUIRE(added);
    BOOST_CHECK(*added == dest);
    BOOST_CHECK(km->HaveWatchOnly());

    const uint64_t scans_before{km->GetWatchedDestinationScans()};
    BOOST_CHECK_EQUAL(km->IsMineMode(txout), wallet::ISMINE_WATCH_ONLY);
    BOOST_CHECK_EQUAL(km->GetWatchedDestinationScans(), scans_before + 1);
    // A positive match is cached: asking again checks no destination.
    BOOST_CHECK_EQUAL(km->IsMineMode(txout), wallet::ISMINE_WATCH_ONLY);
    BOOST_CHECK(km->GetWatchOnlyNonce(txout));
    BOOST_CHECK_EQUAL(km->GetWatchedDestinationScans(), scans_before + 1);
    BOOST_CHECK_EQUAL(km->IsMineMode(other_output.out), wallet::ISMINE_NO);

    const auto match = km->MatchWatchedDestination(txout);
    BOOST_REQUIRE(match);
    BOOST_CHECK(match->destination == dest);
    BOOST_CHECK(match->nonce == txout.blsctData.ephemeralKey * v);

    const auto nonce = km->GetWatchOnlyNonce(txout);
    BOOST_REQUIRE(nonce);
    auto recovered = km->RecoverOutputsWithNonce({txout}, *nonce);
    BOOST_REQUIRE(recovered.is_completed);
    BOOST_REQUIRE(!recovered.amounts.empty());
    BOOST_CHECK_EQUAL(recovered.amounts[0].amount, 42 * COIN);
    BOOST_CHECK(recovered.amounts[0].gamma == unsigned_output.gamma);

    // Removal stops the match, including the cached one.
    BOOST_CHECK(km->RemoveWatchedDestination(dest));
    BOOST_CHECK(!km->RemoveWatchedDestination(dest));
    BOOST_CHECK_EQUAL(km->IsMineMode(txout), wallet::ISMINE_NO);
    BOOST_CHECK(!km->GetWatchOnlyNonce(txout));
    BOOST_CHECK(!km->HaveWatchOnly());

    // A stored record loads only if its view key is the one its destination
    // (the record's key) was derived from.
    BOOST_CHECK(!km->LoadWatchedDestination(dest, BlstScalar(uint256(uint64_t{0x7777})), "corrupt"));
    BOOST_CHECK(!km->HaveWatchOnly());
    BOOST_CHECK(km->LoadWatchedDestination(dest, v, "swap"));
    BOOST_CHECK_EQUAL(km->IsMineMode(txout), wallet::ISMINE_WATCH_ONLY);
}

// A chain read back out of the wallet database has to equal the one that was
// written, so equality may only look at fields SERIALIZE_METHODS writes.
BOOST_FIXTURE_TEST_CASE(hdchain_survives_a_serialization_round_trip, BasicTestingSetup)
{
    const auto key_id = [](uint8_t byte) {
        const std::vector<unsigned char> bytes(uint160::size(), byte);
        return CKeyID(uint160(bytes));
    };

    blsct::HDChain chain;
    chain.seed_id = key_id(1);
    chain.spend_id = key_id(2);
    chain.view_id = key_id(3);
    chain.token_id = key_id(4);
    chain.nSubAddressCounter[0] = 7;

    DataStream st{};
    st << chain;

    blsct::HDChain reloaded;
    st >> reloaded;

    BOOST_CHECK(chain == reloaded);
}

// An audit key is a view key followed by the public spend key. Either half
// failing to decode to a usable key must fail the import rather than store
// whatever SetVch left behind (the identity point, or a view key reduced mod
// the group order), and must leave no view key behind.
BOOST_FIXTURE_TEST_CASE(audit_key_import_rejects_invalid_keys, TestingSetup)
{
    auto source = MakeBLSCTWallet(m_node.chain.get());
    std::vector<unsigned char> view_vch;
    std::vector<unsigned char> spend_vch;
    {
        LOCK(source->cs_wallet);
        auto km = source->GetOrCreateBLSCTKeyMan();
        view_vch = km->GetPrivateViewKey().GetScalar().GetVch();
        spend_vch = km->GetPublicSpendingKey().GetVch();
    }

    const auto import = [&](const std::vector<unsigned char>& view, const std::vector<unsigned char>& spend) {
        auto wallet = std::make_unique<wallet::CWallet>(m_node.chain.get(), "", wallet::CreateMockableWalletDatabase());
        wallet->InitWalletFlags(wallet::WALLET_FLAG_BLSCT | wallet::WALLET_FLAG_DISABLE_PRIVATE_KEYS);
        LOCK(wallet->cs_wallet);
        auto km = wallet->GetOrCreateBLSCTKeyMan();
        std::vector<unsigned char> audit_key{view};
        audit_key.insert(audit_key.end(), spend.begin(), spend.end());
        BOOST_REQUIRE_EQUAL(audit_key.size(), 80U);
        const bool ok = km->SetupGeneration(audit_key, blsct::IMPORT_VIEW_KEY);
        BOOST_CHECK_EQUAL(km->fViewKeyDefined, ok);
        BOOST_CHECK_EQUAL(blsct::DecodeAuditKey(audit_key).has_value(), ok);
        if (ok) {
            BOOST_CHECK(km->GetPrivateViewKey().GetScalar().GetVch() == view);
            BOOST_CHECK(km->GetPublicSpendingKey().GetVch() == spend);
        }
        return ok;
    };

    BOOST_CHECK(import(view_vch, spend_vch));

    // Spend key, every flag bit set: not a valid compressed encoding.
    BOOST_CHECK(!import(view_vch, std::vector<unsigned char>(spend_vch.size(), 0xff)));

    // Spend key, a well-formed encoding of the identity, which no real spend
    // key is.
    std::vector<unsigned char> identity(spend_vch.size(), 0);
    identity[0] = 0xc0;
    BOOST_CHECK(!import(view_vch, identity));

    // Spend key, a point on the curve (x = 4, the smaller y) that is not in
    // the prime-order subgroup: the cofactor is not 1, so such points exist
    // and decode unless the subgroup check runs.
    std::vector<unsigned char> off_subgroup(spend_vch.size(), 0);
    off_subgroup[0] = 0x80;
    off_subgroup.back() = 0x04;
    BlstG1Point on_curve;
    BOOST_REQUIRE(on_curve.SetVchUnchecked(off_subgroup));
    BOOST_REQUIRE(!BlstG1Point{}.SetVch(off_subgroup));
    BOOST_CHECK(!import(view_vch, off_subgroup));

    // View key not below the group order: SetVch would silently reduce it to
    // a different key than the one the audit key names.
    BOOST_CHECK(!import(std::vector<unsigned char>(view_vch.size(), 0xff), spend_vch));

    // View key zero.
    BOOST_CHECK(!import(std::vector<unsigned char>(view_vch.size(), 0), spend_vch));
}

BOOST_FIXTURE_TEST_CASE(view_tag_batch_refused_spawns, BasicTestingSetup)
{
    constexpr size_t threads{4};
    const auto viewKey = BlstScalar::Rand();
    std::vector<BlstG1Point> blindingKeys;
    std::vector<uint64_t> serial;
    for (size_t i = 0; i < 2 * blsct::kViewTagBatchSerialThreshold; ++i) {
        blindingKeys.push_back(BlstG1Point::Rand());
        serial.push_back(blsct::CalculateViewTag(blindingKeys.back(), viewKey));
    }
    for (const size_t allowed : {0, 2}) {
        size_t attempts{0};
        BOOST_CHECK(blsct::CalculateViewTagBatch(blindingKeys, viewKey, threads, RefusingSpawner(allowed, attempts)) == serial);
        BOOST_CHECK_EQUAL(attempts, allowed + 1);
    }
}

BOOST_AUTO_TEST_SUITE_END()
