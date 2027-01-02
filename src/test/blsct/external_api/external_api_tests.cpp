// Copyright (c) 2024 The Navio developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <blsct/external_api/blsct.h>
#include <blsct/range_proof/bulletproofs_plus/range_proof_logic.h>
#include <util/strencodings.h>
#include <blsct/eip_2333/bls12_381_keygen.h>
#include <blsct/tokens/predicate_parser.h>
#include <blsct/wallet/delegation.h>
#include <blsct/wallet/unsigned_transaction.h>
#include <core_io.h>
#include <hash.h>
#include <blsct/wallet/txfactory.h>
#include <blsct/wallet/verification.h>
#include <test/util/random.h>
#include <test/util/setup_common.h>
#include <txdb.h>
#include <wallet/receive.h>
#include <wallet/test/util.h>
#include <wallet/wallet.h>
#include <array>
#include <cstring>
#include <iostream>
#include <string>

#include <boost/test/unit_test.hpp>

BOOST_FIXTURE_TEST_SUITE(external_api_tests, BasicTestingSetup)

uint8_t hex_to_uint(char c) {
    if (c >= '0' && c <= '9') {
        return c - '0';
    } else if (c >= 'a' && c <= 'f') {
        return 10 + (c - 'a');
    } else {
        throw std::invalid_argument("Unexpected hex char found");
    }
}

template <typename T>
T& RequireSuccess(BlsctRetVal* rv)
{
    BOOST_REQUIRE(rv != nullptr);
    BOOST_REQUIRE_EQUAL(rv->result, BLSCT_SUCCESS);
    BOOST_REQUIRE(rv->value != nullptr);
    return *static_cast<T*>(rv->value);
}

static std::map<std::string, std::string> ReadStringMap(const void* vp_string_map)
{
    std::map<std::string, std::string> out;
    const size_t size = get_string_map_size(vp_string_map);
    for (size_t i = 0; i < size; ++i) {
        const char* key = get_string_map_key_at(vp_string_map, i);
        const char* value = get_string_map_value_at(vp_string_map, i);
        BOOST_REQUIRE(key != nullptr);
        BOOST_REQUIRE(value != nullptr);
        out[key] = value;
        free_obj((void*)key);
        free_obj((void*)value);
    }
    return out;
}

// This test checks if there is any structural change in
// CMutableTransaction and its dependencies
BOOST_AUTO_TEST_CASE(test_cmutable_transaction_sizes)
{
    // in case there is a structural change in CMutableTransaction,
    // tx_hex needs to be regenerated to reflect the structure change
    std::string tx_hex = "200000000100000000000000000000000000000000000000000000000000000000000000000503615d0200ffffffff02ffffffffffffff7f0100000000000000015101855f4e35c5fbe93bf5b8a7a2dc55420144388fd0736ce7d9c8289e793da409d89f2bf2f4f4ac9364d81922d9255c33880683ed1c387aa2555b28af1c6d2b4a2725af9551263c00962daeec3736de0724167d18579973ff9cfcaeedc9ed59036aaaa2ad79cef575dc618d14729169a88c87edb5d3303efab1109572ca4a98800d61c45d8ca9074a7beb9c5c4123e7af8054b4bce1a360c663b86e8af1f06dea120fce8d7529b90ff383fd69c7dd9a50215881df91544949b95eaeac780c133699bdb030b321c32c0efbafa29fe840fe93b01bffc47e096a4577f5ba7d6745506f5e658cbd21c0c7f4c5fc28fdb28dd1c27a8027da5ca650a48ced1c52725abc54a1bd54e9823341753de270ea7882fd54b5b7513d9184635b9dbf0812ccf769df4cb50985bfa52fa515fa7034a317b2da1453d2d919797a22e6889c8aada6fe25e2dfda8f57f57de8fc2a9fa957d264240d06b8548ad7eec8b644df2e89b9a5a1d83ecce4ca94005b7d61782743e74ed011f7cc96c634327b67cfbc954de4effa0d7884f88d27ac1c1686bad02f527975ed9f3e7b2570120dc68ad88ddd350119d00c6df24916d5fc361f20f4f4d4482711b5850b3f91c9315beb1af544d63ed7049b6a1af783e0171526ba9c31466de735527d2d1bfeaf292a73ecf0312e6e784ae18dc6949e4a452fadc0734bff7bdf56074434f7a311290ba2ec6cbe960e29829d2b8ad6fb7946e356580b5a40f9676274a8336c5eecc36a9ddb58bb81cd8d08dfda7714aa9634941a94076cbc3ed74561d9043146dc81f1ccafd4e06f98faae3da017fe07af9ac407d0b81e6e1e634e5b53f5f98728850298673e355093844d0443466fad33d233ed7c40c1788a43d4d48d63778e8cf80e9cd5d01e789637b0cae99a372dd0bc8b5dbf2bc2df9fea229d71eaebab6a9277bb3bb3ba07c14edef6a7fcdcf02e8c1e927872003b9683d3b3ff1e740d5ec8a8145361166b33da8dcda6edf5d7bf32f63d27a5b72e515e6641b672275eee06f3bd5abd6790eded07d49b9e55e5c29e136eb5ad4857f9f55b6e7be10d2002ed91244243ea0fe7b6dea43ea70eb0d3d438ae2a335ced8e1620392562a2c503d2c4b53bed0d39c3749cb032741cacd0ca73bc6d72d350184cc82a45ad8df2e3443599ba51dfd5dce328362f9032cb350f579234f36c282d4b0acdf27d6a8d66f62713adf6481c8c9f240f59a15c6e064a5c05b56e6c068801f639ee1e83003a6a8dd97d5c24b5236c30d43efa0d75709fcaba4ca72077232f537900b2697973d2a08ee405d4298d4a8afeb24f6066b9648b3265e10931756678606fc173b92525567648af5408ff6af65eece8bbe70c671f9f8b94f012dd97eb3f8efcbeae6b34fc2fa3932ffac63b68c7167eeea1b7798872c92e40c057663cd1bdd07ce887a175b0feb74c394f9232dbaf3c8bd84e5624c2b6ca3605cfe3a1acfd1c5871a54d5a5b497588916840d422eeabc75d528275e0f7db46d95654ec9453c20000000000000000266a24aa21a9ede2f61c3f71d1defd3fa999dfa36953755c690689799962b48bebd836974e8cf9000000008a8c3b2f2bafb7b71f9192b2b8e02df5caf27c04b535ef577c0703f820a110155984f294bc01fccaf6957b622156a97712e57526ce7ef914af67e7aea2fd3daf8a4176660300ea64be6ab6c87b1a597cb96f7d5ac0ab59fe115190bc33946ba3";

    DataStream st{ParseHex(tx_hex)};
    TransactionSerParams params { .allow_witness = true };
    ParamsStream ps {params, st};

    CMutableTransaction tx;

    try {
        tx.Unserialize(ps); // should not throw an exception
    } catch(...) {
        BOOST_CHECK(false);
    }
}

BOOST_AUTO_TEST_CASE(test_build_tx_in_gamma_is_blsct_scalar)
{
    init();

    // create a random scalar to use as gamma
    auto gamma_rv = gen_random_scalar();
    BOOST_REQUIRE(gamma_rv->result == BLSCT_SUCCESS);
    auto* gamma = static_cast<BlsctScalar*>(gamma_rv->value);

    // create a spending key
    auto sk_rv = gen_random_scalar();
    BOOST_REQUIRE(sk_rv->result == BLSCT_SUCCESS);
    auto* spending_key = static_cast<BlsctScalar*>(sk_rv->value);

    // create a token id
    auto tid_rv = gen_default_token_id();
    BOOST_REQUIRE(tid_rv->result == BLSCT_SUCCESS);
    auto* token_id = static_cast<BlsctTokenId*>(tid_rv->value);

    // create an out point
    std::string txid_hex(64, '0');
    auto op_rv = gen_out_point(txid_hex.c_str());
    BOOST_REQUIRE(op_rv->result == BLSCT_SUCCESS);
    auto* out_point = static_cast<BlsctOutPoint*>(op_rv->value);

    auto* tx_in_rv = build_tx_in(
        1000,
        gamma,
        spending_key,
        token_id,
        out_point,
        false,
        false);
    BOOST_REQUIRE(tx_in_rv->result == BLSCT_SUCCESS);
    auto* tx_in = static_cast<BlsctTxIn*>(tx_in_rv->value);

    // verify the amount round-trips
    BOOST_CHECK_EQUAL(get_tx_in_amount(tx_in), 1000ULL);

    // verify the gamma round-trips as a full 32-byte scalar
    const BlsctScalar* retrieved_gamma = get_tx_in_gamma(tx_in);
    BOOST_REQUIRE(retrieved_gamma != nullptr);
    BOOST_CHECK(are_scalar_equal(gamma, retrieved_gamma) == 1);

    free_obj(gamma_rv);
    free_obj(sk_rv);
    free_obj(tid_rv);
    free_obj(op_rv);
    free_obj(tx_in_rv);
}

BOOST_AUTO_TEST_CASE(test_amount_recovery_returns_gamma)
{
    init();

    uint64_t amount = 42;
    std::string msg = "hello";
    std::vector<uint8_t> msg_vec(msg.begin(), msg.end());

    auto tid_rv = gen_default_token_id();
    BOOST_REQUIRE(tid_rv->result == BLSCT_SUCCESS);
    auto* blsct_token_id = static_cast<BlsctTokenId*>(tid_rv->value);

    TokenId token_id;
    UNSERIALIZE_FROM_BYTE_ARRAY_WITH_STREAM(blsct_token_id, TOKEN_ID_SIZE, token_id);

    // build a range proof using the C++ API so we know the expected gamma
    bulletproofs_plus::RangeProofLogic<Blst> rpl;
    Scalars vs;
    vs.Add(Blst::Scalar(static_cast<int64_t>(amount)));
    auto nonce = Blst::Point::Rand();
    auto range_proof = rpl.Prove(vs, nonce, msg_vec, token_id);

    // recover via C++ API to get expected gamma
    auto cpp_req = bulletproofs_plus::AmountRecoveryRequest<Blst>::of(range_proof, nonce);
    auto cpp_result = rpl.RecoverAmounts({cpp_req});
    BOOST_REQUIRE(cpp_result.is_completed);
    BOOST_REQUIRE_EQUAL(cpp_result.amounts.size(), 1u);
    Scalar expected_gamma = cpp_result.amounts[0].gamma;

    // serialize range proof for the C API
    DataStream rp_st{};
    range_proof.Serialize(rp_st);
    size_t rp_size = rp_st.size();
    auto* rp_buf = static_cast<BlsctRangeProof*>(malloc(rp_size));
    std::memcpy(rp_buf, rp_st.data(), rp_size);

    // serialize nonce for the C API
    BlsctPoint blsct_nonce;
    SERIALIZE_AND_COPY(nonce, blsct_nonce);

    auto* req = gen_amount_recovery_req(rp_buf, rp_size, &blsct_nonce, nullptr);
    BOOST_REQUIRE(req != nullptr);

    void* req_vec = create_amount_recovery_req_vec();
    add_to_amount_recovery_req_vec(req_vec, req);

    auto* amounts_rv = recover_amount(req_vec);
    BOOST_REQUIRE(amounts_rv->result == BLSCT_SUCCESS);

    BOOST_CHECK(get_amount_recovery_result_is_succ(amounts_rv->value, 0));
    BOOST_CHECK_EQUAL(get_amount_recovery_result_amount(amounts_rv->value, 0), amount);

    // verify the gamma matches the expected value from the C++ recovery
    const BlsctScalar* recovered_gamma = get_amount_recovery_result_gamma(amounts_rv->value, 0);
    BOOST_REQUIRE(recovered_gamma != nullptr);

    BlsctScalar expected_gamma_bytes;
    SERIALIZE_AND_COPY(expected_gamma, expected_gamma_bytes);
    BOOST_CHECK(are_scalar_equal(recovered_gamma, &expected_gamma_bytes) == 1);

    free(rp_buf);
    delete req;
    delete_amount_recovery_req_vec(req_vec);
    free_amounts_ret_val(amounts_rv);
    free_obj(tid_rv);
}

BOOST_AUTO_TEST_CASE(test_recovered_gamma_round_trips_through_tx_in)
{
    init();

    uint64_t amount = 100;
    std::string msg = "rt";
    std::vector<uint8_t> msg_vec(msg.begin(), msg.end());

    auto tid_rv = gen_default_token_id();
    BOOST_REQUIRE(tid_rv->result == BLSCT_SUCCESS);
    auto* blsct_token_id = static_cast<BlsctTokenId*>(tid_rv->value);

    TokenId token_id;
    UNSERIALIZE_FROM_BYTE_ARRAY_WITH_STREAM(blsct_token_id, TOKEN_ID_SIZE, token_id);

    // produce a range proof and recover to get a real gamma
    bulletproofs_plus::RangeProofLogic<Blst> rpl;
    Scalars vs;
    vs.Add(Blst::Scalar(static_cast<int64_t>(amount)));
    auto nonce = Blst::Point::Rand();
    auto range_proof = rpl.Prove(vs, nonce, msg_vec, token_id);

    DataStream rp_st{};
    range_proof.Serialize(rp_st);
    auto* rp_buf = static_cast<BlsctRangeProof*>(malloc(rp_st.size()));
    std::memcpy(rp_buf, rp_st.data(), rp_st.size());

    BlsctPoint blsct_nonce;
    SERIALIZE_AND_COPY(nonce, blsct_nonce);

    auto* req = gen_amount_recovery_req(rp_buf, rp_st.size(), &blsct_nonce, nullptr);
    void* req_vec = create_amount_recovery_req_vec();
    add_to_amount_recovery_req_vec(req_vec, req);

    auto* amounts_rv = recover_amount(req_vec);
    BOOST_REQUIRE(amounts_rv->result == BLSCT_SUCCESS);
    BOOST_REQUIRE(get_amount_recovery_result_is_succ(amounts_rv->value, 0));

    const BlsctScalar* recovered_gamma = get_amount_recovery_result_gamma(amounts_rv->value, 0);

    // feed the recovered gamma directly into build_tx_in
    auto sk_rv = gen_random_scalar();
    BOOST_REQUIRE(sk_rv->result == BLSCT_SUCCESS);
    auto* spending_key = static_cast<BlsctScalar*>(sk_rv->value);

    std::string txid_hex(64, '0');
    auto op_rv = gen_out_point(txid_hex.c_str());
    BOOST_REQUIRE(op_rv->result == BLSCT_SUCCESS);
    auto* out_point = static_cast<BlsctOutPoint*>(op_rv->value);

    auto* tx_in_rv = build_tx_in(
        amount,
        recovered_gamma,
        spending_key,
        blsct_token_id,
        out_point,
        false,
        false);
    BOOST_REQUIRE(tx_in_rv->result == BLSCT_SUCCESS);
    auto* tx_in = static_cast<BlsctTxIn*>(tx_in_rv->value);

    // the gamma stored in the tx_in must equal the recovered gamma
    const BlsctScalar* tx_in_gamma = get_tx_in_gamma(tx_in);
    BOOST_CHECK(are_scalar_equal(recovered_gamma, tx_in_gamma) == 1);

    free(rp_buf);
    delete req;
    delete_amount_recovery_req_vec(req_vec);
    free_amounts_ret_val(amounts_rv);
    free_obj(sk_rv);
    free_obj(op_rv);
    free_obj(tx_in_rv);
    free_obj(tid_rv);
}

BOOST_AUTO_TEST_CASE(test_token_info_predicates_and_unsigned_outputs)
{
    init();

    auto* metadata = create_string_map();
    BOOST_REQUIRE(metadata != nullptr);
    add_to_string_map(metadata, "name", "Collection");
    add_to_string_map(metadata, "symbol", "COLL");

    auto* collection_hash_rv = calc_collection_token_hash(metadata, 1000);
    BOOST_REQUIRE(collection_hash_rv != nullptr);
    BOOST_REQUIRE_EQUAL(collection_hash_rv->result, BLSCT_SUCCESS);
    auto* collection_hash = static_cast<BlsctUint256*>(collection_hash_rv->value);

    const std::map<std::string, std::string> expected_metadata{{"name", "Collection"}, {"symbol", "COLL"}};
    const uint256 expected_collection_hash = (HashWriter{} << expected_metadata << CAmount{1000}).GetHash();
    BOOST_CHECK(std::memcmp(collection_hash, expected_collection_hash.begin(), UINT256_SIZE) == 0);

    auto* master_token_key_rv = gen_scalar(42);
    BOOST_REQUIRE(master_token_key_rv != nullptr);
    BOOST_REQUIRE_EQUAL(master_token_key_rv->result, BLSCT_SUCCESS);
    auto* master_token_key = static_cast<BlsctScalar*>(master_token_key_rv->value);

    auto* token_key_rv = derive_collection_token_key(master_token_key, collection_hash);
    BOOST_REQUIRE(token_key_rv != nullptr);
    BOOST_REQUIRE_EQUAL(token_key_rv->result, BLSCT_SUCCESS);
    auto* token_key = static_cast<BlsctScalar*>(token_key_rv->value);

    BlstScalar expected_token_key = BLS12_381_KeyGen::derive_child_SK_hash(BlstScalar(uint64_t{42}), expected_collection_hash);
    BlstScalar token_key_native;
    UNSERIALIZE_FROM_BYTE_ARRAY_WITH_STREAM(token_key, SCALAR_SIZE, token_key_native);
    BOOST_CHECK(token_key_native == expected_token_key);

    const BlsctPubKey* token_public_key = derive_collection_token_public_key(master_token_key, collection_hash);
    BOOST_REQUIRE(token_public_key != nullptr);

    auto* token_info_rv = build_token_info(BlsctToken, token_public_key, metadata, 1000);
    auto& token_info = RequireSuccess<blsct::TokenInfo>(token_info_rv);
    BOOST_CHECK_EQUAL(get_token_info_type(&token_info), BlsctToken);
    BOOST_CHECK_EQUAL(get_token_info_total_supply(&token_info), 1000U);

    void* token_info_metadata = get_token_info_metadata(&token_info);
    BOOST_REQUIRE(token_info_metadata != nullptr);
    BOOST_CHECK(ReadStringMap(token_info_metadata) == expected_metadata);
    delete_string_map(token_info_metadata);

    const char* token_info_hex = serialize_token_info(&token_info);
    BOOST_REQUIRE(token_info_hex != nullptr);
    auto* token_info_roundtrip_rv = deserialize_token_info(token_info_hex);
    auto& token_info_roundtrip = RequireSuccess<blsct::TokenInfo>(token_info_roundtrip_rv);
    BOOST_CHECK_EQUAL(token_info_roundtrip.nTotalSupply, token_info.nTotalSupply);
    BOOST_CHECK(token_info_roundtrip.publicKey == token_info.publicKey);
    BOOST_CHECK(token_info_roundtrip.mapMetadata == token_info.mapMetadata);

    auto* create_pred_rv = build_create_token_predicate(&token_info);
    BOOST_REQUIRE(create_pred_rv != nullptr);
    BOOST_REQUIRE_EQUAL(create_pred_rv->result, BLSCT_SUCCESS);
    auto* create_pred = static_cast<BlsctVectorPredicate*>(create_pred_rv->value);
    BOOST_CHECK_EQUAL(get_vector_predicate_type(create_pred, create_pred_rv->value_size), BlsctCreateTokenPredicateType);

    auto* parsed_token_info_rv = get_create_token_predicate_token_info(create_pred, create_pred_rv->value_size);
    auto& parsed_token_info = RequireSuccess<blsct::TokenInfo>(parsed_token_info_rv);
    BOOST_CHECK(parsed_token_info.publicKey == token_info.publicKey);
    BOOST_CHECK_EQUAL(parsed_token_info.nTotalSupply, token_info.nTotalSupply);
    BOOST_CHECK(parsed_token_info.mapMetadata == token_info.mapMetadata);

    auto* mint_pred_rv = build_mint_token_predicate(token_public_key, 25);
    BOOST_REQUIRE(mint_pred_rv != nullptr);
    BOOST_REQUIRE_EQUAL(mint_pred_rv->result, BLSCT_SUCCESS);
    auto* mint_pred = static_cast<BlsctVectorPredicate*>(mint_pred_rv->value);
    BOOST_CHECK_EQUAL(get_vector_predicate_type(mint_pred, mint_pred_rv->value_size), BlsctMintTokenPredicateType);
    BOOST_CHECK_EQUAL(get_mint_token_predicate_amount(mint_pred, mint_pred_rv->value_size), 25U);

    const BlsctPubKey* mint_pred_pub_key = get_mint_token_predicate_public_key(mint_pred, mint_pred_rv->value_size);
    BOOST_REQUIRE(mint_pred_pub_key != nullptr);
    const char* token_pub_hex = serialize_public_key(reinterpret_cast<const BlsctPoint*>(token_public_key));
    const char* mint_pub_hex = serialize_public_key(reinterpret_cast<const BlsctPoint*>(mint_pred_pub_key));
    BOOST_REQUIRE(token_pub_hex != nullptr);
    BOOST_REQUIRE(mint_pub_hex != nullptr);
    BOOST_CHECK_EQUAL(std::string(token_pub_hex), std::string(mint_pub_hex));

    auto* nft_metadata = create_string_map();
    BOOST_REQUIRE(nft_metadata != nullptr);
    add_to_string_map(nft_metadata, "rarity", "legendary");

    auto* mint_nft_pred_rv = build_mint_nft_predicate(token_public_key, 7, nft_metadata);
    BOOST_REQUIRE(mint_nft_pred_rv != nullptr);
    BOOST_REQUIRE_EQUAL(mint_nft_pred_rv->result, BLSCT_SUCCESS);
    auto* mint_nft_pred = static_cast<BlsctVectorPredicate*>(mint_nft_pred_rv->value);
    BOOST_CHECK_EQUAL(get_vector_predicate_type(mint_nft_pred, mint_nft_pred_rv->value_size), BlsctMintNftPredicateType);
    BOOST_CHECK_EQUAL(get_mint_nft_predicate_nft_id(mint_nft_pred, mint_nft_pred_rv->value_size), 7U);

    void* parsed_nft_metadata = get_mint_nft_predicate_metadata(mint_nft_pred, mint_nft_pred_rv->value_size);
    BOOST_REQUIRE(parsed_nft_metadata != nullptr);
    const std::map<std::string, std::string> expected_nft_metadata{{"rarity", "legendary"}};
    BOOST_CHECK(ReadStringMap(parsed_nft_metadata) == expected_nft_metadata);
    delete_string_map(parsed_nft_metadata);

    auto* view_key_rv = gen_scalar(11);
    auto* spend_key_rv = gen_scalar(12);
    BOOST_REQUIRE(view_key_rv != nullptr);
    BOOST_REQUIRE(spend_key_rv != nullptr);
    const BlsctPubKey* spend_pub_key = scalar_to_pub_key(static_cast<const BlsctScalar*>(spend_key_rv->value));
    BOOST_REQUIRE(spend_pub_key != nullptr);
    auto* sub_addr_id = gen_sub_addr_id(0, 1);
    BOOST_REQUIRE(sub_addr_id != nullptr);
    auto* dest = derive_sub_address(static_cast<const BlsctScalar*>(view_key_rv->value), spend_pub_key, sub_addr_id);
    BOOST_REQUIRE(dest != nullptr);
    auto* blinding_key_rv = gen_scalar(99);
    BOOST_REQUIRE(blinding_key_rv != nullptr);

    auto* create_output_rv = build_unsigned_create_token_output(token_key, &token_info);
    BOOST_REQUIRE(create_output_rv != nullptr);
    BOOST_REQUIRE_EQUAL(create_output_rv->result, BLSCT_SUCCESS);
    const char* create_output_hex = serialize_unsigned_output(create_output_rv->value);
    BOOST_REQUIRE(create_output_hex != nullptr);
    {
        DataStream st{ParseHex(create_output_hex)};
        blsct::UnsignedOutput output;
        st >> output;
        auto parsed = blsct::ParsePredicate(output.out.predicate);
        BOOST_CHECK(parsed.IsCreateTokenPredicate());
        BOOST_CHECK_EQUAL(parsed.GetTokenInfo().nTotalSupply, 1000);
    }

    auto* mint_output_rv = build_unsigned_mint_token_output(dest, 25, static_cast<const BlsctScalar*>(blinding_key_rv->value), token_key, token_public_key);
    BOOST_REQUIRE(mint_output_rv != nullptr);
    BOOST_REQUIRE_EQUAL(mint_output_rv->result, BLSCT_SUCCESS);
    const char* mint_output_hex = serialize_unsigned_output(mint_output_rv->value);
    BOOST_REQUIRE(mint_output_hex != nullptr);
    {
        DataStream st{ParseHex(mint_output_hex)};
        blsct::UnsignedOutput output;
        st >> output;
        auto parsed = blsct::ParsePredicate(output.out.predicate);
        BOOST_CHECK(parsed.IsMintTokenPredicate());
        BOOST_CHECK_EQUAL(parsed.GetAmount(), 25);
    }

    // The plain builder emits a v1 (pre-activation) output; the transcript-aware
    // builder must honour the requested proof transcript so a mint output can
    // be placed in a BLSCT_PROOF_V2_MARKER transaction.
    {
        DataStream st{ParseHex(mint_output_hex)};
        blsct::UnsignedOutput output;
        st >> output;
        BOOST_CHECK(!output.transcript_v2);
    }
    for (const bool transcript_v2 : {false, true}) {
        auto* rv = build_unsigned_mint_token_output_with_transcript(dest, 25, static_cast<const BlsctScalar*>(blinding_key_rv->value), token_key, token_public_key, transcript_v2);
        BOOST_REQUIRE(rv != nullptr);
        BOOST_REQUIRE_EQUAL(rv->result, BLSCT_SUCCESS);
        const char* hex = serialize_unsigned_output(rv->value);
        BOOST_REQUIRE(hex != nullptr);
        DataStream st{ParseHex(hex)};
        blsct::UnsignedOutput output;
        st >> output;
        BOOST_CHECK_EQUAL(output.transcript_v2, transcript_v2);
        BOOST_CHECK(blsct::ParsePredicate(output.out.predicate).IsMintTokenPredicate());
        free_obj((void*)hex);
        delete_unsigned_output(rv->value);
        free(rv);
    }

    auto* mint_nft_output_rv = build_unsigned_mint_nft_output(dest, static_cast<const BlsctScalar*>(blinding_key_rv->value), token_key, token_public_key, 7, nft_metadata);
    BOOST_REQUIRE(mint_nft_output_rv != nullptr);
    BOOST_REQUIRE_EQUAL(mint_nft_output_rv->result, BLSCT_SUCCESS);
    const char* mint_nft_output_hex = serialize_unsigned_output(mint_nft_output_rv->value);
    BOOST_REQUIRE(mint_nft_output_hex != nullptr);
    {
        DataStream st{ParseHex(mint_nft_output_hex)};
        blsct::UnsignedOutput output;
        st >> output;
        auto parsed = blsct::ParsePredicate(output.out.predicate);
        BOOST_CHECK(parsed.IsMintNftPredicate());
        BOOST_CHECK_EQUAL(parsed.GetNftId(), 7U);
        BOOST_CHECK(parsed.GetNftMetaData() == expected_nft_metadata);
    }

    delete_string_map(metadata);
    delete_string_map(nft_metadata);
    delete_token_info(token_info_roundtrip_rv->value);
    free(token_info_roundtrip_rv);
    delete_token_info(parsed_token_info_rv->value);
    free(parsed_token_info_rv);
    delete_token_info(token_info_rv->value);
    free(token_info_rv);
    free_obj((void*)token_public_key);
    free_obj((void*)mint_pred_pub_key);
    free_obj((void*)token_pub_hex);
    free_obj((void*)mint_pub_hex);
    free_obj((void*)spend_pub_key);
    free_obj((void*)sub_addr_id);
    free_obj((void*)dest);
    free_obj((void*)create_output_hex);
    free_obj((void*)mint_output_hex);
    free_obj((void*)mint_nft_output_hex);
    delete_unsigned_output(create_output_rv->value);
    free(create_output_rv);
    delete_unsigned_output(mint_output_rv->value);
    free(mint_output_rv);
    delete_unsigned_output(mint_nft_output_rv->value);
    free(mint_nft_output_rv);
    free_obj(master_token_key_rv->value);
    free(master_token_key_rv);
    free_obj(token_key_rv->value);
    free(token_key_rv);
    free_obj(collection_hash_rv->value);
    free(collection_hash_rv);
    free_obj((void*)token_info_hex);
    free_obj(create_pred_rv->value);
    free(create_pred_rv);
    free_obj(mint_pred_rv->value);
    free(mint_pred_rv);
    free_obj(mint_nft_pred_rv->value);
    free(mint_nft_pred_rv);
    free_obj(view_key_rv->value);
    free(view_key_rv);
    free_obj(spend_key_rv->value);
    free(spend_key_rv);
    free_obj(blinding_key_rv->value);
    free(blinding_key_rv);
}

BOOST_AUTO_TEST_CASE(test_unsigned_transaction_sign)
{
    init();

    auto* view_key_rv = gen_scalar(21);
    auto* spend_key_rv = gen_scalar(22);
    auto* input_spending_key_rv = gen_scalar(23);
    auto* gamma_rv = gen_scalar(24);
    auto* blinding_key_rv = gen_scalar(25);
    auto* default_token_id_rv = gen_default_token_id();
    BOOST_REQUIRE(view_key_rv != nullptr);
    BOOST_REQUIRE(spend_key_rv != nullptr);
    BOOST_REQUIRE(input_spending_key_rv != nullptr);
    BOOST_REQUIRE(gamma_rv != nullptr);
    BOOST_REQUIRE(blinding_key_rv != nullptr);
    BOOST_REQUIRE(default_token_id_rv != nullptr);
    BOOST_REQUIRE_EQUAL(default_token_id_rv->result, BLSCT_SUCCESS);

    const BlsctPubKey* spend_pub_key = scalar_to_pub_key(static_cast<const BlsctScalar*>(spend_key_rv->value));
    BOOST_REQUIRE(spend_pub_key != nullptr);
    auto* sub_addr_id = gen_sub_addr_id(0, 2);
    BOOST_REQUIRE(sub_addr_id != nullptr);
    auto* dest = derive_sub_address(static_cast<const BlsctScalar*>(view_key_rv->value), spend_pub_key, sub_addr_id);
    BOOST_REQUIRE(dest != nullptr);

    auto* out_point_rv = gen_out_point("0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20");
    BOOST_REQUIRE(out_point_rv != nullptr);
    BOOST_REQUIRE_EQUAL(out_point_rv->result, BLSCT_SUCCESS);

    auto* tx_in_rv = build_tx_in(
        1000,
        static_cast<const BlsctScalar*>(gamma_rv->value),
        static_cast<const BlsctScalar*>(input_spending_key_rv->value),
        static_cast<const BlsctTokenId*>(default_token_id_rv->value),
        static_cast<const BlsctOutPoint*>(out_point_rv->value),
        false,
        false);
    BOOST_REQUIRE(tx_in_rv != nullptr);
    BOOST_REQUIRE_EQUAL(tx_in_rv->result, BLSCT_SUCCESS);

    auto* unsigned_input_rv = build_unsigned_input(static_cast<const BlsctTxIn*>(tx_in_rv->value));
    BOOST_REQUIRE(unsigned_input_rv != nullptr);
    BOOST_REQUIRE_EQUAL(unsigned_input_rv->result, BLSCT_SUCCESS);

    auto* tx_out_rv = build_tx_out(
        dest,
        500,
        "memo",
        4,
        static_cast<const BlsctTokenId*>(default_token_id_rv->value),
        TxOutputType::Normal,
        0,
        false,
        static_cast<const BlsctScalar*>(blinding_key_rv->value));
    BOOST_REQUIRE(tx_out_rv != nullptr);
    BOOST_REQUIRE_EQUAL(tx_out_rv->result, BLSCT_SUCCESS);

    auto* unsigned_output_rv = build_unsigned_output(static_cast<const BlsctTxOut*>(tx_out_rv->value));
    BOOST_REQUIRE(unsigned_output_rv != nullptr);
    BOOST_REQUIRE_EQUAL(unsigned_output_rv->result, BLSCT_SUCCESS);

    void* unsigned_tx = create_unsigned_transaction();
    BOOST_REQUIRE(unsigned_tx != nullptr);
    add_unsigned_transaction_input(unsigned_tx, unsigned_input_rv->value);
    add_unsigned_transaction_output(unsigned_tx, unsigned_output_rv->value);
    set_unsigned_transaction_fee(unsigned_tx, 125);

    BOOST_CHECK_EQUAL(get_unsigned_transaction_inputs_size(unsigned_tx), 1U);
    BOOST_CHECK_EQUAL(get_unsigned_transaction_outputs_size(unsigned_tx), 1U);
    BOOST_CHECK_EQUAL(get_unsigned_transaction_fee(unsigned_tx), 125U);

    const char* unsigned_tx_hex = serialize_unsigned_transaction(unsigned_tx);
    BOOST_REQUIRE(unsigned_tx_hex != nullptr);
    auto* unsigned_tx_roundtrip_rv = deserialize_unsigned_transaction(unsigned_tx_hex);
    BOOST_REQUIRE(unsigned_tx_roundtrip_rv != nullptr);
    BOOST_REQUIRE_EQUAL(unsigned_tx_roundtrip_rv->result, BLSCT_SUCCESS);

    BOOST_CHECK_EQUAL(get_unsigned_transaction_inputs_size(unsigned_tx_roundtrip_rv->value), 1U);
    BOOST_CHECK_EQUAL(get_unsigned_transaction_outputs_size(unsigned_tx_roundtrip_rv->value), 1U);
    BOOST_CHECK_EQUAL(get_unsigned_transaction_fee(unsigned_tx_roundtrip_rv->value), 125U);

    auto* signed_tx_rv = sign_unsigned_transaction(unsigned_tx_roundtrip_rv->value);
    BOOST_REQUIRE(signed_tx_rv != nullptr);
    BOOST_REQUIRE_EQUAL(signed_tx_rv->result, BLSCT_SUCCESS);
    const char* signed_tx_hex = static_cast<const char*>(signed_tx_rv->value);
    BOOST_REQUIRE(signed_tx_hex != nullptr);

    CMutableTransaction decoded;
    BOOST_REQUIRE(DecodeHexTx(decoded, signed_tx_hex));
    CTransaction signed_tx(decoded);
    BOOST_CHECK(signed_tx.IsBLSCT());
    BOOST_CHECK_EQUAL(signed_tx.vin.size(), 1U);
    BOOST_CHECK_EQUAL(signed_tx.vout.size(), 2U);
    BOOST_CHECK_EQUAL(signed_tx.vout.back().nValue, 125);
    auto fee_predicate = blsct::ParsePredicate(signed_tx.vout.back().predicate);
    BOOST_CHECK(fee_predicate.IsPayFeePredicate());

    // Fee output off: a fee-0 cover candidate. The flag survives a
    // serialization roundtrip, and a non-zero fee cannot be signed.
    BOOST_CHECK(get_unsigned_transaction_emit_fee_output(unsigned_tx));
    set_unsigned_transaction_emit_fee_output(unsigned_tx, false);
    BOOST_CHECK(!get_unsigned_transaction_emit_fee_output(unsigned_tx));
    auto* fee_rejected_rv = sign_unsigned_transaction(unsigned_tx);
    BOOST_REQUIRE(fee_rejected_rv != nullptr);
    BOOST_CHECK(fee_rejected_rv->result != BLSCT_SUCCESS);
    free(fee_rejected_rv);
    set_unsigned_transaction_fee(unsigned_tx, 0);
    const char* candidate_hex = serialize_unsigned_transaction(unsigned_tx);
    BOOST_REQUIRE(candidate_hex != nullptr);
    BOOST_CHECK_EQUAL(std::string(candidate_hex).substr(0, 2), "02");
    auto* candidate_rt_rv = deserialize_unsigned_transaction(candidate_hex);
    BOOST_REQUIRE(candidate_rt_rv != nullptr);
    BOOST_REQUIRE_EQUAL(candidate_rt_rv->result, BLSCT_SUCCESS);
    BOOST_CHECK(!get_unsigned_transaction_emit_fee_output(candidate_rt_rv->value));
    auto* candidate_rv = sign_unsigned_transaction(candidate_rt_rv->value);
    BOOST_REQUIRE(candidate_rv != nullptr);
    BOOST_REQUIRE_EQUAL(candidate_rv->result, BLSCT_SUCCESS);
    CMutableTransaction candidate;
    BOOST_REQUIRE(DecodeHexTx(candidate, static_cast<const char*>(candidate_rv->value)));
    BOOST_CHECK_EQUAL(candidate.vin.size(), 1U);
    BOOST_CHECK_EQUAL(candidate.vout.size(), 1U);
    BOOST_CHECK(!candidate.vout[0].scriptPubKey.IsFee());
    free_obj((void*)candidate_hex);
    delete_unsigned_transaction(candidate_rt_rv->value);
    free(candidate_rt_rv);
    free_obj(candidate_rv->value);
    free(candidate_rv);

    free_obj(view_key_rv->value);
    free(view_key_rv);
    free_obj(spend_key_rv->value);
    free(spend_key_rv);
    free_obj(input_spending_key_rv->value);
    free(input_spending_key_rv);
    free_obj(gamma_rv->value);
    free(gamma_rv);
    free_obj(blinding_key_rv->value);
    free(blinding_key_rv);
    free_obj(default_token_id_rv->value);
    free(default_token_id_rv);
    free_obj((void*)spend_pub_key);
    free_obj((void*)sub_addr_id);
    free_obj((void*)dest);
    free_obj(out_point_rv->value);
    free(out_point_rv);
    free_obj(tx_in_rv->value);
    free(tx_in_rv);
    delete_unsigned_input(unsigned_input_rv->value);
    free(unsigned_input_rv);
    free_obj(tx_out_rv->value);
    free(tx_out_rv);
    delete_unsigned_output(unsigned_output_rv->value);
    free(unsigned_output_rv);
    free_obj((void*)unsigned_tx_hex);
    delete_unsigned_transaction(unsigned_tx);
    delete_unsigned_transaction(unsigned_tx_roundtrip_rv->value);
    free(unsigned_tx_roundtrip_rv);
    free_obj(signed_tx_rv->value);
    free(signed_tx_rv);
}

BOOST_AUTO_TEST_CASE(test_unsigned_output_gamma_and_data_predicate)
{
    init();

    auto* view_key_rv = gen_scalar(31);
    auto* spend_key_rv = gen_scalar(32);
    auto* blinding_key_rv = gen_scalar(33);
    auto* input_spending_key_rv = gen_scalar(34);
    auto* input_gamma_rv = gen_scalar(35);
    auto* default_token_id_rv = gen_default_token_id();
    BOOST_REQUIRE(view_key_rv != nullptr);
    BOOST_REQUIRE(spend_key_rv != nullptr);
    BOOST_REQUIRE(blinding_key_rv != nullptr);
    BOOST_REQUIRE(input_spending_key_rv != nullptr);
    BOOST_REQUIRE(input_gamma_rv != nullptr);
    BOOST_REQUIRE(default_token_id_rv != nullptr);

    const BlsctPubKey* spend_pub_key = scalar_to_pub_key(static_cast<const BlsctScalar*>(spend_key_rv->value));
    BOOST_REQUIRE(spend_pub_key != nullptr);
    auto* sub_addr_id = gen_sub_addr_id(0, 3);
    BOOST_REQUIRE(sub_addr_id != nullptr);
    auto* dest = derive_sub_address(static_cast<const BlsctScalar*>(view_key_rv->value), spend_pub_key, sub_addr_id);
    BOOST_REQUIRE(dest != nullptr);

    auto* tx_out_rv = build_tx_out(
        dest,
        1000,
        "",
        0,
        static_cast<const BlsctTokenId*>(default_token_id_rv->value),
        TxOutputType::StakedCommitment,
        1000,
        false,
        static_cast<const BlsctScalar*>(blinding_key_rv->value));
    BOOST_REQUIRE(tx_out_rv != nullptr);
    BOOST_REQUIRE_EQUAL(tx_out_rv->result, BLSCT_SUCCESS);

    auto* unsigned_output_rv = build_unsigned_output(static_cast<const BlsctTxOut*>(tx_out_rv->value));
    BOOST_REQUIRE(unsigned_output_rv != nullptr);
    BOOST_REQUIRE_EQUAL(unsigned_output_rv->result, BLSCT_SUCCESS);

    // the gamma getter must return the output's actual gamma
    const auto* unsigned_output = static_cast<const blsct::UnsignedOutput*>(unsigned_output_rv->value);
    const BlsctScalar* gamma = get_unsigned_output_gamma(unsigned_output_rv->value);
    BOOST_REQUIRE(gamma != nullptr);
    BlsctScalar expected_gamma;
    SERIALIZE_AND_COPY(unsigned_output->gamma, expected_gamma);
    BOOST_CHECK(are_scalar_equal(gamma, &expected_gamma) == 1);
    BOOST_CHECK(get_unsigned_output_gamma(nullptr) == nullptr);

    // attach a DATA predicate before signing
    const std::string payload_hex = "4e56444701deadbeef";
    BOOST_CHECK(!set_unsigned_output_data_predicate(unsigned_output_rv->value, "not hex"));
    BOOST_CHECK(!set_unsigned_output_data_predicate(nullptr, payload_hex.c_str()));
    BOOST_REQUIRE(set_unsigned_output_data_predicate(unsigned_output_rv->value, payload_hex.c_str()));

    // sign a tx containing the output and verify the predicate survives
    auto* out_point_rv = gen_out_point("0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20");
    BOOST_REQUIRE(out_point_rv != nullptr);
    auto* tx_in_rv = build_tx_in(
        2000,
        static_cast<const BlsctScalar*>(input_gamma_rv->value),
        static_cast<const BlsctScalar*>(input_spending_key_rv->value),
        static_cast<const BlsctTokenId*>(default_token_id_rv->value),
        static_cast<const BlsctOutPoint*>(out_point_rv->value),
        false,
        false);
    BOOST_REQUIRE(tx_in_rv != nullptr);
    BOOST_REQUIRE_EQUAL(tx_in_rv->result, BLSCT_SUCCESS);
    auto* unsigned_input_rv = build_unsigned_input(static_cast<const BlsctTxIn*>(tx_in_rv->value));
    BOOST_REQUIRE(unsigned_input_rv != nullptr);
    BOOST_REQUIRE_EQUAL(unsigned_input_rv->result, BLSCT_SUCCESS);

    void* unsigned_tx = create_unsigned_transaction();
    BOOST_REQUIRE(unsigned_tx != nullptr);
    add_unsigned_transaction_input(unsigned_tx, unsigned_input_rv->value);
    add_unsigned_transaction_output(unsigned_tx, unsigned_output_rv->value);
    set_unsigned_transaction_fee(unsigned_tx, 125);

    auto* signed_tx_rv = sign_unsigned_transaction(unsigned_tx);
    BOOST_REQUIRE(signed_tx_rv != nullptr);
    BOOST_REQUIRE_EQUAL(signed_tx_rv->result, BLSCT_SUCCESS);

    CMutableTransaction decoded;
    BOOST_REQUIRE(DecodeHexTx(decoded, static_cast<const char*>(signed_tx_rv->value)));
    CTransaction signed_tx(decoded);
    BOOST_REQUIRE_EQUAL(signed_tx.vout.size(), 2U);
    auto parsed = blsct::ParsePredicate(signed_tx.vout[0].predicate);
    BOOST_CHECK(parsed.IsDataPredicate());
    BOOST_CHECK(signed_tx.vout[0].IsStakedCommitment());
    // Read it back the way a binding would: the output's serialized
    // predicate, then the DATA payload with its framing stripped.
    const auto payload = ParseHex<unsigned char>(payload_hex);
    auto* pred_rv = get_ctx_out_vector_predicate(&signed_tx.vout[0]);
    BOOST_REQUIRE(pred_rv != nullptr);
    BOOST_REQUIRE_EQUAL(pred_rv->result, BLSCT_SUCCESS);
    auto* data_rv = get_data_predicate_data(static_cast<const BlsctVectorPredicate*>(pred_rv->value), pred_rv->value_size);
    BOOST_REQUIRE(data_rv != nullptr);
    BOOST_REQUIRE_EQUAL(data_rv->result, BLSCT_SUCCESS);
    const auto* data = static_cast<const unsigned char*>(data_rv->value);
    BOOST_CHECK_EQUAL_COLLECTIONS(data, data + data_rv->value_size, payload.begin(), payload.end());
    free_obj(data_rv->value);
    free(data_rv);
    free_obj(pred_rv->value);
    free(pred_rv);

    free_obj(view_key_rv->value);
    free(view_key_rv);
    free_obj(spend_key_rv->value);
    free(spend_key_rv);
    free_obj(blinding_key_rv->value);
    free(blinding_key_rv);
    free_obj(input_spending_key_rv->value);
    free(input_spending_key_rv);
    free_obj(input_gamma_rv->value);
    free(input_gamma_rv);
    free_obj(out_point_rv->value);
    free(out_point_rv);
    free_obj(tx_in_rv->value);
    free(tx_in_rv);
    delete_unsigned_input(unsigned_input_rv->value);
    free(unsigned_input_rv);
    free_obj(default_token_id_rv->value);
    free(default_token_id_rv);
    free_obj((void*)spend_pub_key);
    free_obj((void*)sub_addr_id);
    free_obj((void*)dest);
    free_obj(tx_out_rv->value);
    free(tx_out_rv);
    free_obj((void*)gamma);
    delete_unsigned_output(unsigned_output_rv->value);
    free(unsigned_output_rv);
    delete_unsigned_transaction(unsigned_tx);
    free_obj(signed_tx_rv->value);
    free(signed_tx_rv);
}

BOOST_AUTO_TEST_CASE(test_stake_delegation_data_round_trip)
{
    init();

    const Scalar delegate_priv_key(41);
    const Point delegate_pub_key = Point::GetBasePoint() * delegate_priv_key;
    BlsctPoint delegate_key;
    SERIALIZE_AND_COPY(delegate_pub_key, delegate_key);

    const Point nonce_point = Point::GetBasePoint() * Scalar(42);
    BlsctPoint nonce;
    SERIALIZE_AND_COPY(nonce_point, nonce);
    const Point wrong_nonce_point = Point::GetBasePoint() * Scalar(43);
    BlsctPoint wrong_nonce;
    SERIALIZE_AND_COPY(wrong_nonce_point, wrong_nonce);

    const Scalar gamma_scalar(44);
    BlsctScalar gamma;
    SERIALIZE_AND_COPY(gamma_scalar, gamma);

    const CAmount value = 12345;
    const std::string reward_address = "reward-address";

    auto* data_rv = build_stake_delegation_data(value, &gamma, reward_address.c_str(), &delegate_key, &nonce);
    BOOST_REQUIRE(data_rv != nullptr);
    BOOST_REQUIRE_EQUAL(data_rv->result, BLSCT_SUCCESS);
    const auto* data = static_cast<const uint8_t*>(data_rv->value);
    const size_t data_len = data_rv->value_size;
    BOOST_CHECK(is_stake_delegation_data(data, data_len));

    // the owner recovers the delegate key and reward address with its nonce
    auto* owner_rv = recover_stake_delegation_owner_info(data, data_len, &nonce);
    const auto& owner_info = RequireSuccess<BlsctStakeDelegationOwnerInfo>(owner_rv);
    BOOST_CHECK(are_point_equal(&owner_info.delegate_key, &delegate_key) == 1);
    BOOST_CHECK_EQUAL(std::string(owner_info.reward_address), reward_address);
    delete_stake_delegation_owner_info(owner_rv->value);
    free(owner_rv);

    // a different nonce must not open the owner section
    auto* wrong_nonce_rv = recover_stake_delegation_owner_info(data, data_len, &wrong_nonce);
    BOOST_REQUIRE(wrong_nonce_rv != nullptr);
    BOOST_CHECK_EQUAL(wrong_nonce_rv->result, BLSCT_FAILURE);
    free(wrong_nonce_rv);

    // the delegate opens the same payload with its private key, which is what
    // core's staker consumes
    const std::vector<unsigned char> data_vec(data, data + data_len);
    const auto info = blsct::delegation::TryDecrypt(data_vec, delegate_priv_key);
    BOOST_REQUIRE(info.has_value());
    BOOST_CHECK_EQUAL(info->value, value);
    BOOST_CHECK(info->gamma == gamma_scalar);
    BOOST_CHECK_EQUAL(info->rewardAddress, reward_address);
    BOOST_CHECK(!blsct::delegation::TryDecrypt(data_vec, Scalar(45)).has_value());

    // bytes that are not a delegation payload are rejected
    const std::vector<uint8_t> not_delegation(data_len, 0xab);
    BOOST_CHECK(!is_stake_delegation_data(not_delegation.data(), not_delegation.size()));
    BOOST_CHECK(!is_stake_delegation_data(data, 4));
    BOOST_CHECK(!is_stake_delegation_data(nullptr, 0));
    auto* not_delegation_rv = recover_stake_delegation_owner_info(not_delegation.data(), not_delegation.size(), &nonce);
    BOOST_REQUIRE(not_delegation_rv != nullptr);
    BOOST_CHECK_EQUAL(not_delegation_rv->result, BLSCT_FAILURE);
    free(not_delegation_rv);

    // requests the payload cannot carry safely are refused
    BlsctPoint zero_point;
    SERIALIZE_AND_COPY(Point(), zero_point);
    const std::string oversized_address(70000, 'a');
    for (auto* rv : {
             build_stake_delegation_data(value, &gamma, "", &delegate_key, &nonce),
             build_stake_delegation_data(value, &gamma, oversized_address.c_str(), &delegate_key, &nonce),
             build_stake_delegation_data(value, &gamma, reward_address.c_str(), &zero_point, &nonce),
             build_stake_delegation_data(value, &gamma, reward_address.c_str(), &delegate_key, &zero_point),
             build_stake_delegation_data(value, nullptr, reward_address.c_str(), &delegate_key, &nonce),
             build_stake_delegation_data(uint64_t{1} << 63, &gamma, reward_address.c_str(), &delegate_key, &nonce),
         }) {
        BOOST_REQUIRE(rv != nullptr);
        BOOST_CHECK(rv->result != BLSCT_SUCCESS);
        free(rv);
    }

    free_obj(data_rv->value);
    free(data_rv);
}

BOOST_AUTO_TEST_CASE(test_set_unsigned_output_stake_delegation)
{
    init();

    auto* view_key_rv = gen_scalar(51);
    auto* spend_key_rv = gen_scalar(52);
    auto* blinding_key_rv = gen_scalar(53);
    auto* default_token_id_rv = gen_default_token_id();
    BOOST_REQUIRE(view_key_rv != nullptr);
    BOOST_REQUIRE(spend_key_rv != nullptr);
    BOOST_REQUIRE(blinding_key_rv != nullptr);
    BOOST_REQUIRE(default_token_id_rv != nullptr);
    const auto* view_key = static_cast<const BlsctScalar*>(view_key_rv->value);

    const BlsctPubKey* spend_pub_key = scalar_to_pub_key(static_cast<const BlsctScalar*>(spend_key_rv->value));
    BOOST_REQUIRE(spend_pub_key != nullptr);
    auto* sub_addr_id = gen_sub_addr_id(0, 4);
    BOOST_REQUIRE(sub_addr_id != nullptr);
    auto* dest = derive_sub_address(view_key, spend_pub_key, sub_addr_id);
    BOOST_REQUIRE(dest != nullptr);
    auto* other_sub_addr_id = gen_sub_addr_id(0, 5);
    BOOST_REQUIRE(other_sub_addr_id != nullptr);
    auto* other_dest = derive_sub_address(view_key, spend_pub_key, other_sub_addr_id);
    BOOST_REQUIRE(other_dest != nullptr);

    const Scalar delegate_priv_key(54);
    const Point delegate_pub_key = Point::GetBasePoint() * delegate_priv_key;
    BlsctPoint delegate_key;
    SERIALIZE_AND_COPY(delegate_pub_key, delegate_key);
    const std::string reward_address = "reward-address";

    const auto build_output = [&](TxOutputType type) {
        auto* tx_out_rv = build_tx_out(
            dest,
            1000,
            "",
            0,
            static_cast<const BlsctTokenId*>(default_token_id_rv->value),
            type,
            1000,
            false,
            static_cast<const BlsctScalar*>(blinding_key_rv->value));
        BOOST_REQUIRE(tx_out_rv != nullptr);
        BOOST_REQUIRE_EQUAL(tx_out_rv->result, BLSCT_SUCCESS);
        auto* unsigned_output_rv = build_unsigned_output(static_cast<const BlsctTxOut*>(tx_out_rv->value));
        BOOST_REQUIRE(unsigned_output_rv != nullptr);
        BOOST_REQUIRE_EQUAL(unsigned_output_rv->result, BLSCT_SUCCESS);
        void* unsigned_output = unsigned_output_rv->value;
        free_obj(tx_out_rv->value);
        free(tx_out_rv);
        free(unsigned_output_rv);
        return unsigned_output;
    };

    // a NORMAL output cannot carry a stake delegation
    void* normal_output = build_output(TxOutputType::Normal);
    BOOST_CHECK(!set_unsigned_output_stake_delegation(normal_output, dest, &delegate_key, reward_address.c_str()));
    BOOST_CHECK(static_cast<const blsct::UnsignedOutput*>(normal_output)->out.predicate.empty());
    delete_unsigned_output(normal_output);

    void* staked_output = build_output(TxOutputType::StakedCommitment);
    const auto* unsigned_output = static_cast<const blsct::UnsignedOutput*>(staked_output);

    // null arguments, an empty reward address and a destination the output
    // was not built for are refused without touching the output
    BOOST_CHECK(!set_unsigned_output_stake_delegation(nullptr, dest, &delegate_key, reward_address.c_str()));
    BOOST_CHECK(!set_unsigned_output_stake_delegation(staked_output, nullptr, &delegate_key, reward_address.c_str()));
    BOOST_CHECK(!set_unsigned_output_stake_delegation(staked_output, dest, nullptr, reward_address.c_str()));
    BOOST_CHECK(!set_unsigned_output_stake_delegation(staked_output, dest, &delegate_key, nullptr));
    BOOST_CHECK(!set_unsigned_output_stake_delegation(staked_output, dest, &delegate_key, ""));
    BOOST_CHECK(!set_unsigned_output_stake_delegation(staked_output, other_dest, &delegate_key, reward_address.c_str()));
    BOOST_CHECK(unsigned_output->out.predicate.empty());

    BOOST_REQUIRE(set_unsigned_output_stake_delegation(staked_output, dest, &delegate_key, reward_address.c_str()));

    // the output now carries a DATA predicate holding a delegation payload
    auto* pred_rv = get_ctx_out_vector_predicate(&unsigned_output->out);
    BOOST_REQUIRE(pred_rv != nullptr);
    BOOST_REQUIRE_EQUAL(pred_rv->result, BLSCT_SUCCESS);
    BOOST_CHECK_EQUAL(get_vector_predicate_type(static_cast<const BlsctVectorPredicate*>(pred_rv->value), pred_rv->value_size), BlsctDataPredicateType);
    const auto data = blsct::ParsePredicate(unsigned_output->out.predicate).GetData();
    BOOST_CHECK(is_stake_delegation_data(data.data(), data.size()));

    // the owner opens it with the nonce its wallet derives while scanning
    const BlsctPoint* blinding_pub_key = get_ctx_out_blinding_key(&unsigned_output->out);
    BOOST_REQUIRE(blinding_pub_key != nullptr);
    BlsctPoint* nonce = calc_nonce(reinterpret_cast<const BlsctPubKey*>(blinding_pub_key), view_key);
    BOOST_REQUIRE(nonce != nullptr);
    auto* owner_rv = recover_stake_delegation_owner_info(data.data(), data.size(), nonce);
    const auto& owner_info = RequireSuccess<BlsctStakeDelegationOwnerInfo>(owner_rv);
    BOOST_CHECK(are_point_equal(&owner_info.delegate_key, &delegate_key) == 1);
    BOOST_CHECK_EQUAL(std::string(owner_info.reward_address), reward_address);

    // and the delegate gets the opening of this output's commitment
    const auto info = blsct::delegation::TryDecrypt(data, delegate_priv_key);
    BOOST_REQUIRE(info.has_value());
    BOOST_CHECK_EQUAL(info->value, 1000);
    BOOST_CHECK(info->gamma == unsigned_output->gamma);
    BOOST_CHECK_EQUAL(info->rewardAddress, reward_address);

    delete_stake_delegation_owner_info(owner_rv->value);
    free(owner_rv);
    free_obj(nonce);
    free_obj((void*)blinding_pub_key);
    free_obj(pred_rv->value);
    free(pred_rv);
    delete_unsigned_output(staked_output);
    free_obj(view_key_rv->value);
    free(view_key_rv);
    free_obj(spend_key_rv->value);
    free(spend_key_rv);
    free_obj(blinding_key_rv->value);
    free(blinding_key_rv);
    free_obj(default_token_id_rv->value);
    free(default_token_id_rv);
    free_obj((void*)spend_pub_key);
    free_obj((void*)sub_addr_id);
    free_obj((void*)dest);
    free_obj((void*)other_sub_addr_id);
    free_obj((void*)other_dest);
}

BOOST_AUTO_TEST_CASE(test_ctx_out_serialize_round_trip)
{
    init();

    auto* view_key_rv = gen_scalar(61);
    auto* spend_key_rv = gen_scalar(62);
    auto* blinding_key_rv = gen_scalar(63);
    auto* input_spending_key_rv = gen_scalar(64);
    auto* input_gamma_rv = gen_scalar(65);
    auto* default_token_id_rv = gen_default_token_id();
    BOOST_REQUIRE(view_key_rv != nullptr);
    BOOST_REQUIRE(spend_key_rv != nullptr);
    BOOST_REQUIRE(blinding_key_rv != nullptr);
    BOOST_REQUIRE(input_spending_key_rv != nullptr);
    BOOST_REQUIRE(input_gamma_rv != nullptr);
    BOOST_REQUIRE(default_token_id_rv != nullptr);
    const auto* view_key = static_cast<const BlsctScalar*>(view_key_rv->value);
    const auto* token_id = static_cast<const BlsctTokenId*>(default_token_id_rv->value);

    const BlsctPubKey* spend_pub_key = scalar_to_pub_key(static_cast<const BlsctScalar*>(spend_key_rv->value));
    BOOST_REQUIRE(spend_pub_key != nullptr);
    auto* sub_addr_id = gen_sub_addr_id(0, 6);
    BOOST_REQUIRE(sub_addr_id != nullptr);
    auto* dest = derive_sub_address(view_key, spend_pub_key, sub_addr_id);
    BOOST_REQUIRE(dest != nullptr);

    const Scalar delegate_priv_key(66);
    const Point delegate_pub_key = Point::GetBasePoint() * delegate_priv_key;
    BlsctPoint delegate_key;
    SERIALIZE_AND_COPY(delegate_pub_key, delegate_key);
    const std::string reward_address = "reward-address";

    const auto build_output = [&](TxOutputType type, uint64_t amount) {
        auto* tx_out_rv = build_tx_out(
            dest,
            amount,
            "",
            0,
            token_id,
            type,
            1000,
            false,
            static_cast<const BlsctScalar*>(blinding_key_rv->value));
        BOOST_REQUIRE(tx_out_rv != nullptr);
        BOOST_REQUIRE_EQUAL(tx_out_rv->result, BLSCT_SUCCESS);
        auto* unsigned_output_rv = build_unsigned_output(static_cast<const BlsctTxOut*>(tx_out_rv->value));
        BOOST_REQUIRE(unsigned_output_rv != nullptr);
        BOOST_REQUIRE_EQUAL(unsigned_output_rv->result, BLSCT_SUCCESS);
        void* unsigned_output = unsigned_output_rv->value;
        free_obj(tx_out_rv->value);
        free(tx_out_rv);
        free(unsigned_output_rv);
        return unsigned_output;
    };

    // A staked output carrying a stake delegation (a DATA predicate), a
    // plain BLSCT output, and the fee output (a PAY_FEE predicate) that
    // signing adds.
    void* staked_output = build_output(TxOutputType::StakedCommitment, 1000);
    BOOST_REQUIRE(set_unsigned_output_stake_delegation(staked_output, dest, &delegate_key, reward_address.c_str()));
    void* normal_output = build_output(TxOutputType::Normal, 875);

    auto* out_point_rv = gen_out_point("2102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20");
    BOOST_REQUIRE(out_point_rv != nullptr);
    auto* tx_in_rv = build_tx_in(
        2000,
        static_cast<const BlsctScalar*>(input_gamma_rv->value),
        static_cast<const BlsctScalar*>(input_spending_key_rv->value),
        token_id,
        static_cast<const BlsctOutPoint*>(out_point_rv->value),
        false,
        false);
    BOOST_REQUIRE(tx_in_rv != nullptr);
    BOOST_REQUIRE_EQUAL(tx_in_rv->result, BLSCT_SUCCESS);
    auto* unsigned_input_rv = build_unsigned_input(static_cast<const BlsctTxIn*>(tx_in_rv->value));
    BOOST_REQUIRE(unsigned_input_rv != nullptr);
    BOOST_REQUIRE_EQUAL(unsigned_input_rv->result, BLSCT_SUCCESS);

    void* unsigned_tx = create_unsigned_transaction();
    BOOST_REQUIRE(unsigned_tx != nullptr);
    add_unsigned_transaction_input(unsigned_tx, unsigned_input_rv->value);
    add_unsigned_transaction_output(unsigned_tx, staked_output);
    add_unsigned_transaction_output(unsigned_tx, normal_output);
    set_unsigned_transaction_fee(unsigned_tx, 125);

    auto* signed_tx_rv = sign_unsigned_transaction(unsigned_tx);
    BOOST_REQUIRE(signed_tx_rv != nullptr);
    BOOST_REQUIRE_EQUAL(signed_tx_rv->result, BLSCT_SUCCESS);
    const std::string tx_hex(static_cast<const char*>(signed_tx_rv->value));

    auto* ctx_rv = deserialize_ctx(tx_hex.c_str());
    BOOST_REQUIRE(ctx_rv != nullptr);
    BOOST_REQUIRE_EQUAL(ctx_rv->result, BLSCT_SUCCESS);
    const void* ctx_outs = get_ctx_outs(ctx_rv->value);
    BOOST_REQUIRE_EQUAL(get_ctx_outs_size(ctx_outs), 3U);

    const auto range_proof_hex = [](const void* vp_ctx_out) {
        auto* rv = get_ctx_out_range_proof(vp_ctx_out);
        BOOST_REQUIRE(rv != nullptr);
        BOOST_REQUIRE_EQUAL(rv->result, BLSCT_SUCCESS);
        const auto* bytes = static_cast<const uint8_t*>(rv->value);
        std::string hex = HexStr(Span{bytes, rv->value_size});
        free_obj(rv->value);
        free((void*)rv);
        return hex;
    };
    const auto point_equal = [](const BlsctPoint* a, const BlsctPoint* b) {
        BOOST_REQUIRE(a != nullptr);
        BOOST_REQUIRE(b != nullptr);
        const bool equal = are_point_equal(a, b) == 1;
        free_obj((void*)a);
        free_obj((void*)b);
        return equal;
    };

    size_t delegation_outputs = 0;
    for (size_t i = 0; i < get_ctx_outs_size(ctx_outs); ++i) {
        BOOST_TEST_MESSAGE("output " << i);
        const void* org = get_ctx_out_at(ctx_outs, i);
        BOOST_REQUIRE(org != nullptr);

        const char* hex = serialize_ctx_out(org);
        BOOST_REQUIRE(hex != nullptr);
        // An output inside a transaction is encoded the same way.
        BOOST_CHECK(tx_hex.find(hex) != std::string::npos);

        auto* rt_rv = deserialize_ctx_out(hex);
        BOOST_REQUIRE(rt_rv != nullptr);
        BOOST_REQUIRE_EQUAL(rt_rv->result, BLSCT_SUCCESS);
        const void* rt = rt_rv->value;
        BOOST_REQUIRE(rt != nullptr);

        const char* rt_hex = serialize_ctx_out(rt);
        BOOST_REQUIRE(rt_hex != nullptr);
        BOOST_CHECK_EQUAL(std::string(rt_hex), std::string(hex));

        BOOST_CHECK(are_ctx_out_equal(org, rt));
        BOOST_CHECK_EQUAL(get_ctx_out_value(rt), get_ctx_out_value(org));
        const BlsctTokenId* org_token = get_ctx_out_token_id(org);
        const BlsctTokenId* rt_token = get_ctx_out_token_id(rt);
        BOOST_REQUIRE(org_token != nullptr);
        BOOST_REQUIRE(rt_token != nullptr);
        BOOST_CHECK(std::memcmp(*org_token, *rt_token, TOKEN_ID_SIZE) == 0);
        free_obj((void*)org_token);
        free_obj((void*)rt_token);
        BOOST_CHECK(point_equal(get_ctx_out_spending_key(org), get_ctx_out_spending_key(rt)));
        BOOST_CHECK(point_equal(get_ctx_out_blinding_key(org), get_ctx_out_blinding_key(rt)));
        BOOST_CHECK(point_equal(get_ctx_out_ephemeral_key(org), get_ctx_out_ephemeral_key(rt)));
        BOOST_CHECK_EQUAL(get_ctx_out_view_tag(rt), get_ctx_out_view_tag(org));
        // are_ctx_out_equal leaves the range proof out
        BOOST_CHECK_EQUAL(range_proof_hex(rt), range_proof_hex(org));

        auto* org_pred_rv = get_ctx_out_vector_predicate(org);
        auto* rt_pred_rv = get_ctx_out_vector_predicate(rt);
        BOOST_REQUIRE(org_pred_rv != nullptr);
        BOOST_REQUIRE(rt_pred_rv != nullptr);
        BOOST_REQUIRE_EQUAL(org_pred_rv->result, BLSCT_SUCCESS);
        BOOST_REQUIRE_EQUAL(rt_pred_rv->result, BLSCT_SUCCESS);
        BOOST_REQUIRE_EQUAL(rt_pred_rv->value_size, org_pred_rv->value_size);
        if (org_pred_rv->value_size > 0) {
            const auto* rt_pred = static_cast<const BlsctVectorPredicate*>(rt_pred_rv->value);
            BOOST_CHECK(are_vector_predicate_equal(
                            static_cast<const BlsctVectorPredicate*>(org_pred_rv->value), org_pred_rv->value_size,
                            rt_pred, rt_pred_rv->value_size) == 1);
        }
        if (org_pred_rv->value_size > 0 &&
            get_vector_predicate_type(static_cast<const BlsctVectorPredicate*>(org_pred_rv->value), org_pred_rv->value_size) == BlsctDataPredicateType) {
            const auto* rt_pred = static_cast<const BlsctVectorPredicate*>(rt_pred_rv->value);

            // The SDK's cold-staking path: read the delegation back from
            // the deserialized output alone, and open it as the owner.
            auto* data_rv = get_data_predicate_data(rt_pred, rt_pred_rv->value_size);
            BOOST_REQUIRE(data_rv != nullptr);
            BOOST_REQUIRE_EQUAL(data_rv->result, BLSCT_SUCCESS);
            const auto* data = static_cast<const uint8_t*>(data_rv->value);
            BOOST_REQUIRE(is_stake_delegation_data(data, data_rv->value_size));
            const BlsctPoint* blinding_pub_key = get_ctx_out_blinding_key(rt);
            BOOST_REQUIRE(blinding_pub_key != nullptr);
            BlsctPoint* nonce = calc_nonce(reinterpret_cast<const BlsctPubKey*>(blinding_pub_key), view_key);
            BOOST_REQUIRE(nonce != nullptr);
            auto* owner_rv = recover_stake_delegation_owner_info(data, data_rv->value_size, nonce);
            const auto& owner_info = RequireSuccess<BlsctStakeDelegationOwnerInfo>(owner_rv);
            BOOST_CHECK(are_point_equal(&owner_info.delegate_key, &delegate_key) == 1);
            BOOST_CHECK_EQUAL(std::string(owner_info.reward_address), reward_address);
            ++delegation_outputs;

            delete_stake_delegation_owner_info(owner_rv->value);
            free(owner_rv);
            free_obj(nonce);
            free_obj((void*)blinding_pub_key);
            free_obj(data_rv->value);
            free(data_rv);
        }
        free_obj(org_pred_rv->value);
        free_obj(rt_pred_rv->value);
        free(org_pred_rv);
        free(rt_pred_rv);

        delete_ctx_out(rt_rv->value);
        free(rt_rv);
        free_obj((void*)rt_hex);
        free_obj((void*)hex);
    }
    // the predicate branch above must actually have run
    BOOST_CHECK_EQUAL(delegation_outputs, 1U);

    // Bad hex, a truncated output, a byte past the end of one, and no
    // input at all are refused.
    const char* first_hex = serialize_ctx_out(get_ctx_out_at(ctx_outs, 0));
    BOOST_REQUIRE(first_hex != nullptr);
    const std::string valid(first_hex);
    free_obj((void*)first_hex);
    const std::vector<std::pair<std::string, BLSCT_RESULT>> bad_inputs{
        {"not hex", BLSCT_FAILURE},
        {valid.substr(1), BLSCT_FAILURE},
        {valid.substr(0, valid.size() - 2), BLSCT_DESER_FAILED},
        {valid + "00", BLSCT_DESER_FAILED},
        {"", BLSCT_DESER_FAILED},
    };
    for (const auto& [input, expected] : bad_inputs) {
        auto* rv = deserialize_ctx_out(input.c_str());
        BOOST_REQUIRE(rv != nullptr);
        BOOST_CHECK_EQUAL(rv->result, expected);
        BOOST_CHECK(rv->value == nullptr);
        free(rv);
    }
    auto* null_rv = deserialize_ctx_out(nullptr);
    BOOST_REQUIRE(null_rv != nullptr);
    BOOST_CHECK_EQUAL(null_rv->result, BLSCT_FAILURE);
    free(null_rv);
    BOOST_CHECK(serialize_ctx_out(nullptr) == nullptr);
    delete_ctx_out(nullptr);

    delete_ctx(ctx_rv->value);
    free(ctx_rv);
    free_obj(signed_tx_rv->value);
    free(signed_tx_rv);
    delete_unsigned_transaction(unsigned_tx);
    delete_unsigned_output(staked_output);
    delete_unsigned_output(normal_output);
    delete_unsigned_input(unsigned_input_rv->value);
    free(unsigned_input_rv);
    free_obj(tx_in_rv->value);
    free(tx_in_rv);
    free_obj(out_point_rv->value);
    free(out_point_rv);
    free_obj(view_key_rv->value);
    free(view_key_rv);
    free_obj(spend_key_rv->value);
    free(spend_key_rv);
    free_obj(blinding_key_rv->value);
    free(blinding_key_rv);
    free_obj(input_spending_key_rv->value);
    free(input_spending_key_rv);
    free_obj(input_gamma_rv->value);
    free(input_gamma_rv);
    free_obj(default_token_id_rv->value);
    free(default_token_id_rv);
    free_obj((void*)spend_pub_key);
    free_obj((void*)sub_addr_id);
    free_obj((void*)dest);
}

BOOST_AUTO_TEST_CASE(test_get_data_predicate_data)
{
    init();

    const auto get = [](const blsct::VectorPredicate& vch) {
        return get_data_predicate_data(reinterpret_cast<const BlsctVectorPredicate*>(vch.data()), vch.size());
    };

    // 300 bytes needs a three-byte CompactSize length prefix, so the getter
    // has to decode the framing rather than skip a fixed number of bytes.
    std::vector<unsigned char> long_payload(300);
    for (size_t i = 0; i < long_payload.size(); ++i) long_payload[i] = static_cast<unsigned char>(i);
    const std::vector<std::vector<unsigned char>> payloads{long_payload, {0x4e, 0x56, 0x44, 0x47}, {}};
    for (const auto& payload : payloads) {
        auto* rv = get(blsct::DataPredicate(payload).GetVch());
        BOOST_REQUIRE(rv != nullptr);
        BOOST_REQUIRE_EQUAL(rv->result, BLSCT_SUCCESS);
        BOOST_REQUIRE(rv->value != nullptr);
        const auto* data = static_cast<const unsigned char*>(rv->value);
        BOOST_CHECK_EQUAL_COLLECTIONS(data, data + rv->value_size, payload.begin(), payload.end());
        free_obj(rv->value);
        free(rv);
    }

    // Bytes after the payload are ignored, as core's predicate parser
    // ignores them: only the framed payload comes back.
    {
        const std::vector<unsigned char> payload{0x4e, 0x56, 0x44, 0x47};
        auto with_trailing = blsct::DataPredicate(payload).GetVch();
        with_trailing.push_back(std::byte{0xaa});
        auto* rv = get(with_trailing);
        BOOST_REQUIRE(rv != nullptr);
        BOOST_REQUIRE_EQUAL(rv->result, BLSCT_SUCCESS);
        const auto* data = static_cast<const unsigned char*>(rv->value);
        BOOST_CHECK_EQUAL_COLLECTIONS(data, data + rv->value_size, payload.begin(), payload.end());
        free_obj(rv->value);
        free(rv);
    }

    // Anything but a DATA predicate is refused.
    auto* pub_key_rv = gen_random_public_key();
    BOOST_REQUIRE(pub_key_rv != nullptr);
    auto* mint_pred_rv = build_mint_token_predicate(static_cast<const BlsctPubKey*>(pub_key_rv->value), 5);
    BOOST_REQUIRE(mint_pred_rv != nullptr);
    BOOST_REQUIRE_EQUAL(mint_pred_rv->result, BLSCT_SUCCESS);
    auto* not_data_rv = get_data_predicate_data(static_cast<const BlsctVectorPredicate*>(mint_pred_rv->value), mint_pred_rv->value_size);
    BOOST_REQUIRE(not_data_rv != nullptr);
    BOOST_CHECK_EQUAL(not_data_rv->result, BLSCT_FAILURE);
    free(not_data_rv);

    // A length prefix promising more bytes than follow, an unknown
    // operation byte, and a null pointer.
    auto truncated = blsct::DataPredicate(long_payload).GetVch();
    truncated.pop_back();
    const blsct::VectorPredicate unknown_op{std::byte{0xff}, std::byte{0x00}};
    for (auto* rv : {get(truncated), get(unknown_op), get_data_predicate_data(nullptr, 3)}) {
        BOOST_REQUIRE(rv != nullptr);
        BOOST_CHECK_EQUAL(rv->result, BLSCT_FAILURE);
        free(rv);
    }

    free_obj(mint_pred_rv->value);
    free(mint_pred_rv);
    free_obj(pub_key_rv->value);
    free(pub_key_rv);
}

BOOST_AUTO_TEST_CASE(test_are_ctx_in_equal)
{
    init();

    // create two CTxIns with different out_points
    uint256 hash_a, hash_b;
    hash_a.SetHex("1111111111111111111111111111111111111111111111111111111111111111");
    hash_b.SetHex("2222222222222222222222222222222222222222222222222222222222222222");

    CTxIn tx_in_a{COutPoint{hash_a}};
    CTxIn tx_in_b{COutPoint{hash_b}};

    // same object should be equal
    BOOST_CHECK(are_ctx_in_equal(&tx_in_a, &tx_in_a));

    // different out_points should not be equal
    BOOST_CHECK(!are_ctx_in_equal(&tx_in_a, &tx_in_b));
}

BOOST_AUTO_TEST_CASE(test_aggregate_transactions)
{
    init();

    const auto build_signed_tx = [](const uint64_t seed_base, const char* out_point_hex, const uint64_t output_amount, const uint64_t fee) {
        auto* view_key_rv = gen_scalar(seed_base + 1);
        auto* spend_key_rv = gen_scalar(seed_base + 2);
        auto* input_spending_key_rv = gen_scalar(seed_base + 3);
        auto* gamma_rv = gen_scalar(seed_base + 4);
        auto* blinding_key_rv = gen_scalar(seed_base + 5);
        auto* default_token_id_rv = gen_default_token_id();

        BOOST_REQUIRE(view_key_rv != nullptr);
        BOOST_REQUIRE(spend_key_rv != nullptr);
        BOOST_REQUIRE(input_spending_key_rv != nullptr);
        BOOST_REQUIRE(gamma_rv != nullptr);
        BOOST_REQUIRE(blinding_key_rv != nullptr);
        BOOST_REQUIRE(default_token_id_rv != nullptr);
        BOOST_REQUIRE_EQUAL(default_token_id_rv->result, BLSCT_SUCCESS);

        const BlsctPubKey* spend_pub_key = scalar_to_pub_key(static_cast<const BlsctScalar*>(spend_key_rv->value));
        BOOST_REQUIRE(spend_pub_key != nullptr);

        auto* sub_addr_id = gen_sub_addr_id(0, seed_base);
        BOOST_REQUIRE(sub_addr_id != nullptr);
        auto* dest = derive_sub_address(static_cast<const BlsctScalar*>(view_key_rv->value), spend_pub_key, sub_addr_id);
        BOOST_REQUIRE(dest != nullptr);

        auto* out_point_rv = gen_out_point(out_point_hex);
        BOOST_REQUIRE(out_point_rv != nullptr);
        BOOST_REQUIRE_EQUAL(out_point_rv->result, BLSCT_SUCCESS);

        auto* tx_in_rv = build_tx_in(
            1000,
            static_cast<const BlsctScalar*>(gamma_rv->value),
            static_cast<const BlsctScalar*>(input_spending_key_rv->value),
            static_cast<const BlsctTokenId*>(default_token_id_rv->value),
            static_cast<const BlsctOutPoint*>(out_point_rv->value),
            false,
            false);
        BOOST_REQUIRE(tx_in_rv != nullptr);
        BOOST_REQUIRE_EQUAL(tx_in_rv->result, BLSCT_SUCCESS);

        auto* unsigned_input_rv = build_unsigned_input(static_cast<const BlsctTxIn*>(tx_in_rv->value));
        BOOST_REQUIRE(unsigned_input_rv != nullptr);
        BOOST_REQUIRE_EQUAL(unsigned_input_rv->result, BLSCT_SUCCESS);

        auto* tx_out_rv = build_tx_out(
            dest,
            output_amount,
            "aggregate",
            9,
            static_cast<const BlsctTokenId*>(default_token_id_rv->value),
            TxOutputType::Normal,
            0,
            false,
            static_cast<const BlsctScalar*>(blinding_key_rv->value));
        BOOST_REQUIRE(tx_out_rv != nullptr);
        BOOST_REQUIRE_EQUAL(tx_out_rv->result, BLSCT_SUCCESS);

        auto* unsigned_output_rv = build_unsigned_output(static_cast<const BlsctTxOut*>(tx_out_rv->value));
        BOOST_REQUIRE(unsigned_output_rv != nullptr);
        BOOST_REQUIRE_EQUAL(unsigned_output_rv->result, BLSCT_SUCCESS);

        void* unsigned_tx = create_unsigned_transaction();
        BOOST_REQUIRE(unsigned_tx != nullptr);
        add_unsigned_transaction_input(unsigned_tx, unsigned_input_rv->value);
        add_unsigned_transaction_output(unsigned_tx, unsigned_output_rv->value);
        set_unsigned_transaction_fee(unsigned_tx, fee);

        auto* signed_tx_rv = sign_unsigned_transaction(unsigned_tx);
        BOOST_REQUIRE(signed_tx_rv != nullptr);
        BOOST_REQUIRE_EQUAL(signed_tx_rv->result, BLSCT_SUCCESS);
        const std::string signed_tx_hex(static_cast<const char*>(signed_tx_rv->value));

        free_obj(view_key_rv->value);
        free(view_key_rv);
        free_obj(spend_key_rv->value);
        free(spend_key_rv);
        free_obj(input_spending_key_rv->value);
        free(input_spending_key_rv);
        free_obj(gamma_rv->value);
        free(gamma_rv);
        free_obj(blinding_key_rv->value);
        free(blinding_key_rv);
        free_obj(default_token_id_rv->value);
        free(default_token_id_rv);
        free_obj((void*)spend_pub_key);
        free_obj((void*)sub_addr_id);
        free_obj((void*)dest);
        free_obj(out_point_rv->value);
        free(out_point_rv);
        free_obj(tx_in_rv->value);
        free(tx_in_rv);
        delete_unsigned_input(unsigned_input_rv->value);
        free(unsigned_input_rv);
        free_obj(tx_out_rv->value);
        free(tx_out_rv);
        delete_unsigned_output(unsigned_output_rv->value);
        free(unsigned_output_rv);
        delete_unsigned_transaction(unsigned_tx);
        free_obj(signed_tx_rv->value);
        free(signed_tx_rv);

        return signed_tx_hex;
    };

    const std::string tx1 = build_signed_tx(31, "1111111111111111111111111111111111111111111111111111111111111111", 400, 125);
    const std::string tx2 = build_signed_tx(41, "2222222222222222222222222222222222222222222222222222222222222222", 300, 200);

    void* tx_hex_vec = create_tx_hex_vec();
    BOOST_REQUIRE(tx_hex_vec != nullptr);
    add_to_tx_hex_vec(tx_hex_vec, tx1.c_str());
    add_to_tx_hex_vec(tx_hex_vec, tx2.c_str());

    auto* aggregate_rv = aggregate_transactions(tx_hex_vec);
    BOOST_REQUIRE(aggregate_rv != nullptr);
    BOOST_REQUIRE_EQUAL(aggregate_rv->result, BLSCT_SUCCESS);
    const char* aggregate_hex = static_cast<const char*>(aggregate_rv->value);
    BOOST_REQUIRE(aggregate_hex != nullptr);

    CMutableTransaction decoded;
    BOOST_REQUIRE(DecodeHexTx(decoded, aggregate_hex));
    CTransaction aggregated_tx(decoded);
    BOOST_CHECK(aggregated_tx.IsBLSCT());
    BOOST_CHECK_EQUAL(aggregated_tx.vin.size(), 2U);
    BOOST_CHECK_EQUAL(aggregated_tx.vout.size(), 3U);
    BOOST_CHECK_EQUAL(aggregated_tx.vout.back().nValue, 325);
    auto fee_predicate = blsct::ParsePredicate(aggregated_tx.vout.back().predicate);
    BOOST_CHECK(fee_predicate.IsPayFeePredicate());

    delete_tx_hex_vec(tx_hex_vec);
    free_obj(aggregate_rv->value);
    free(aggregate_rv);
}

// M-3: the default C API range-proof verifier accepts v2 only. A proof built
// under the legacy (v1) transcript must be refused, so a proof forged under the
// unsound transcript cannot verify true out of band. The explicit
// version-aware entry point still checks each proof under a stated version.
BOOST_AUTO_TEST_CASE(test_build_range_proof_verifies_under_default_verifier)
{
    init();

    // A proof built through the C API must pass the C API's own (v2-only)
    // verifier: the two are the pair every binding uses together.
    std::vector<uint64_t> amounts{123};
    auto nonce = Blst::Point::Rand();
    auto nonce_vch = nonce.GetVch();
    TokenId token_id;
    DataStream token_st{};
    token_st << token_id;
    std::vector<uint8_t> token_vch = ParseHex(HexStr(token_st));

    auto* rp_rv = build_range_proof(&amounts, reinterpret_cast<const BlsctPoint*>(nonce_vch.data()), "navio", 5, reinterpret_cast<const BlsctTokenId*>(token_vch.data()));
    BOOST_REQUIRE(rp_rv != nullptr);
    BOOST_REQUIRE_EQUAL(rp_rv->result, BLSCT_SUCCESS);

    bulletproofs_plus::RangeProof<Blst> proof;
    {
        const auto* bytes = static_cast<const uint8_t*>(rp_rv->value);
        DataStream st{std::span<const uint8_t>(bytes, rp_rv->value_size)};
        st >> proof;
    }
    std::vector<bulletproofs_plus::RangeProof<Blst>> vec{proof};

    auto* ok = verify_range_proofs(&vec);
    BOOST_REQUIRE(ok != nullptr);
    BOOST_REQUIRE_EQUAL(ok->result, BLSCT_SUCCESS);
    BOOST_CHECK(ok->value);
    auto* v2 = verify_range_proofs_with_transcript(&vec, /*transcript_v2=*/true);
    BOOST_CHECK(v2->result == BLSCT_SUCCESS && v2->value);
    auto* v1 = verify_range_proofs_with_transcript(&vec, /*transcript_v2=*/false);
    BOOST_CHECK(v1->result == BLSCT_SUCCESS && !v1->value);

    free(v1);
    free(v2);
    free(ok);
    free_obj(rp_rv->value);
    free(rp_rv);
}

// build_range_proof takes exactly msg_len message bytes, which amount recovery
// returns; a message it could not return intact is refused.
BOOST_AUTO_TEST_CASE(test_build_range_proof_msg_length)
{
    init();

    std::vector<uint64_t> amounts{123};
    auto nonce = Blst::Point::Rand();
    auto nonce_vch = nonce.GetVch();
    const auto* blsct_nonce = reinterpret_cast<const BlsctPoint*>(nonce_vch.data());
    TokenId token_id;
    DataStream token_st{};
    token_st << token_id;
    std::vector<uint8_t> token_vch = ParseHex(HexStr(token_st));
    const auto* blsct_token_id = reinterpret_cast<const BlsctTokenId*>(token_vch.data());

    const auto result_of = [&](const char* msg, size_t msg_len) {
        auto* rv = build_range_proof(&amounts, blsct_nonce, msg, msg_len, blsct_token_id);
        BOOST_REQUIRE(rv != nullptr);
        const auto result = rv->result;
        if (result == BLSCT_SUCCESS) free_obj(rv->value);
        free(rv);
        return result;
    };

    // Only msg_len bytes of an unterminated buffer are taken, and recovery
    // returns exactly them.
    const char unterminated[]{'n', 'a', 'v', 'i', 'o', 'X', 'Y', 'Z'};
    auto* rp_rv = build_range_proof(&amounts, blsct_nonce, unterminated, 5, blsct_token_id);
    BOOST_REQUIRE(rp_rv != nullptr);
    BOOST_REQUIRE_EQUAL(rp_rv->result, BLSCT_SUCCESS);
    auto* req = gen_amount_recovery_req(rp_rv->value, rp_rv->value_size, blsct_nonce, nullptr);
    BOOST_REQUIRE(req != nullptr);
    void* req_vec = create_amount_recovery_req_vec();
    add_to_amount_recovery_req_vec(req_vec, req);
    auto* amounts_rv = recover_amount(req_vec);
    BOOST_REQUIRE(amounts_rv != nullptr);
    BOOST_REQUIRE_EQUAL(amounts_rv->result, BLSCT_SUCCESS);
    BOOST_REQUIRE(get_amount_recovery_result_is_succ(amounts_rv->value, 0));
    BOOST_CHECK_EQUAL(std::string{get_amount_recovery_result_msg(amounts_rv->value, 0)}, "navio");
    delete req;
    delete_amount_recovery_req_vec(req_vec);
    free_amounts_ret_val(amounts_rv);
    free_obj(rp_rv->value);
    free(rp_rv);

    // An empty message, NULL or not, is accepted; NULL with a length is not.
    BOOST_CHECK_EQUAL(result_of(nullptr, 0), BLSCT_SUCCESS);
    BOOST_CHECK_EQUAL(result_of("", 0), BLSCT_SUCCESS);
    BOOST_CHECK_EQUAL(result_of(nullptr, 5), BLSCT_FAILURE);
    // Recovery would cut a message at an embedded NUL.
    const char with_nul[]{'n', 'a', '\0', 'i', 'o'};
    BOOST_CHECK_EQUAL(result_of(with_nul, sizeof(with_nul)), BLSCT_FAILURE);
}

// sign_message and verify_msg_sig sign and check exactly msg_len bytes, NUL
// bytes included.
BOOST_AUTO_TEST_CASE(test_sign_message_msg_length)
{
    init();

    auto* priv_key_rv = gen_scalar(42);
    BOOST_REQUIRE(priv_key_rv != nullptr);
    const auto* priv_key = static_cast<const BlsctScalar*>(priv_key_rv->value);
    const BlsctPubKey* pub_key = scalar_to_pub_key(priv_key);
    BOOST_REQUIRE(pub_key != nullptr);

    // A message with a NUL byte inside is signed whole: the signature does
    // not verify for the part before the NUL.
    const char with_nul[]{'a', 'b', '\0', 'c', 'd'};
    const BlsctSignature* sig = sign_message(priv_key, with_nul, sizeof(with_nul));
    BOOST_REQUIRE(sig != nullptr);
    BOOST_CHECK(verify_msg_sig(pub_key, with_nul, sizeof(with_nul), sig));
    BOOST_CHECK(!verify_msg_sig(pub_key, with_nul, 2, sig));
    BOOST_CHECK(!verify_msg_sig(pub_key, "ab", 2, sig));

    // Only msg_len bytes of an unterminated buffer are read.
    const char unterminated[]{'x', 'y', 'z', 'W'};
    const BlsctSignature* sig_xyz = sign_message(priv_key, unterminated, 3);
    BOOST_REQUIRE(sig_xyz != nullptr);
    BOOST_CHECK(verify_msg_sig(pub_key, "xyz", 3, sig_xyz));
    BOOST_CHECK(!verify_msg_sig(pub_key, unterminated, 4, sig_xyz));

    // NULL is an empty message only with a zero length.
    const BlsctSignature* sig_empty = sign_message(priv_key, nullptr, 0);
    BOOST_REQUIRE(sig_empty != nullptr);
    BOOST_CHECK(verify_msg_sig(pub_key, "", 0, sig_empty));
    BOOST_CHECK(sign_message(priv_key, nullptr, 3) == nullptr);
    BOOST_CHECK(!verify_msg_sig(pub_key, nullptr, 3, sig_empty));

    free_obj((void*)sig);
    free_obj((void*)sig_xyz);
    free_obj((void*)sig_empty);
    free_obj((void*)pub_key);
    free_obj(priv_key_rv->value);
    free(priv_key_rv);
}

BOOST_AUTO_TEST_CASE(test_verify_range_proofs_is_v2_only)
{
    init();

    bulletproofs_plus::RangeProofLogic<Blst> rpl;
    auto nonce = Blst::Point::Rand();
    std::vector<uint8_t> msg;
    TokenId token_id;

    Scalars vs1; vs1.Add(Blst::Scalar(static_cast<int64_t>(42)));
    auto v1_proof = rpl.Prove(vs1, nonce, msg, token_id, Blst::Scalar(0), /*transcript_v2=*/false);
    Scalars vs2; vs2.Add(Blst::Scalar(static_cast<int64_t>(42)));
    auto v2_proof = rpl.Prove(vs2, nonce, msg, token_id, Blst::Scalar(0), /*transcript_v2=*/true);

    std::vector<bulletproofs_plus::RangeProof<Blst>> v1_vec{v1_proof};
    std::vector<bulletproofs_plus::RangeProof<Blst>> v2_vec{v2_proof};

    // Default verifier: v2 accepted, v1 refused (the downgrade this closes).
    auto* r_v2 = verify_range_proofs(&v2_vec);
    BOOST_REQUIRE(r_v2->result == BLSCT_SUCCESS);
    BOOST_CHECK(r_v2->value);
    auto* r_v1 = verify_range_proofs(&v1_vec);
    BOOST_REQUIRE(r_v1->result == BLSCT_SUCCESS);
    BOOST_CHECK(!r_v1->value);

    // Explicit version-aware verifier: each proof checks true under its own
    // version, and a v1 proof checked under v2 fails.
    auto* e_v1 = verify_range_proofs_with_transcript(&v1_vec, /*transcript_v2=*/false);
    BOOST_CHECK(e_v1->result == BLSCT_SUCCESS && e_v1->value);
    auto* e_v2 = verify_range_proofs_with_transcript(&v2_vec, /*transcript_v2=*/true);
    BOOST_CHECK(e_v2->result == BLSCT_SUCCESS && e_v2->value);
    auto* e_v1_wrong = verify_range_proofs_with_transcript(&v1_vec, /*transcript_v2=*/true);
    BOOST_CHECK(!e_v1_wrong->value);
}

BOOST_AUTO_TEST_CASE(test_ffi_hardening_regressions)
{
    init();

    // deserialize_token_id: over-long hex previously heap-overflowed the
    // 40-byte BlsctTokenId buffer; must now fail cleanly.
    {
        std::string long_hex(82, '1'); // 41 bytes > TOKEN_ID_SIZE
        auto* rv = deserialize_token_id(long_hex.c_str());
        BOOST_REQUIRE(rv != nullptr);
        BOOST_CHECK_NE(rv->result, BLSCT_SUCCESS);
        free(rv);

        std::string ok_hex(80, '1'); // exactly 40 bytes
        rv = deserialize_token_id(ok_hex.c_str());
        BOOST_REQUIRE(rv != nullptr);
        BOOST_REQUIRE_EQUAL(rv->result, BLSCT_SUCCESS);
        free_obj(rv->value);
        free(rv);
    }

    // deserialize_ctx_id: invalid hex previously returned BLSCT_SUCCESS with
    // a pointer to a BlsctRetVal error object; must now fail.
    {
        auto* rv = deserialize_ctx_id("0123"); // too short
        BOOST_REQUIRE(rv != nullptr);
        BOOST_CHECK_NE(rv->result, BLSCT_SUCCESS);
        free(rv);

        rv = deserialize_ctx_id("zz"); // invalid hex
        BOOST_REQUIRE(rv != nullptr);
        BOOST_CHECK_NE(rv->result, BLSCT_SUCCESS);
        free(rv);

        std::string ok_hex(64, 'a');
        rv = deserialize_ctx_id(ok_hex.c_str());
        BOOST_REQUIRE(rv != nullptr);
        BOOST_REQUIRE_EQUAL(rv->result, BLSCT_SUCCESS);
        free_obj(rv->value);
        free(rv);
    }

    // gen_out_point: a short string previously read 64 bytes past the end of
    // the caller's buffer; must now fail cleanly.
    {
        auto* rv = gen_out_point("abcd");
        BOOST_REQUIRE(rv != nullptr);
        BOOST_CHECK_NE(rv->result, BLSCT_SUCCESS);
        free(rv);
    }

    // derive_sub_address: a zero view key previously threw across the
    // extern "C" boundary (std::terminate); must now return nullptr.
    {
        std::vector<uint8_t> zero_scalar_bytes(SCALAR_SIZE, 0);
        auto* zero_view_key = reinterpret_cast<const BlsctScalar*>(zero_scalar_bytes.data());
        auto* spend_key_rv = gen_scalar(42);
        BOOST_REQUIRE(spend_key_rv != nullptr);
        const BlsctPubKey* spend_pub_key = scalar_to_pub_key(static_cast<const BlsctScalar*>(spend_key_rv->value));
        BOOST_REQUIRE(spend_pub_key != nullptr);
        auto* sub_addr_id = gen_sub_addr_id(0, 1);
        BOOST_REQUIRE(sub_addr_id != nullptr);

        BOOST_CHECK(derive_sub_address(zero_view_key, spend_pub_key, sub_addr_id) == nullptr);

        free_obj(spend_key_rv->value);
        free(spend_key_rv);
        free_obj((void*)spend_pub_key);
        free_obj((void*)sub_addr_id);
    }

    // build_ctx: non-exact inputs previously produced change payable to a
    // zero-key (anyone-can-spend) destination. Must now fail closed...
    auto* view_key_rv = gen_scalar(21);
    auto* spend_key_rv = gen_scalar(22);
    auto* blinding_key_rv = gen_scalar(23);
    auto* input_spending_key_rv = gen_scalar(24);
    auto* input_gamma_rv = gen_scalar(25);
    auto* default_token_id_rv = gen_default_token_id();
    BOOST_REQUIRE(view_key_rv && spend_key_rv && blinding_key_rv &&
                  input_spending_key_rv && input_gamma_rv && default_token_id_rv);

    const BlsctPubKey* spend_pub_key = scalar_to_pub_key(static_cast<const BlsctScalar*>(spend_key_rv->value));
    BOOST_REQUIRE(spend_pub_key != nullptr);
    auto* sub_addr_id = gen_sub_addr_id(0, 7);
    BOOST_REQUIRE(sub_addr_id != nullptr);
    auto* dest = derive_sub_address(static_cast<const BlsctScalar*>(view_key_rv->value), spend_pub_key, sub_addr_id);
    BOOST_REQUIRE(dest != nullptr);

    auto* out_point_rv = gen_out_point("0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20");
    BOOST_REQUIRE_EQUAL(out_point_rv->result, BLSCT_SUCCESS);

    auto* tx_in_rv = build_tx_in(
        100000000,
        static_cast<const BlsctScalar*>(input_gamma_rv->value),
        static_cast<const BlsctScalar*>(input_spending_key_rv->value),
        static_cast<const BlsctTokenId*>(default_token_id_rv->value),
        static_cast<const BlsctOutPoint*>(out_point_rv->value),
        false,
        false);
    BOOST_REQUIRE_EQUAL(tx_in_rv->result, BLSCT_SUCCESS);

    auto* tx_out_rv = build_tx_out(
        dest,
        1000,
        "",
        0,
        static_cast<const BlsctTokenId*>(default_token_id_rv->value),
        TxOutputType::Normal,
        0,
        false,
        static_cast<const BlsctScalar*>(blinding_key_rv->value));
    BOOST_REQUIRE_EQUAL(tx_out_rv->result, BLSCT_SUCCESS);

    void* ins = create_tx_in_vec();
    void* outs = create_tx_out_vec();
    add_to_tx_in_vec(ins, static_cast<const BlsctTxIn*>(tx_in_rv->value));
    add_to_tx_out_vec(outs, static_cast<const BlsctTxOut*>(tx_out_rv->value));

    {
        // change (99000 - fee) needed but no change address: must fail
        auto* rv = build_ctx(ins, outs);
        BOOST_REQUIRE(rv != nullptr);
        BOOST_CHECK_NE(rv->result, BLSCT_SUCCESS);
        BOOST_CHECK(rv->ctx == nullptr); // never a garbage/uninitialised ptr
        free(rv);
    }

    {
        // ...and succeed when a change address is supplied
        auto* rv = build_ctx_with_change(ins, outs, dest);
        BOOST_REQUIRE(rv != nullptr);
        BOOST_REQUIRE_EQUAL(rv->result, BLSCT_SUCCESS);
        BOOST_REQUIRE(rv->ctx != nullptr);

        // the built ctx must serialize; its script getter must return real
        // serialized script bytes (previously it memcpy'd C++ object internals)
        const void* ctx_outs = get_ctx_outs(rv->ctx);
        BOOST_REQUIRE(ctx_outs != nullptr);
        const size_t n_outs = get_ctx_outs_size(ctx_outs);
        BOOST_REQUIRE(n_outs >= 2);
        bool saw_spk = false;
        for (size_t i = 0; i < n_outs; ++i) {
            const void* ctx_out = get_ctx_out_at(ctx_outs, i); // borrowed; do not free
            BOOST_REQUIRE(ctx_out != nullptr);
            const BlsctScript* spk = get_ctx_out_script_pub_key(ctx_out);
            if (spk == nullptr) continue; // does not fit BlsctScript; pinned below on a staked output
            saw_spk = true;
            free_obj((void*)spk);
        }
        BOOST_CHECK(saw_spk);
        delete_ctx(rv->ctx);
        free(rv);
    }

    {
        // Pin the SCRIPT_SIZE ABI ceiling on a staked-commitment output: its
        // scriptPubKey (OP_STAKED_COMMITMENT <blob> OP_DROP OP_TRUE) cannot
        // fit the fixed 28-byte BlsctScript, so the fixed-size getter must
        // return nullptr — never a truncated buffer — while the hex getter
        // returns the complete script.
        auto* staked_out_rv = build_tx_out(
            dest,
            99000,
            "",
            0,
            static_cast<const BlsctTokenId*>(default_token_id_rv->value),
            TxOutputType::StakedCommitment,
            99000,
            false,
            static_cast<const BlsctScalar*>(blinding_key_rv->value));
        BOOST_REQUIRE_EQUAL(staked_out_rv->result, BLSCT_SUCCESS);
        void* staked_outs = create_tx_out_vec();
        add_to_tx_out_vec(staked_outs, static_cast<const BlsctTxOut*>(staked_out_rv->value));

        auto* rv = build_ctx_with_change(ins, staked_outs, dest);
        BOOST_REQUIRE(rv != nullptr);
        BOOST_REQUIRE_EQUAL(rv->result, BLSCT_SUCCESS);
        BOOST_REQUIRE(rv->ctx != nullptr);

        const void* ctx_outs = get_ctx_outs(rv->ctx);
        BOOST_REQUIRE(ctx_outs != nullptr);
        const size_t n_outs = get_ctx_outs_size(ctx_outs);
        bool saw_staked = false;
        for (size_t i = 0; i < n_outs; ++i) {
            const void* ctx_out = get_ctx_out_at(ctx_outs, i); // borrowed; do not free
            BOOST_REQUIRE(ctx_out != nullptr);
            const char* hex = get_ctx_out_script_pub_key_hex(ctx_out);
            BOOST_REQUIRE(hex != nullptr);
            const size_t script_size = std::strlen(hex) / 2;
            const BlsctScript* spk = get_ctx_out_script_pub_key(ctx_out);
            if (script_size > SCRIPT_SIZE) {
                BOOST_CHECK(spk == nullptr);
                saw_staked = true;
            } else {
                BOOST_REQUIRE(spk != nullptr);
                free_obj((void*)spk);
            }
            free_obj((void*)hex);
        }
        BOOST_CHECK(saw_staked);

        delete_ctx(rv->ctx);
        free(rv);
        delete_tx_out_vec(staked_outs);
        free_obj(staked_out_rv->value);
        free(staked_out_rv);
    }

    delete_tx_in_vec(ins);
    delete_tx_out_vec(outs);
    free_obj(view_key_rv->value); free(view_key_rv);
    free_obj(spend_key_rv->value); free(spend_key_rv);
    free_obj(blinding_key_rv->value); free(blinding_key_rv);
    free_obj(input_spending_key_rv->value); free(input_spending_key_rv);
    free_obj(input_gamma_rv->value); free(input_gamma_rv);
    free_obj(default_token_id_rv->value); free(default_token_id_rv);
    free_obj((void*)spend_pub_key);
    free_obj((void*)sub_addr_id);
    free_obj((void*)dest);
    free_obj(out_point_rv->value); free(out_point_rv);
    free_obj(tx_in_rv->value); free(tx_in_rv);
    free_obj(tx_out_rv->value); free(tx_out_rv);
}

BOOST_AUTO_TEST_CASE(test_build_tx_out_memo_length)
{
    init();

    auto* view_key_rv = gen_scalar(31);
    auto* spend_key_rv = gen_scalar(32);
    auto* blinding_key_rv = gen_scalar(33);
    auto* default_token_id_rv = gen_default_token_id();
    BOOST_REQUIRE(view_key_rv != nullptr);
    BOOST_REQUIRE(spend_key_rv != nullptr);
    BOOST_REQUIRE(blinding_key_rv != nullptr);
    BOOST_REQUIRE(default_token_id_rv != nullptr);
    BOOST_REQUIRE_EQUAL(default_token_id_rv->result, BLSCT_SUCCESS);

    const BlsctPubKey* spend_pub_key = scalar_to_pub_key(static_cast<const BlsctScalar*>(spend_key_rv->value));
    BOOST_REQUIRE(spend_pub_key != nullptr);
    auto* sub_addr_id = gen_sub_addr_id(0, 1);
    BOOST_REQUIRE(sub_addr_id != nullptr);
    auto* dest = derive_sub_address(static_cast<const BlsctScalar*>(view_key_rv->value), spend_pub_key, sub_addr_id);
    BOOST_REQUIRE(dest != nullptr);

    const auto build = [&](const char* memo, size_t memo_len) {
        return build_tx_out(
            dest,
            1000,
            memo,
            memo_len,
            static_cast<const BlsctTokenId*>(default_token_id_rv->value),
            TxOutputType::Normal,
            0,
            false,
            static_cast<const BlsctScalar*>(blinding_key_rv->value));
    };
    // Builds, then returns the stored memo (or "<failed>") and frees both.
    const auto stored_memo = [&](const char* memo, size_t memo_len) -> std::string {
        auto* rv = build(memo, memo_len);
        BOOST_REQUIRE(rv != nullptr);
        if (rv->result != BLSCT_SUCCESS) {
            free(rv);
            return "<failed>";
        }
        const char* out = get_tx_out_memo(static_cast<const BlsctTxOut*>(rv->value));
        BOOST_REQUIRE(out != nullptr);
        std::string ret{out};
        free_obj((void*)out);
        free_obj(rv->value);
        free(rv);
        return ret;
    };

    // Only memo_len bytes are taken: the buffer continues past them with no
    // terminator in sight, and none of those bytes may end up in the memo.
    const std::array<char, 8> unterminated{'a', 'b', 'c', 'X', 'X', 'X', 'X', 'X'};
    BOOST_CHECK_EQUAL(stored_memo(unterminated.data(), 3), "abc");

    // Exactly MAX_MEMO_LEN bytes fits; one more is rejected with the memo code.
    const std::string at_cap(MAX_MEMO_LEN, 'm');
    BOOST_CHECK_EQUAL(stored_memo(at_cap.data(), at_cap.size()), at_cap);
    const std::string over_cap(MAX_MEMO_LEN + 1, 'm');
    {
        auto* rv = build(over_cap.data(), over_cap.size());
        BOOST_REQUIRE(rv != nullptr);
        BOOST_CHECK_EQUAL(rv->result, BLSCT_MEMO_TOO_LONG);
        free(rv);
    }

    // An empty memo may be passed as NULL; a NULL buffer with a length may not.
    BOOST_CHECK_EQUAL(stored_memo(nullptr, 0), "");
    {
        auto* rv = build(nullptr, 5);
        BOOST_REQUIRE(rv != nullptr);
        BOOST_CHECK_EQUAL(rv->result, BLSCT_FAILURE);
        free(rv);
    }

    // A NUL inside the memo would truncate it on every read, so it is
    // rejected rather than stored as a shorter memo.
    {
        const std::array<char, 5> embedded_nul{'a', 'b', '\0', 'c', 'd'};
        auto* rv = build(embedded_nul.data(), embedded_nul.size());
        BOOST_REQUIRE(rv != nullptr);
        BOOST_CHECK_EQUAL(rv->result, BLSCT_FAILURE);
        free(rv);
    }

    free_obj((void*)dest);
    free_obj((void*)sub_addr_id);
    free_obj((void*)spend_pub_key);
    free_obj(default_token_id_rv->value);
    free(default_token_id_rv);
    free_obj(blinding_key_rv->value);
    free(blinding_key_rv);
    free_obj(spend_key_rv->value);
    free(spend_key_rv);
    free_obj(view_key_rv->value);
    free(view_key_rv);
}

BOOST_AUTO_TEST_CASE(test_sub_address_rejects_identity_spending_key)
{
    // Compressed encoding of the identity (point at infinity).
    std::vector<uint8_t> identity(PUBLIC_KEY_SIZE, 0);
    identity[0] = 0xc0;
    const auto* identity_pub_key = reinterpret_cast<const BlsctPubKey*>(identity.data());

    auto* view_key_rv = gen_scalar(11);
    auto* spend_key_rv = gen_scalar(12);
    BOOST_REQUIRE(view_key_rv != nullptr);
    BOOST_REQUIRE(spend_key_rv != nullptr);
    const auto* view_key = static_cast<const BlsctScalar*>(view_key_rv->value);
    const BlsctPubKey* spend_pub_key = scalar_to_pub_key(static_cast<const BlsctScalar*>(spend_key_rv->value));
    BOOST_REQUIRE(spend_pub_key != nullptr);
    auto* sub_addr_id = gen_sub_addr_id(0, 1);
    BOOST_REQUIRE(sub_addr_id != nullptr);

    auto* sub_addr = derive_sub_address(view_key, spend_pub_key, sub_addr_id);
    auto* dpk = gen_dpk_with_keys_acct_addr(view_key, spend_pub_key, 0, 1);
    BOOST_CHECK(sub_addr != nullptr);
    BOOST_CHECK(dpk != nullptr);
    BOOST_CHECK(derive_sub_address(view_key, identity_pub_key, sub_addr_id) == nullptr);
    BOOST_CHECK(gen_dpk_with_keys_acct_addr(view_key, identity_pub_key, 0, 1) == nullptr);

    free_obj((void*)sub_addr);
    free_obj((void*)dpk);
    free_obj((void*)sub_addr_id);
    free_obj((void*)spend_pub_key);
    free_obj(spend_key_rv->value);
    free(spend_key_rv);
    free_obj(view_key_rv->value);
    free(view_key_rv);
}

BOOST_AUTO_TEST_CASE(test_encode_address_rejects_bad_keys)
{
    const std::vector<uint8_t> good = BlstG1Point::GetBasePoint().GetVch();
    const std::vector<uint8_t> identity = BlstG1Point().GetVch();
    const std::vector<uint8_t> undecodable(PUBLIC_KEY_SIZE, 0xff);
    const auto join = [](const std::vector<uint8_t>& view, const std::vector<uint8_t>& spend) {
        std::vector<uint8_t> dpk{view};
        dpk.insert(dpk.end(), spend.begin(), spend.end());
        return dpk;
    };

    // The address prefix comes from the chain, which is unset until asked for.
    set_blsct_chain(Regtest);
    for (const auto encoding : {Bech32, Bech32M}) {
        const std::vector<uint8_t> valid = join(good, good);
        auto* enc_rv = encode_address(valid.data(), encoding);
        BOOST_REQUIRE(enc_rv != nullptr);
        BOOST_REQUIRE_EQUAL(enc_rv->result, BLSCT_SUCCESS);
        auto* dec_rv = decode_address(static_cast<const char*>(enc_rv->value));
        BOOST_REQUIRE(dec_rv != nullptr);
        BOOST_REQUIRE_EQUAL(dec_rv->result, BLSCT_SUCCESS);
        BOOST_REQUIRE_EQUAL(dec_rv->value_size, valid.size());
        BOOST_CHECK_EQUAL(std::memcmp(dec_rv->value, valid.data(), valid.size()), 0);
        free_obj(dec_rv->value);
        free(dec_rv);
        free_obj(enc_rv->value);
        free(enc_rv);

        for (const auto& dpk : {join(identity, good), join(good, identity),
                                join(undecodable, good), join(good, undecodable)}) {
            auto* rv = encode_address(dpk.data(), encoding);
            BOOST_REQUIRE(rv != nullptr);
            BOOST_CHECK_EQUAL(rv->result, BLSCT_EXCEPTION);
            if (rv->result == BLSCT_SUCCESS) free_obj(rv->value);
            free(rv);
        }
    }
}

BOOST_AUTO_TEST_SUITE_END()
