// Copyright (c) 2024 The Navcoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef NAVIO_BLSCT_EXTERNAL_API_BLSCT_H
#define NAVIO_BLSCT_EXTERNAL_API_BLSCT_H

#include <blsct/arith/elements.h>
#include <blsct/arith/blst/blst.h>
#include <blsct/chain.h>
#include <blsct/double_public_key.h>
#include <blsct/private_key.h>
#include <blsct/public_key.h>
#include <blsct/range_proof/setup.h>
#include <cstdint>
#include <primitives/transaction.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <tinyformat.h>
#include <util/strencodings.h>

/* constants */
/* Curve-dependent sizes below are for BLS12-381 (blsct::CurveId 0, the only
 * supported curve). They are pinned to blsct::CurveTraits by static_asserts
 * in blsct.cpp. */
#define BLSCT_CURVE_ID 0
#define PUBLIC_KEY_SIZE 48
#define DOUBLE_PUBLIC_KEY_SIZE PUBLIC_KEY_SIZE * 2
#define SUB_ADDR_SIZE DOUBLE_PUBLIC_KEY_SIZE
#define SUB_ADDR_ID_SIZE 16
#define KEY_ID_SIZE 20
#define POINT_SIZE 48
#define SCALAR_SIZE 32
#define TOKEN_ID_SIZE 40 // uint256 + uint64_t = 32 + 8 = 40
#define UINT256_SIZE 32
#define OUT_POINT_SIZE 32
#define SIGNATURE_SIZE 96
#define SCRIPT_SIZE 28
#define MAX_MEMO_LEN 100
#define MEMO_BUF_SIZE MAX_MEMO_LEN + 1
#define CTX_ID_SIZE UINT256_SIZE
#define CTX_ID_STR_LEN CTX_ID_SIZE * 2

/* return codes */
#define BLSCT_RESULT uint8_t
#define BLSCT_SUCCESS 0
#define BLSCT_FAILURE 1
#define BLSCT_EXCEPTION 2
#define BLSCT_BAD_SIZE 10
#define BLSCT_UNKNOWN_ENCODING 11
#define BLSCT_VALUE_OUTSIDE_THE_RANGE 12
#define BLSCT_DID_NOT_RUN_TO_COMPLETION 13
#define BLSCT_IN_AMOUNT_ERROR 14
#define BLSCT_OUT_AMOUNT_ERROR 15
#define BLSCT_BAD_OUT_TYPE 16
#define BLSCT_MEMO_TOO_LONG 17
#define BLSCT_MEM_ALLOC_FAILED 18
#define BLSCT_DESER_FAILED 19

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    BLSCT_RESULT result;
    void* value;
    size_t value_size;
} BlsctRetVal;

/* Result constructors used by every entry point below. Prefixed on purpose:
 * they used to be called err()/succ(), and `err` is also a glibc function
 * (err(int eval, const char* fmt, ...) prints a message and EXITS). A shared
 * object built from this library — e.g. a Node addon — resolves its own
 * default-visibility global `err` through the dynamic linker, where libc's
 * definition comes first, so on Linux every error path terminated the host
 * process with the BLSCT_RESULT as exit code instead of returning it. */
BlsctRetVal* blsct_err(
    BLSCT_RESULT result);

#ifdef __cplusplus
} // extern "C"
#endif

#define TRY_DEFINE_POINT_FROM(src, dest)         \
    Point dest;                                      \
    if (!from_blsct_point_to_blst_point(src, dest)) { \
        return BLSCT_FAILURE;                        \
    }

#define TRY_DEFINE_SCALAR_FROM(src, dest) \
    Scalar dest;                              \
    from_blsct_scalar_to_blst_scalar(src, dest)

#define SERIALIZE_AND_COPY(src, dest)                   \
    {                                                   \
        auto src_vec = src.GetVch();                    \
        std::memcpy(dest, &src_vec[0], src_vec.size()); \
    }

#define UNSERIALIZE_FROM_BYTE_ARRAY_WITH_STREAM(src, src_size, dest) \
    {                                                                \
        Span buf(U8C(src), src_size);                                \
        DataStream st{};                                             \
        st << buf;                                                   \
        dest.Unserialize(st);                                        \
    }

#define SERIALIZE_AND_COPY_WITH_STREAM(src, dest) \
    {                                             \
        DataStream st{};                          \
        src.Serialize(st);                        \
        std::memcpy(dest, st.data(), st.size());  \
    }

#define UNSERIALIZE_AND_COPY_WITH_STREAM(src, src_size, dest) \
    {                                                         \
        DataStream st{};                                      \
        for (size_t i = 0; i < src_size; ++i) {               \
            st << src[i];                                     \
        }                                                     \
        dest.Unserialize(st);                                 \
    }

#define BLSCT_COPY(src, dest) std::memcpy(dest, src, sizeof(dest))
#define BLSCT_COPY_BYTES(src, dest, n) std::memcpy(dest, src, n)
#define MALLOC_BYTES(T, name, n) T* name = (T*) malloc(n)
#define RETURN_IF_MEM_ALLOC_FAILED(name) \
if (name == nullptr) { \
    fputs("Failed to allocate memory\n", stderr); \
    return nullptr; \
}
// NOTE: only for functions returning BlsctRetVal*. Functions returning other
// Blsct*RetVal types must construct their own error return on malloc failure.
#define RETURN_ERR_IF_MEM_ALLOC_FAILED(name) \
    if (name == nullptr) return blsct_err(BLSCT_MEM_ALLOC_FAILED);

#define U8C(name) reinterpret_cast<const uint8_t*>(name)

#define TO_VOID(name) reinterpret_cast<void*>(name)

#define UNVOID(T, name) const T* name = reinterpret_cast<const T*>(void_##name)

inline bool TryParseHexWrap(
    const std::string& hex,
    std::vector<uint8_t>& out_vec)
{
    auto maybe_vec = TryParseHex<uint8_t>(hex);
    if (!maybe_vec.has_value()) {
        return false;
    }
    out_vec = std::move(*maybe_vec);
    return true;
}

inline const char* StrToAllocCStr(const std::string& s)
{
    size_t buf_size = s.size() + 1;
    MALLOC_BYTES(char, cstr_buf, buf_size);
    RETURN_IF_MEM_ALLOC_FAILED(cstr_buf);
    std::memcpy(cstr_buf, s.c_str(), buf_size); // also copies null at the end
    return cstr_buf;
}

inline const char* SerializeToHex(
    const uint8_t* blsct_obj,
    const size_t obj_size)
{
    if (blsct_obj == nullptr) return nullptr;

    std::vector<uint8_t> vec;
    vec.reserve(obj_size);
    for (size_t i = 0; i < obj_size; ++i) {
        vec.push_back(blsct_obj[i]);
    }
    auto hex_str = HexStr(vec);
    return StrToAllocCStr(hex_str);
}

// Deserializes a fixed-size object from hex into freshly malloc'd memory.
// Returns nullptr on any failure (bad hex, wrong size, OOM). Callers MUST
// null-check: a previous version returned a BlsctRetVal* error object as
// void*, which callers then wrapped in blsct_succ(), reporting success with a
// garbage/short-lived pointer.
inline void* DeserializeFromHex(const char* hex, const size_t obj_size)
{
    std::vector<uint8_t> vec;
    if (!TryParseHexWrap(hex, vec)) {
        return nullptr;
    }

    // check if the size is correct
    if (vec.size() != obj_size) {
        return nullptr;
    }

    void* blsct_obj = malloc(obj_size);
    if (blsct_obj == nullptr) {
        fputs("Failed to allocate memory\n", stderr);
        return nullptr;
    }
    std::memcpy(blsct_obj, &vec[0], obj_size);

    return blsct_obj;
}

#ifdef __cplusplus
extern "C" {
#endif

enum BlsctChain {
    Mainnet,
    Testnet,
    Signet,
    Regtest,
};

enum TxOutputType {
    Normal,
    StakedCommitment
};

enum AddressEncoding {
    Bech32,
    Bech32M
};

enum BlsctTokenType {
    BlsctToken = 0,
    BlsctNft = 1
};

enum BlsctPredicateType {
    BlsctCreateTokenPredicateType = 0,
    BlsctMintTokenPredicateType = 1,
    BlsctMintNftPredicateType = 2,
    BlsctPayFeePredicateType = 3,
    BlsctDataPredicateType = 4,
    BlsctInvalidPredicateType = 255
};

using Point = Blst::Point;
using Scalar = Blst::Scalar;
using Scalars = Elements<Scalar>;

typedef uint8_t BlsctCTxId[CTX_ID_SIZE];
typedef uint8_t BlsctDoublePubKey[DOUBLE_PUBLIC_KEY_SIZE];
typedef uint8_t BlsctKeyId[KEY_ID_SIZE]; // serialization of CKeyID which is based on uint160
typedef uint8_t BlsctOutPoint[OUT_POINT_SIZE];
typedef uint8_t BlsctPoint[POINT_SIZE];
typedef uint8_t BlsctPubKey[PUBLIC_KEY_SIZE];
typedef uint8_t BlsctScalar[SCALAR_SIZE];
typedef uint8_t BlsctScript[SCRIPT_SIZE];
typedef uint8_t BlsctSignature[SIGNATURE_SIZE];
typedef uint8_t BlsctSubAddr[SUB_ADDR_SIZE];
typedef uint8_t BlsctSubAddrId[SUB_ADDR_ID_SIZE];
typedef uint8_t BlsctTokenId[TOKEN_ID_SIZE];
typedef uint8_t BlsctUint256[UINT256_SIZE];

typedef uint8_t BlsctCTx;
typedef uint8_t BlsctRangeProof;
typedef uint8_t BlsctVectorPredicate;

typedef struct {
    BLSCT_RESULT result;
    bool value;
} BlsctBoolRetVal;

typedef struct {
    BLSCT_RESULT result;
    void* value; // = std::vector<BlsctAmountRecoveryResult>
} BlsctAmountsRetVal;

typedef struct {
    BLSCT_RESULT result;
    void* ctx;

    size_t in_amount_err_index;  // holds the first index of the tx_in whose amount exceeds the maximum
    size_t out_amount_err_index; // holds the first index of the tx_out whose amount exceeds the maximum
} BlsctCTxRetVal;

BlsctRetVal* blsct_succ(
    void* value,
    size_t value_size);

BlsctBoolRetVal* blsct_succ_bool(
    bool value);

BlsctBoolRetVal* blsct_err_bool(
    BLSCT_RESULT result);

typedef struct {
    BlsctRangeProof* range_proof;
    size_t range_proof_size;
    BlsctPoint nonce;
    BlsctTokenId token_id;
} BlsctAmountRecoveryReq;

typedef struct {
    bool is_succ;
    char* msg;
    uint64_t amount;
    BlsctScalar gamma;
} BlsctAmountRecoveryResult;

typedef struct {
    uint64_t amount;
    BlsctScalar gamma;
    BlsctScalar spending_key;
    BlsctTokenId token_id;
    BlsctOutPoint out_point;
    bool staked_commitment;
    bool rbf;
} BlsctTxIn;

typedef struct {
    BlsctSubAddr dest;
    uint64_t amount;
    char memo_c_str[MEMO_BUF_SIZE];
    BlsctTokenId token_id;
    TxOutputType output_type;
    uint64_t min_stake;
    bool subtract_fee_from_amount;
    BlsctScalar blinding_key;
    // BLSCT proof transcript version the output's range proof is built under.
    // build_tx_out initialises this to false (v1). Set it true -- directly or via
    // set_tx_out_transcript_v2 -- for an output built for a transaction at or
    // above the network's transcript-v2 activation height. The output is then
    // built under v2, and a transaction assembled from it via the unsigned-tx
    // path carries BLSCT_PROOF_V2_MARKER automatically (any v2 output makes the
    // transaction v2), so it is accepted by consensus above the activation
    // height. A v1 output at/above the height (or v2 below it) is rejected.
    bool transcript_v2;
} BlsctTxOut;

void free_obj(void* x);
void free_amounts_ret_val(BlsctAmountsRetVal* rv); // free attrs as well
void init();

enum BlsctChain get_blsct_chain();
void set_blsct_chain(enum BlsctChain chain);

const char* serialize_raw_obj(const uint8_t* ser_obj, size_t ser_obj_size);
BlsctRetVal* deserialize_raw_obj(const char* hex);

// address
BlsctRetVal* decode_address(
    const char* blsct_enc_addr);

BlsctRetVal* encode_address(
    const void* void_blsct_dpk,
    enum AddressEncoding encoding);

// amount recovery request
BlsctAmountRecoveryReq* gen_amount_recovery_req(
    const void* vp_blsct_range_proof,
    size_t range_proof_size,
    const void* vp_blsct_nonce,
    const void* vp_blsct_token_id);
void* create_amount_recovery_req_vec();
void add_to_amount_recovery_req_vec(
    void* vp_amt_recovery_req_vec,
    void* vp_amt_recovery_req);
void delete_amount_recovery_req_vec(void* vp_amt_recovery_req_vec);

// amountry recovery and the result result

// returns a structure whose value field is
// a vector of the same size as the input vector
BlsctAmountsRetVal* recover_amount(
    void* vp_amt_recovery_req_vec);

size_t get_amount_recovery_result_size(
    void* vp_amt_recovery_res_vec);
bool get_amount_recovery_result_is_succ(
    void* vp_amt_recovery_req_vec,
    size_t idx);
uint64_t get_amount_recovery_result_amount(
    void* vp_amt_recovery_req_vec,
    size_t idx);
const char* get_amount_recovery_result_msg(
    void* vp_amt_recovery_req_vec,
    size_t idx);
const BlsctScalar* get_amount_recovery_result_gamma(
    void* vp_amt_recovery_req_vec,
    size_t idx);

// ctx
void* create_tx_in_vec();
void add_to_tx_in_vec(void* vp_tx_in_vec, const BlsctTxIn* tx_in);
void delete_tx_in_vec(void* vp_tx_in_vec);

void* create_tx_out_vec();
void add_to_tx_out_vec(void* vp_tx_out_vec, const BlsctTxOut* tx_out);
void delete_tx_out_vec(void* vp_tx_out_vec);

// returns a serialized CMutableTransaction
BlsctCTxRetVal* build_ctx(
    const void* void_tx_ins,
    const void* void_tx_outs);

/* Like build_ctx, but pays the change output (if any is needed) to
 * `change_addr`. build_ctx has no change destination; it builds successfully
 * only when the inputs exactly cover the outputs plus fee, and fails
 * (BLSCT_FAILURE) whenever a change output would be required. Callers that
 * cannot pre-compute exact inputs MUST use build_ctx_with_change with a
 * self-owned change address instead. */
BlsctCTxRetVal* build_ctx_with_change(
    const void* void_tx_ins,
    const void* void_tx_outs,
    const BlsctSubAddr* change_addr);
// using void* instead of const void* to avoid const_cast
const char* get_ctx_id(void* vp_ctx);
const void* get_ctx_ins(void* vp_ctx);
const void* get_ctx_outs(void* vp_ctx);
void delete_ctx(void* vp_ctx);

const char* serialize_ctx(void* vp_ctx);
BlsctRetVal* deserialize_ctx(const char* hex);

// ctx id
const char* serialize_ctx_id(const BlsctCTxId* blsct_ctx_id);
BlsctRetVal* deserialize_ctx_id(const char* hex);

// signed transaction aggregation
void* create_tx_hex_vec();
void add_to_tx_hex_vec(void* vp_tx_hex_vec, const char* tx_hex);
void delete_tx_hex_vec(void* vp_tx_hex_vec);
BlsctRetVal* aggregate_transactions(const void* vp_tx_hex_vec);

// ctx_ins
bool are_ctx_ins_equal(const void* vp_a, const void* vp_b);
size_t get_ctx_ins_size(const void* blsct_ctx_ins);
const void* get_ctx_in_at(const void* vp_ctx_ins, size_t i);

// ctx in
//
// Script getters come in two forms. The BlsctScript form is a fixed-size ABI
// buffer of SCRIPT_SIZE bytes, zero-padded on the right; it returns nullptr
// when the data does not fit (as well as on bad input or OOM). The *_hex form
// has no size limit: it returns the complete data as a malloc'd hex string
// (free with free_obj), and is the way to read anything larger than
// SCRIPT_SIZE — e.g. a staked-commitment scriptPubKey — or to learn the size
// the fixed buffer would have needed.
//
// get_ctx_in_script_witness{,_hex} do NOT return flat script bytes: the
// witness stack has no flat in-memory layout, so both return its wire
// serialization (CompactSize-prefixed stack elements). Any non-empty stack
// exceeds SCRIPT_SIZE serialized, making the fixed-size form return nullptr;
// use the hex form for real witness data.
bool are_ctx_in_equal(const void* vp_a, const void* vp_b);
const BlsctCTxId* get_ctx_in_prev_out_hash(const void* vp_ctx_in);
const BlsctScript* get_ctx_in_script_sig(const void* vp_ctx_in);
const char* get_ctx_in_script_sig_hex(const void* vp_ctx_in);
uint32_t get_ctx_in_sequence(const void* vp_ctx_in);
const BlsctScript* get_ctx_in_script_witness(const void* vp_ctx_in);
const char* get_ctx_in_script_witness_hex(const void* vp_ctx_in);

// ctx_outs
bool are_ctx_outs_equal(const void* vp_a, const void* vp_b);
size_t get_ctx_outs_size(const void* vp_ctx_outs);
const void* get_ctx_out_at(const void* vp_ctx_outs, size_t i);

// ctx out
/* Parses one serialized CTxOut, in the same encoding it has inside a
 * serialized transaction (no transaction serialization params apply to an
 * output). On success the value is a heap CTxOut accepted by every
 * get_ctx_out_* getter, owned by the caller and freed with delete_ctx_out;
 * value_size is 0, as for deserialize_ctx. Fails with BLSCT_FAILURE on a null
 * or non-hex input, and with BLSCT_DESER_FAILED when the bytes do not parse
 * as an output or bytes are left over after one. */
BlsctRetVal* deserialize_ctx_out(const char* hex);
/* Frees a CTxOut returned by deserialize_ctx_out. Null is a no-op. Never pass
 * a pointer from get_ctx_out_at: that one points into its ctx's output
 * vector and is freed with the ctx (delete_ctx). */
void delete_ctx_out(void* vp_ctx_out);
/* Serializes one CTxOut to malloc'd hex (free with free_obj), in the encoding
 * deserialize_ctx_out reads. Accepts any CTxOut pointer, including one from
 * get_ctx_out_at. Returns nullptr on null input or OOM. */
const char* serialize_ctx_out(const void* vp_ctx_out);
bool are_ctx_out_equal(const void* vp_a, const void* vp_b);
uint64_t get_ctx_out_value(const void* vp_ctx_out);
const BlsctScript* get_ctx_out_script_pub_key(const void* vp_ctx_out);
const char* get_ctx_out_script_pub_key_hex(const void* vp_ctx_out);
const BlsctTokenId* get_ctx_out_token_id(const void* vp_ctx_out);
BlsctRetVal* get_ctx_out_vector_predicate(const void* vp_ctx_out);

// ctx out blsct data
const BlsctPoint* get_ctx_out_spending_key(const void* vp_ctx_out);
const BlsctPoint* get_ctx_out_ephemeral_key(const void* vp_jctx_out);
const BlsctPoint* get_ctx_out_blinding_key(const void* vp_ctx_out);
const BlsctRetVal* get_ctx_out_range_proof(const void* vp_ctx_out);
uint16_t get_ctx_out_view_tag(const void* vp_ctx_out);

// double public key
BlsctRetVal* gen_double_pub_key(
    const BlsctPubKey* blsct_pk1,
    const BlsctPubKey* blsct_pk2);

BlsctDoublePubKey* gen_dpk_with_keys_acct_addr(
    const BlsctScalar* blsct_view_key,
    const BlsctPubKey* blsct_spending_pub_key,
    int64_t account,
    uint64_t address);


BlsctRetVal* dpk_to_sub_addr(
    const BlsctDoublePubKey* blsct_dpk);

const char* serialize_dpk(const BlsctDoublePubKey* blsct_dpk);
BlsctRetVal* deserialize_dpk(const char* hex);

// key id (=Hash ID)
BlsctKeyId* calc_key_id(
    const BlsctPubKey* blsct_blinding_pub_key,
    const BlsctPubKey* blsct_spending_pub_key,
    const BlsctScalar* blsct_view_key);

const char* serialize_key_id(const BlsctKeyId* blsct_key_id);
BlsctRetVal* deserialize_key_id(const char* hex);

// out point
// txid is 32 bytes and represented as 64-char hex str
BlsctRetVal* gen_out_point(
    const char* ctx_id_c_str);
const char* serialize_out_point(const BlsctOutPoint* blsct_out_point);
BlsctRetVal* deserialize_out_point(const char* hex);

// point
int are_point_equal(const BlsctPoint* a, const BlsctPoint* b);
BlsctRetVal* gen_base_point();
BlsctRetVal* gen_random_point();
BlsctPoint* scalar_muliply_point(
    const BlsctPoint* blsct_point,
    const BlsctScalar* blsct_scalar
);
const char* point_to_str(const BlsctPoint* blsct_point);
BlsctPoint* point_from_scalar(const BlsctScalar* blsct_scalar);
bool is_valid_point(const BlsctPoint* blsct_point);

const char* serialize_point(const BlsctPoint* blsct_point);
BlsctRetVal* deserialize_point(const char* hex);

// public key
BlsctRetVal* gen_random_public_key();
BlsctPoint* get_public_key_point(const BlsctPubKey* blsct_pub_key);
BlsctPubKey* point_to_public_key(const BlsctPoint* blsct_point);
const char* serialize_public_key(const BlsctPoint* blsct_point);
BlsctRetVal* deserialize_public_key(const char* hex);

// range proof
// blsct_msg is msg_len bytes and needs no NUL terminator. It may be NULL only
// when msg_len is 0, and must not contain a NUL byte, since amount recovery
// returns it as a C string; either violation returns BLSCT_FAILURE.
BlsctRetVal* build_range_proof(
    const void* vp_uint64_vec,
    const BlsctPoint* blsct_nonce,
    const char* blsct_msg,
    size_t msg_len,
    const BlsctTokenId* blsct_token_id);

// Verify range proofs under the v2 transcript ONLY. This has no version context,
// so it refuses v1 rather than guessing: accepting whichever transcript verifies
// would let a proof forged under the unsound v1 transcript pass. To check a v1
// proof deliberately, use verify_range_proofs_with_transcript(..., false).
BlsctBoolRetVal* verify_range_proofs(
    const void* vp_range_proofs);

BlsctPoint* get_range_proof_A(const BlsctRangeProof* blsct_range_proof, size_t range_proof_size);
BlsctPoint* get_range_proof_A_wip(const BlsctRangeProof* blsct_range_proof, size_t range_proof_size);
BlsctPoint* get_range_proof_B(const BlsctRangeProof* blsct_range_proof, size_t range_proof_size);

BlsctScalar* get_range_proof_r_prime(const BlsctRangeProof* blsct_range_proof, size_t range_proof_size);
BlsctScalar* get_range_proof_s_prime(const BlsctRangeProof* blsct_range_proof, size_t range_proof_size);
BlsctScalar* get_range_proof_delta_prime(const BlsctRangeProof* blsct_range_proof, size_t range_proof_size);
BlsctScalar* get_range_proof_alpha_hat(const BlsctRangeProof* blsct_range_proof, size_t range_proof_size);
BlsctScalar* get_range_proof_tau_x(const BlsctRangeProof* blsct_range_proof, size_t range_proof_size);

void* create_range_proof_vec();
void add_to_range_proof_vec(
    void* vp_range_proofs,
    const BlsctRangeProof* blsct_range_proof,
    size_t blsct_range_proof_size);
void delete_range_proof_vec(const void* vp_range_proofs);

const char* serialize_range_proof(
    const BlsctRangeProof* blsct_range_proof,
    size_t obj_size);
BlsctRetVal* deserialize_range_proof(
    const char* hex,
    size_t obj_size);

// scalar
int are_scalar_equal(const BlsctScalar* a, const BlsctScalar* b);
BlsctRetVal* gen_random_scalar();
BlsctRetVal* gen_scalar(uint64_t n);
uint64_t scalar_to_uint64(const BlsctScalar* blsct_scalar);

const char* scalar_to_str(const BlsctScalar* blsct_scalar);
BlsctPubKey* scalar_to_pub_key(const BlsctScalar* blsct_scalar);

const char* serialize_scalar(const BlsctScalar* blsct_scalar);
BlsctRetVal* deserialize_scalar(const char* hex);

// script
const char* serialize_script(const BlsctScript* blsct_script);
BlsctRetVal* deserialize_script(const char* hex);

// signature
// The message is msg_len bytes, any values including NUL, with no terminator
// needed. It may be NULL only when msg_len is 0; otherwise sign_message
// returns NULL and verify_msg_sig returns false.
const BlsctSignature* sign_message(
    const BlsctScalar* blsct_priv_key,
    const char* blsct_msg,
    size_t msg_len);

bool verify_msg_sig(
    const BlsctPubKey* blsct_pub_key,
    const char* blsct_msg,
    size_t msg_len,
    const BlsctSignature* blsct_signature);

const char* serialize_signature(const BlsctSignature* blsct_signature);
BlsctRetVal* deserialize_signature(const char* hex);

// sub addr
BlsctSubAddr* derive_sub_address(
    const BlsctScalar* blsct_view_key,
    const BlsctPubKey* blsct_spending_pub_key,
    const BlsctSubAddrId* blsct_sub_addr_id);

BlsctDoublePubKey* sub_addr_to_dpk(
    const BlsctSubAddr* blsct_sub_addr
);

const char* serialize_sub_addr(const BlsctSignature* blsct_sub_addr);
BlsctRetVal* deserialize_sub_addr(const char* hex);

// sub addr id
BlsctSubAddrId* gen_sub_addr_id(
    int64_t account,
    uint64_t address);

int64_t get_sub_addr_id_account(
    const BlsctSubAddrId* blsct_sub_addr_id);

uint64_t get_sub_addr_id_address(
    const BlsctSubAddrId* blsct_sub_addr_id);

const char* serialize_sub_addr_id(const BlsctSubAddrId* blsct_sub_addr_id);
BlsctRetVal* deserialize_sub_addr_id(const char* hex);

// token id
BlsctRetVal* gen_token_id_with_token_and_subid(
    uint64_t token,
    uint64_t subid);

BlsctRetVal* gen_token_id(
    uint64_t token);

BlsctRetVal* gen_default_token_id();
uint64_t get_token_id_token(const BlsctTokenId* blsct_token_id);
uint64_t get_token_id_subid(const BlsctTokenId* blsct_token_id);
const char* serialize_token_id(const BlsctTokenId* blsct_token_id);
BlsctRetVal* deserialize_token_id(const char* hex);

// generic string map helpers
void* create_string_map();
void add_to_string_map(void* vp_string_map, const char* key, const char* value);
void delete_string_map(const void* vp_string_map);
size_t get_string_map_size(const void* vp_string_map);
const char* get_string_map_key_at(const void* vp_string_map, size_t idx);
const char* get_string_map_value_at(const void* vp_string_map, size_t idx);

// token info helpers
BlsctRetVal* build_token_info(
    enum BlsctTokenType type,
    const BlsctPubKey* blsct_public_key,
    const void* vp_metadata,
    uint64_t total_supply);
void delete_token_info(void* vp_token_info);
const char* serialize_token_info(const void* vp_token_info);
BlsctRetVal* deserialize_token_info(const char* hex);
enum BlsctTokenType get_token_info_type(const void* vp_token_info);
const BlsctPubKey* get_token_info_public_key(const void* vp_token_info);
uint64_t get_token_info_total_supply(const void* vp_token_info);
void* get_token_info_metadata(const void* vp_token_info);

// collection token hash and token key derivation
BlsctRetVal* calc_collection_token_hash(
    const void* vp_metadata,
    uint64_t total_supply);
BlsctRetVal* derive_collection_token_key(
    const BlsctScalar* blsct_master_token_key,
    const BlsctUint256* blsct_collection_token_hash);
const BlsctPubKey* derive_collection_token_public_key(
    const BlsctScalar* blsct_master_token_key,
    const BlsctUint256* blsct_collection_token_hash);

// tx in
BlsctRetVal* build_tx_in(
    uint64_t amount,
    const BlsctScalar* gamma,
    const BlsctScalar* spending_key,
    const BlsctTokenId* token_id,
    const BlsctOutPoint* out_point,
    bool staked_commitment,
    bool rbf);

uint64_t get_tx_in_amount(const BlsctTxIn* tx_in);
const BlsctScalar* get_tx_in_gamma(const BlsctTxIn* tx_in);
const BlsctScalar* get_tx_in_spending_key(const BlsctTxIn* tx_in);
const BlsctTokenId* get_tx_in_token_id(const BlsctTxIn* tx_in);
const BlsctOutPoint* get_tx_in_out_point(const BlsctTxIn* tx_in);
bool get_tx_in_staked_commitment(const BlsctTxIn* tx_in);
bool get_tx_in_rbf(const BlsctTxIn* tx_in);

// tx out
// `memo` points at `memo_len` bytes; no NUL terminator is required and the
// buffer is never read past `memo_len`. `memo` may be NULL when `memo_len` is 0.
// Fails with BLSCT_MEMO_TOO_LONG when `memo_len` exceeds MAX_MEMO_LEN, and with
// BLSCT_FAILURE when `memo` is NULL with a non-zero length or the memo contains
// a NUL byte (memos are stored and returned as C strings).
BlsctRetVal* build_tx_out(
    const BlsctSubAddr* blsct_dest,
    uint64_t amount,
    const char* memo,
    size_t memo_len,
    const BlsctTokenId* blsct_token_id,
    TxOutputType output_type,
    uint64_t min_stake,
    bool subtract_fee_from_amount,
    const BlsctScalar* blsct_blinding_key
);

const BlsctSubAddr* get_tx_out_destination(const BlsctTxOut* tx_out);
uint64_t get_tx_out_amount(const BlsctTxOut* tx_out);
const char* get_tx_out_memo(const BlsctTxOut* tx_out);
const BlsctTokenId* get_tx_out_token_id(const BlsctTxOut* tx_out);
TxOutputType get_tx_out_output_type(const BlsctTxOut* tx_out);
uint64_t get_tx_out_min_stake(const BlsctTxOut* tx_out);
bool get_tx_out_subtract_fee_from_amount(const BlsctTxOut* tx_out);
const BlsctScalar* get_tx_out_blinding_key(const BlsctTxOut* tx_out);
// Request the v2 transcript for this output's range proof. Set true when
// building an output for a transaction at or above the network's transcript-v2
// activation height; the assembled transaction then carries BLSCT_PROOF_V2_MARKER
// automatically (any v2 output makes the transaction v2).
void set_tx_out_transcript_v2(BlsctTxOut* tx_out, const bool transcript_v2);
bool get_tx_out_transcript_v2(const BlsctTxOut* tx_out);

// Verify range proofs under an explicit transcript version, for callers that
// already know it (e.g. from the containing transaction's BLSCT_PROOF_V2_MARKER).
// verify_range_proofs above has no version context and tries v1 then v2; this
// avoids that guess and is deterministic.
BlsctBoolRetVal* verify_range_proofs_with_transcript(
    const void* vp_range_proofs,
    const bool transcript_v2);

// vector predicate
int are_vector_predicate_equal(
    const BlsctVectorPredicate* a,
    size_t a_size,
    const BlsctVectorPredicate* b,
    size_t b_size);
const char* serialize_vector_predicate(
    const BlsctVectorPredicate* blsct_vector_predicate,
    size_t obj_size);
BlsctRetVal* deserialize_vector_predicate(
    const char* hex);
enum BlsctPredicateType get_vector_predicate_type(
    const BlsctVectorPredicate* blsct_vector_predicate,
    size_t obj_size);
BlsctRetVal* build_create_token_predicate(
    const void* vp_token_info);
BlsctRetVal* build_mint_token_predicate(
    const BlsctPubKey* blsct_token_public_key,
    uint64_t amount);
BlsctRetVal* build_mint_nft_predicate(
    const BlsctPubKey* blsct_token_public_key,
    uint64_t nft_id,
    const void* vp_metadata);
BlsctRetVal* get_create_token_predicate_token_info(
    const BlsctVectorPredicate* blsct_vector_predicate,
    size_t obj_size);
const BlsctPubKey* get_mint_token_predicate_public_key(
    const BlsctVectorPredicate* blsct_vector_predicate,
    size_t obj_size);
uint64_t get_mint_token_predicate_amount(
    const BlsctVectorPredicate* blsct_vector_predicate,
    size_t obj_size);
const BlsctPubKey* get_mint_nft_predicate_public_key(
    const BlsctVectorPredicate* blsct_vector_predicate,
    size_t obj_size);
uint64_t get_mint_nft_predicate_nft_id(
    const BlsctVectorPredicate* blsct_vector_predicate,
    size_t obj_size);
void* get_mint_nft_predicate_metadata(
    const BlsctVectorPredicate* blsct_vector_predicate,
    size_t obj_size);
/* Returns the payload of a DATA predicate (value_size = its length), without
 * the operation byte and length prefix that frame it in the serialized
 * predicate, e.g. as returned by get_ctx_out_vector_predicate. Fails
 * (BLSCT_FAILURE) when the bytes do not start with a well-formed DATA
 * predicate, e.g. a null pointer, another predicate operation, a payload
 * shorter than its length prefix, or a length prefix that is non-canonical or
 * larger than the serializer's MAX_SIZE, or when allocating the result fails.
 * Bytes after the payload are ignored, as core's predicate parser ignores
 * them. Free the returned value with free_obj. */
BlsctRetVal* get_data_predicate_data(
    const BlsctVectorPredicate* blsct_vector_predicate,
    size_t obj_size);

// unsigned input/output/transaction helpers
BlsctRetVal* build_unsigned_input(const BlsctTxIn* tx_in);
void delete_unsigned_input(void* vp_unsigned_input);
const char* serialize_unsigned_input(const void* vp_unsigned_input);
BlsctRetVal* deserialize_unsigned_input(const char* hex);

BlsctRetVal* build_unsigned_output(const BlsctTxOut* tx_out);
BlsctRetVal* build_unsigned_create_token_output(
    const BlsctScalar* blsct_token_key,
    const void* vp_token_info);
BlsctRetVal* build_unsigned_mint_token_output(
    const BlsctSubAddr* blsct_dest,
    uint64_t amount,
    const BlsctScalar* blsct_blinding_key,
    const BlsctScalar* blsct_token_key,
    const BlsctPubKey* blsct_token_public_key);
/* Same as build_unsigned_mint_token_output, but builds the output's range
 * proof under the requested BLSCT proof transcript. Pass transcript_v2=true
 * for a transaction at or above the network's transcript-v2 activation height
 * (see BlsctTxOut::transcript_v2); the transaction assembled from it then
 * carries BLSCT_PROOF_V2_MARKER. A fungible mint output carries a range proof
 * (its amount is committed, not transparent), so a v1 mint output in a v2
 * transaction -- or any v1 output at/above the activation height -- is
 * rejected by consensus with failed-rangeproof-check. */
BlsctRetVal* build_unsigned_mint_token_output_with_transcript(
    const BlsctSubAddr* blsct_dest,
    uint64_t amount,
    const BlsctScalar* blsct_blinding_key,
    const BlsctScalar* blsct_token_key,
    const BlsctPubKey* blsct_token_public_key,
    const bool transcript_v2);
BlsctRetVal* build_unsigned_mint_nft_output(
    const BlsctSubAddr* blsct_dest,
    const BlsctScalar* blsct_blinding_key,
    const BlsctScalar* blsct_token_key,
    const BlsctPubKey* blsct_token_public_key,
    uint64_t nft_id,
    const void* vp_metadata);
void delete_unsigned_output(void* vp_unsigned_output);
const char* serialize_unsigned_output(const void* vp_unsigned_output);
BlsctRetVal* deserialize_unsigned_output(const char* hex);

/* Returns the gamma (blinding factor of the Pedersen commitment) of a built
 * unsigned output as a serialized scalar. Needed e.g. to construct a stake
 * delegation payload, which carries the commitment opening (value, gamma). */
const BlsctScalar* get_unsigned_output_gamma(const void* vp_unsigned_output);

/* Sets a DATA predicate carrying `data_hex` on a built unsigned output.
 * Must be called before the transaction is signed: the predicate is part of
 * the output hash covered by the output's ownership signature. Returns false
 * on invalid input. */
bool set_unsigned_output_data_predicate(void* vp_unsigned_output, const char* data_hex);

/* Delegates a built staked output to `blsct_delegate_key`: attaches the
 * encrypted stake-delegation payload as the output's DATA predicate, exactly
 * as core's wallet does for delegatestake. The commitment opening (value,
 * gamma) and the owner-section nonce are taken from the output itself, so
 * `blsct_dest` must be the destination the output was built for; it is
 * checked against the output's keys. Must be called before the transaction is
 * signed: the predicate is part of the output hash covered by the output's
 * ownership signature. Returns false, leaving the output untouched, on null
 * or invalid input, an empty reward address, a destination that does not
 * match, or an output that is not a STAKED_COMMITMENT of the default token. */
bool set_unsigned_output_stake_delegation(
    void* vp_unsigned_output,
    const BlsctSubAddr* blsct_dest,
    const BlsctPoint* blsct_delegate_key,
    const char* reward_address);

void* create_unsigned_transaction();
void add_unsigned_transaction_input(void* vp_unsigned_transaction, const void* vp_unsigned_input);
void add_unsigned_transaction_output(void* vp_unsigned_transaction, const void* vp_unsigned_output);
void set_unsigned_transaction_fee(void* vp_unsigned_transaction, uint64_t fee);
uint64_t get_unsigned_transaction_fee(const void* vp_unsigned_transaction);
/* Whether sign_unsigned_transaction appends the OP_RETURN fee output (and its
 * fee signature). Default true. Set false to build a fee-0 aggregation cover
 * candidate: a value-balanced self-spend with no fee output, which another
 * wallet merges into an aggregate that carries only its own fee output. With
 * the fee output off the fee must be 0 (signing fails otherwise). An unsigned
 * transaction with the fee output off serializes in format version 2; the
 * default keeps version 1. */
void set_unsigned_transaction_emit_fee_output(void* vp_unsigned_transaction, bool emit_fee_output);
bool get_unsigned_transaction_emit_fee_output(const void* vp_unsigned_transaction);
size_t get_unsigned_transaction_inputs_size(const void* vp_unsigned_transaction);
size_t get_unsigned_transaction_outputs_size(const void* vp_unsigned_transaction);
void delete_unsigned_transaction(void* vp_unsigned_transaction);
const char* serialize_unsigned_transaction(const void* vp_unsigned_transaction);
BlsctRetVal* deserialize_unsigned_transaction(const char* hex);
BlsctRetVal* sign_unsigned_transaction(const void* vp_unsigned_transaction);

// key derivation functions

// seed (scalar)
//  +---> child key (scalar)
//         +--------> blinding key (scalar)
//         +--------> token key (scalar)
//         +--------> tx key (scalar)
//                     +----> view key (scalar)
//                     +----> spending key (scalar)

// from seed
BlsctScalar* from_seed_to_child_key(
    const BlsctScalar* blsct_seed);

// from child_key
BlsctScalar* from_child_key_to_blinding_key(
    const BlsctScalar* blsct_child_key);

BlsctScalar* from_child_key_to_token_key(
    const BlsctScalar* blsct_child_key);

BlsctScalar* from_child_key_to_tx_key(
    const BlsctScalar* blsct_child_key);

// from tx key
BlsctScalar* from_tx_key_to_view_key(
    const BlsctScalar* blsct_tx_key);

BlsctScalar* from_tx_key_to_spending_key(
    const BlsctScalar* blsct_tx_key);

// from multiple keys and other info
BlsctScalar* calc_priv_spending_key(
    const BlsctPubKey* blsct_blinding_pub_key,
    const BlsctScalar* blsct_view_key,
    const BlsctScalar* blsct_spending_key,
    int64_t account,
    uint64_t address);

// blsct/wallet/helpers delegators
uint64_t calc_view_tag(
    const BlsctPubKey* blinding_pub_key,
    const BlsctScalar* view_key);

BlsctPoint* calc_nonce(
    const BlsctPubKey* blsct_blinding_pub_key,
    const BlsctScalar* view_key);

// stake delegation (blsct/wallet/delegation delegators)

/* Owner-side view of a stake-delegation payload: whom the stake is delegated
 * to and where the delegate must pay block rewards. reward_address is a
 * malloc'd NUL-terminated string; free the whole struct with
 * delete_stake_delegation_owner_info. */
typedef struct {
    BlsctPoint delegate_key;
    char* reward_address;
} BlsctStakeDelegationOwnerInfo;

/* Returns true if `data` (the payload of a DATA predicate, not the serialized
 * predicate) looks like a stake-delegation payload. Cheap filter to run before
 * recover_stake_delegation_owner_info while syncing. */
bool is_stake_delegation_data(const uint8_t* data, size_t data_len);

/* Builds a stake-delegation payload for a staked output whose commitment
 * opens to (value, gamma), encrypted to `delegate_key` and with the owner
 * section keyed on the output's BLSCT `nonce` (the destination view key times
 * the output's blinding key). Returns the payload bytes (value_size = length),
 * ready to be attached as a DATA predicate. Prefer
 * set_unsigned_output_stake_delegation, which takes value, gamma and nonce
 * from the output itself. Fails on null or invalid input, an empty reward
 * address, or a zero delegate key or nonce. */
BlsctRetVal* build_stake_delegation_data(
    uint64_t value,
    const BlsctScalar* gamma,
    const char* reward_address,
    const BlsctPoint* delegate_key,
    const BlsctPoint* nonce);

/* Owner side: recovers the delegate key and reward address from a
 * stake-delegation payload using the output's BLSCT nonce (see calc_nonce).
 * On success value points to a BlsctStakeDelegationOwnerInfo. Fails
 * (BLSCT_FAILURE) when the data is not a delegation payload or the nonce does
 * not open it. */
BlsctRetVal* recover_stake_delegation_owner_info(
    const uint8_t* data,
    size_t data_len,
    const BlsctPoint* nonce);
void delete_stake_delegation_owner_info(void* vp_owner_info);

// Misc helper functions and macros migrated from blist.i
#define HANDLE_MEM_ALLOC_FAILURE(name)             \
    if (name == nullptr) {                         \
        puts("ERROR: Memory allocation failed\n"); \
        return nullptr;                            \
    }

#define RETURN_RET_VAL_IF_NULL(p, ret_val) \
    if (p == nullptr) {                    \
        puts("ERROR: " #p " is null\n");   \
        return ret_val;                    \
    }
#define RETURN_IF_NULL(p)                \
    if (p == nullptr) {                  \
        puts("ERROR: " #p " is null\n"); \
        return;                          \
    }

BlsctRetVal* deserialize_hex(const char* hex);
uint8_t* hex_to_malloced_buf(const char* hex);
const char* buf_to_malloced_hex_c_str(const uint8_t* buf, size_t size);

// uint64 vector
void* create_uint64_vec();
void add_to_uint64_vec(void* vp_uint64_vec, uint64_t n);
void delete_uint64_vec(const void* vp_vec);

} // extern "C"

#endif // NAVIO_BLSCT_EXTERNAL_API_BLSCT_H
