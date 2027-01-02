#include <blsct/bech32_mod.h>
#include <blsct/common.h>
#include <blsct/chain.h>
#include <blsct/double_public_key.h>
#include <blsct/eip_2333/bls12_381_keygen.h>
#include <blsct/external_api/blsct.h>
#include <blsct/key_io.h>
#include <blsct/private_key.h>
#include <blsct/public_key.h>
#include <blsct/range_proof/bulletproofs_plus/amount_recovery_request.h>
#include <blsct/range_proof/bulletproofs_plus/range_proof.h>
#include <blsct/range_proof/bulletproofs_plus/range_proof_logic.h>
#include <blsct/signature.h>
#include <blsct/tokens/info.h>
#include <blsct/tokens/predicate_parser.h>
#include <blsct/wallet/address.h>
#include <blsct/wallet/delegation.h>
#include <blsct/wallet/helpers.h>
#include <blsct/wallet/txfactory_base.h>
#include <blsct/wallet/unsigned_transaction.h>
#include <crypto/common.h>
#include <memory.h>
#include <primitives/transaction.h>
#include <serialize.h>
#include <span.h>
#include <streams.h>
#include <util/rbf.h>
#include <util/transaction_identifier.h>

#include <algorithm>
#include <charconv>
#include <cstdint>
#include <cstring>
#include <limits>
#include <map>
#include <mutex>
#include <optional>
#include <string>

#include <blsct/curve.h>

// The C API's size macros (blsct.h) are plain literals so that C and SWIG
// consumers can read them. Pin them to the curve traits so a curve change
// cannot leave the C ABI silently describing the old sizes.
static_assert(PUBLIC_KEY_SIZE == blsct::DefaultCurveTraits::G1_SIZE);
static_assert(POINT_SIZE == blsct::DefaultCurveTraits::G1_SIZE);
static_assert(DOUBLE_PUBLIC_KEY_SIZE == blsct::DefaultCurveTraits::DOUBLE_PUBKEY_SIZE);
static_assert(SCALAR_SIZE == blsct::DefaultCurveTraits::FR_SIZE);
static_assert(SIGNATURE_SIZE == blsct::DefaultCurveTraits::G2_SIZE);
static_assert(PUBLIC_KEY_SIZE == blsct::PublicKey::SIZE);
static_assert(SCALAR_SIZE == BlstScalar::SERIALIZATION_SIZE);
static_assert(SIGNATURE_SIZE == blsct::Signature::SERIALIZATION_SIZE);

static std::mutex g_init_mutex;
static bulletproofs_plus::RangeProofLogic<Blst>* g_rpl;
static bool g_is_little_endian;

static bool is_little_endian()
{
    uint16_t n = 1;
    uint8_t* p = (uint8_t*)&n;
    return *p == 1;
}

void init() {
    std::lock_guard<std::mutex> lock(g_init_mutex);
    Blst::Init for_side_effect_only;

    set_chain(blsct::bech32_hrp::Mainnet);
    g_is_little_endian = is_little_endian();
    g_rpl = new (std::nothrow) bulletproofs_plus::RangeProofLogic<Blst>();
}

enum BlsctChain get_blsct_chain() {
    auto& chain = get_chain();

    if (chain == blsct::bech32_hrp::Mainnet) { return Mainnet; }
    else if (chain == blsct::bech32_hrp::Testnet) { return Testnet; }
    else if (chain == blsct::bech32_hrp::Signet) { return Signet; }
    else if (chain == blsct::bech32_hrp::Regtest) { return Regtest; }
    else { /* should not be visited */ return Mainnet; }
}

void set_blsct_chain(enum BlsctChain chain) {
    if (chain == Mainnet) set_chain(blsct::bech32_hrp::Mainnet);
    else if (chain == Testnet) set_chain(blsct::bech32_hrp::Testnet);
    else if (chain == Signet) set_chain(blsct::bech32_hrp::Signet);
    else if (chain == Regtest) set_chain(blsct::bech32_hrp::Regtest);
}

BlsctRetVal* blsct_succ(
    void* value,
    size_t value_size
) {
    MALLOC_BYTES(BlsctRetVal, p, sizeof(BlsctRetVal));
    RETURN_IF_MEM_ALLOC_FAILED(p);

    p->result = BLSCT_SUCCESS;
    p->value = value;
    p->value_size = value_size;
    return p;
}

BlsctRetVal* blsct_err(
    BLSCT_RESULT result
) {
    MALLOC_BYTES(BlsctRetVal, p, sizeof(BlsctRetVal));
    RETURN_IF_MEM_ALLOC_FAILED(p);

    p->result = result;
    p->value = nullptr;
    p->value_size = 0;
    return p;
}

BlsctBoolRetVal* blsct_succ_bool(
    const bool value
) {
    MALLOC_BYTES(BlsctBoolRetVal, p, sizeof(BlsctBoolRetVal));
    RETURN_IF_MEM_ALLOC_FAILED(p);

    p->result = BLSCT_SUCCESS;
    p->value = value;
    return p;
}

BlsctBoolRetVal* blsct_err_bool(
    const BLSCT_RESULT result
) {
    MALLOC_BYTES(BlsctBoolRetVal, p, sizeof(BlsctBoolRetVal));
    RETURN_IF_MEM_ALLOC_FAILED(p);

    p->result = result;
    p->value = false;
    return p;
}

static blsct::PrivateKey blsct_scalar_to_priv_key(
    const BlsctScalar* blsct_scalar)
{
    // unserialize blsct_scalar to Scalar
    Scalar scalar;
    auto u8_blsct_scalar = U8C(blsct_scalar);
    std::vector<uint8_t> vec{u8_blsct_scalar, u8_blsct_scalar + SCALAR_SIZE};
    scalar.SetVch(vec);

    // build private key from the scalar
    blsct::PrivateKey priv_key(scalar);
    return priv_key;
}

static inline bool AmountFromUint64Checked(
    const uint64_t amount,
    CAmount& out)
{
    if (amount > static_cast<uint64_t>(std::numeric_limits<CAmount>::max())) {
        return false;
    }
    out = static_cast<CAmount>(amount);
    return true;
}

template <typename T>
static const char* SerializeSerializableObject(const T& obj)
{
    DataStream st{};
    st << obj;
    return StrToAllocCStr(HexStr(MakeByteSpan(st)));
}

template <typename T>
static BlsctRetVal* DeserializeSerializableObject(const char* hex)
{
    std::vector<uint8_t> vec;
    if (!TryParseHexWrap(hex, vec)) {
        return blsct_err(BLSCT_FAILURE);
    }

    try {
        DataStream st{vec};
        auto* obj = new (std::nothrow) T{};
        if (obj == nullptr) {
            return blsct_err(BLSCT_MEM_ALLOC_FAILED);
        }
        st >> *obj;
        return blsct_succ(static_cast<void*>(obj), sizeof(T));
    } catch (const std::exception&) {
        return blsct_err(BLSCT_DESER_FAILED);
    }
}

static blsct::TokenType TokenTypeFromC(const BlsctTokenType type)
{
    return type == BlsctNft ? blsct::TokenType::NFT : blsct::TokenType::TOKEN;
}

static BlsctTokenType TokenTypeToC(const blsct::TokenType type)
{
    return type == blsct::TokenType::NFT ? BlsctNft : BlsctToken;
}

static BlsctPredicateType PredicateTypeToC(const blsct::ParsedPredicate& predicate)
{
    if (predicate.IsCreateTokenPredicate()) return BlsctCreateTokenPredicateType;
    if (predicate.IsMintTokenPredicate()) return BlsctMintTokenPredicateType;
    if (predicate.IsMintNftPredicate()) return BlsctMintNftPredicateType;
    if (predicate.IsPayFeePredicate()) return BlsctPayFeePredicateType;
    if (predicate.IsDataPredicate()) return BlsctDataPredicateType;
    return BlsctInvalidPredicateType;
}

static std::optional<blsct::ParsedPredicate> ParseOpaquePredicate(
    const BlsctVectorPredicate* blsct_vector_predicate,
    const size_t obj_size)
{
    try {
        blsct::VectorPredicate predicate;
        predicate.reserve(obj_size);
        for (size_t i = 0; i < obj_size; ++i) {
            predicate.push_back(static_cast<std::byte>(blsct_vector_predicate[i]));
        }
        return blsct::ParsePredicate(predicate);
    } catch (const std::exception&) {
        return std::nullopt;
    }
}

static std::map<std::string, std::string> StringMapFromOpaque(const void* vp_string_map)
{
    if (vp_string_map == nullptr) return {};
    return *static_cast<const std::map<std::string, std::string>*>(vp_string_map);
}

static void* CloneStringMap(const std::map<std::string, std::string>& src)
{
    auto* copy = new (std::nothrow) std::map<std::string, std::string>(src);
    return static_cast<void*>(copy);
}

static const char* StringMapEntryAt(const void* vp_string_map, const size_t idx, const bool want_key)
{
    RETURN_RET_VAL_IF_NULL(vp_string_map, nullptr);

    const auto* map_ptr = static_cast<const std::map<std::string, std::string>*>(vp_string_map);
    if (idx >= map_ptr->size()) {
        return nullptr;
    }

    auto it = map_ptr->cbegin();
    std::advance(it, idx);
    return StrToAllocCStr(want_key ? it->first : it->second);
}

static std::optional<blsct::UnsignedInput> UnsignedInputFromC(const BlsctTxIn& tx_in)
{
    CAmount amount;
    if (!AmountFromUint64Checked(tx_in.amount, amount)) {
        return std::nullopt;
    }

    Scalar gamma;
    UNSERIALIZE_FROM_BYTE_ARRAY_WITH_STREAM(tx_in.gamma, SCALAR_SIZE, gamma);

    blsct::PrivateKey spending_key = blsct_scalar_to_priv_key(&tx_in.spending_key);

    TokenId token_id;
    UNSERIALIZE_FROM_BYTE_ARRAY_WITH_STREAM(tx_in.token_id, TOKEN_ID_SIZE, token_id);

    COutPoint out_point;
    UNSERIALIZE_FROM_BYTE_ARRAY_WITH_STREAM(tx_in.out_point, OUT_POINT_SIZE, out_point);

    blsct::UnsignedInput input;
    input.in = CTxIn(out_point, CScript(), tx_in.rbf ? MAX_BIP125_RBF_SEQUENCE : 0xffffffffU);
    input.value = Scalar(amount);
    input.gamma = gamma;
    input.sk = spending_key;
    input.is_staked_commitment = tx_in.staked_commitment;
    return input;
}

static std::optional<blsct::UnsignedOutput> UnsignedOutputFromC(const BlsctTxOut& tx_out)
{
    CAmount amount;
    if (!AmountFromUint64Checked(tx_out.amount, amount)) {
        return std::nullopt;
    }

    CAmount min_stake;
    if (!AmountFromUint64Checked(tx_out.min_stake, min_stake)) {
        return std::nullopt;
    }

    blsct::SubAddress destination;
    UNSERIALIZE_FROM_BYTE_ARRAY_WITH_STREAM(tx_out.dest, SUB_ADDR_SIZE, destination);

    TokenId token_id;
    UNSERIALIZE_FROM_BYTE_ARRAY_WITH_STREAM(tx_out.token_id, TOKEN_ID_SIZE, token_id);

    Scalar blinding_key;
    UNSERIALIZE_FROM_BYTE_ARRAY_WITH_STREAM(tx_out.blinding_key, SCALAR_SIZE, blinding_key);

    blsct::CreateTransactionType out_type;
    if (tx_out.output_type == TxOutputType::Normal) {
        out_type = blsct::CreateTransactionType::NORMAL;
    } else if (tx_out.output_type == TxOutputType::StakedCommitment) {
        out_type = blsct::CreateTransactionType::STAKED_COMMITMENT;
    } else {
        return std::nullopt;
    }

    return blsct::CreateOutput(
        destination.GetKeys(),
        amount,
        std::string(tx_out.memo_c_str),
        token_id,
        blinding_key,
        out_type,
        min_stake,
        /*fAllowZeroValueRangeProof=*/false,
        tx_out.transcript_v2);
}

// Shared by the stake-delegation builders. Refuses a request the payload
// cannot carry safely: a zero delegate key or nonce would key a section with
// a publicly computable secret, and an empty reward address leaves the
// delegate nowhere to pay. The owner section's length field is two bytes, so
// an oversized reward address would silently corrupt the payload; opening the
// result with the owner's nonce catches that and any other mismatch.
static std::optional<std::vector<unsigned char>> EncryptStakeDelegation(
    const blsct::delegation::DelegationInfo& info,
    const blsct::delegation::DelegationRequest& request,
    const Point& nonce)
{
    if (request.rewardAddress.empty() || request.delegateKey.IsZero() || nonce.IsZero()) {
        return std::nullopt;
    }
    auto data = blsct::delegation::Encrypt(info, request, nonce);
    if (!blsct::delegation::RecoverOwnerInfo(data, nonce).has_value()) {
        return std::nullopt;
    }
    return data;
}

static BlsctRetVal* MallocAndCopyUint256(const uint256& value)
{
    MALLOC_BYTES(BlsctUint256, blsct_uint256, UINT256_SIZE);
    if (blsct_uint256 == nullptr) {
        return blsct_err(BLSCT_MEM_ALLOC_FAILED);
    }
    std::memcpy(blsct_uint256, value.begin(), UINT256_SIZE);
    return blsct_succ(blsct_uint256, UINT256_SIZE);
}

//---------------------

void free_obj(void* x)
{
    if (x != nullptr) free(x);
}

void free_amounts_ret_val(BlsctAmountsRetVal* rv)
{
    if (rv == nullptr) return;
    // Error paths of recover_amount leave rv->value null; only a successful
    // call fills it with a heap-allocated result vector.
    if (rv->value == nullptr) {
        free(rv);
        return;
    }
    auto result_vec = static_cast<const std::vector<BlsctAmountRecoveryResult>*>(rv->value);

    for (auto res : *result_vec) {
        free(res.msg);
    }
    delete result_vec;
    free(rv);
}

const char* serialize_raw_obj(const uint8_t* ser_obj, const size_t ser_obj_size)
{
    return SerializeToHex(ser_obj, ser_obj_size);
}

BlsctRetVal* deserialize_raw_obj(const char* hex)
{
    size_t ser_obj_size = std::strlen(hex) / 2;
    void* obj = DeserializeFromHex(hex, ser_obj_size);
    if (obj == nullptr) return blsct_err(BLSCT_DESER_FAILED);
    return blsct_succ(obj, ser_obj_size);
}

// address
BlsctRetVal* decode_address(
    const char* blsct_enc_addr)
{
    try {
        std::string enc_addr(blsct_enc_addr);
        auto& chain = get_chain();
        auto maybe_dpk = blsct::DecodeDoublePublicKey(chain, enc_addr);
        if (maybe_dpk) {
            auto dpk = maybe_dpk.value();
            if (dpk.IsValid()) {
                auto buf = dpk.GetVch();
                MALLOC_BYTES(BlsctDoublePubKey, dec_addr, DOUBLE_PUBLIC_KEY_SIZE);
                RETURN_ERR_IF_MEM_ALLOC_FAILED(dec_addr);
                std::memcpy(dec_addr, &buf[0], DOUBLE_PUBLIC_KEY_SIZE);

                return blsct_succ(dec_addr, DOUBLE_PUBLIC_KEY_SIZE);
            }
        }
    } catch (...) {
    }

    return blsct_err(BLSCT_EXCEPTION);
}

BlsctRetVal* encode_address(
    const void* void_blsct_dpk,
    const enum AddressEncoding encoding)
{
    if (encoding != Bech32 && encoding != Bech32M) {
        return blsct_err(BLSCT_UNKNOWN_ENCODING);
    }
    try {
        UNVOID(BlsctDoublePubKey, blsct_dpk);

        auto blsct_dpk_u8 = U8C(blsct_dpk);
        std::vector<uint8_t> dpk_vec(blsct_dpk_u8, blsct_dpk_u8 + sizeof(BlsctDoublePubKey));
        auto dpk = blsct::DoublePublicKey(dpk_vec);
        // Bytes which do not decode leave identity keys behind.
        if (!dpk.IsValid()) return blsct_err(BLSCT_EXCEPTION);

        auto bech32_encoding = encoding == Bech32 ?
                                   bech32_mod::Encoding::BECH32 :
                                   bech32_mod::Encoding::BECH32M;
        auto& chain = get_chain();
        auto enc_dpk_str = EncodeDoublePublicKey(chain, bech32_encoding, dpk);
        size_t BUF_SIZE = enc_dpk_str.size() + 1;
        MALLOC_BYTES(char, enc_addr, BUF_SIZE);
        RETURN_ERR_IF_MEM_ALLOC_FAILED(enc_addr);
        std::memcpy(enc_addr, enc_dpk_str.c_str(), BUF_SIZE); // also copies null at the end

        return blsct_succ(enc_addr, BUF_SIZE);

    } catch (...) {
    }

    return blsct_err(BLSCT_EXCEPTION);
}

// amount recovery
BlsctAmountRecoveryReq* gen_amount_recovery_req(
    const void* vp_blsct_range_proof,
    const size_t range_proof_size,
    const void* vp_blsct_nonce,
    const void* vp_blsct_token_id)
{
    auto req = new (std::nothrow) BlsctAmountRecoveryReq;
    RETURN_IF_MEM_ALLOC_FAILED(req);

    req->range_proof = (BlsctRangeProof*)malloc(range_proof_size);
    RETURN_IF_MEM_ALLOC_FAILED(req->range_proof);

    BLSCT_COPY_BYTES(vp_blsct_range_proof, req->range_proof, range_proof_size);
    req->range_proof_size = range_proof_size;
    BLSCT_COPY(vp_blsct_nonce, req->nonce);
    if (vp_blsct_token_id == nullptr) {
        SERIALIZE_AND_COPY_WITH_STREAM(TokenId(), req->token_id);
    } else {
        BLSCT_COPY(vp_blsct_token_id, req->token_id);
    }
    return req;
}

BlsctAmountsRetVal* recover_amount(
    void* vp_amt_recovery_req_vec
) {
    MALLOC_BYTES(BlsctAmountsRetVal, rv, sizeof(BlsctAmountsRetVal));
    RETURN_IF_MEM_ALLOC_FAILED(rv);
    // Initialise immediately: every error return below hands this struct to
    // the caller, and free_amounts_ret_val dereferences ->value.
    rv->value = nullptr;
    try {
        auto amt_recovery_req_vec =
            static_cast<const std::vector<BlsctAmountRecoveryReq>*>(vp_amt_recovery_req_vec);

        // parse every request once (range proof, nonce, token id)
        struct ParsedReq {
            bulletproofs_plus::RangeProof<Blst> range_proof;
            Blst::Point nonce;
            TokenId token_id;
        };
        std::vector<ParsedReq> parsed;
        parsed.reserve(amt_recovery_req_vec->size());
        for (size_t i = 0; i < amt_recovery_req_vec->size(); ++i) {
            const auto& ar_req = amt_recovery_req_vec->at(i);
            ParsedReq p;
            UNSERIALIZE_FROM_BYTE_ARRAY_WITH_STREAM(ar_req.range_proof, ar_req.range_proof_size, p.range_proof);
            UNSERIALIZE_FROM_BYTE_ARRAY_WITH_STREAM(ar_req.nonce, POINT_SIZE, p.nonce);
            UNSERIALIZE_FROM_BYTE_ARRAY_WITH_STREAM(ar_req.token_id, TOKEN_ID_SIZE, p.token_id);
            parsed.push_back(std::move(p));
        }

        // Recovery has no height context (the caller supplies raw proofs) and it
        // fails closed, so try the legacy (v1) transcript first and retry only
        // the requests that did not recover under the v2 transcript. Mirrors
        // KeyMan::RecoverOutputs; every recovered amount is commitment-checked.
        auto run = [&](const std::vector<size_t>& idxs, bool transcript_v2) {
            std::vector<bulletproofs_plus::AmountRecoveryRequest<Blst>> reqs;
            reqs.reserve(idxs.size());
            for (size_t i : idxs) {
                bulletproofs_plus::RangeProofWithSeed<Blst> proof_w_seed(parsed[i].range_proof, parsed[i].token_id);
                proof_w_seed.transcript_v2 = transcript_v2;
                reqs.push_back(bulletproofs_plus::AmountRecoveryRequest<Blst>::of(proof_w_seed, parsed[i].nonce, i));
            }
            return g_rpl->RecoverAmounts(reqs);
        };

        std::vector<size_t> all_idx(parsed.size());
        for (size_t i = 0; i < parsed.size(); ++i) all_idx[i] = i;

        // try recover amount for all requests
        // vector containing only the successful results is returned
        auto recovery_results = run(all_idx, /*transcript_v2=*/false);

        // return error if it failed in the middle
        if (!recovery_results.is_completed) {
            rv->result = BLSCT_DID_NOT_RUN_TO_COMPLETION;
            return rv;
        }

        // retry the outputs that did not recover under v1 with the v2 transcript
        {
            std::vector<char> got(parsed.size(), 0);
            for (const auto& a : recovery_results.amounts)
                if (a.id < got.size()) got[a.id] = 1;
            std::vector<size_t> misses;
            for (size_t i = 0; i < parsed.size(); ++i)
                if (!got[i]) misses.push_back(i);
            if (!misses.empty()) {
                auto v2 = run(misses, /*transcript_v2=*/true);
                for (auto& a : v2.amounts)
                    recovery_results.amounts.push_back(std::move(a));
            }
        }

        // the vector to return has the same size as the request vector
        auto result_vec = new (std::nothrow) std::vector<BlsctAmountRecoveryResult>;
        if (result_vec == nullptr) {
            rv->result = BLSCT_MEM_ALLOC_FAILED;
            return rv;
        }
        result_vec->resize(amt_recovery_req_vec->size());

        // mark all the results as failed
        for (auto &result : *result_vec) {
            result.is_succ = false;
        }

        // write successful recovery results to the corresponding
        // index of the return vector
        for (size_t i = 0; i < recovery_results.amounts.size(); ++i) {
            // get the successful recovery result
            auto succ_res = recovery_results.amounts[i];

            // get the entry of the return vector corresponding
            // to the successful result
            auto& result = result_vec->at(succ_res.id);

            // mark the result as success and set the amount
            result.is_succ = true;

            // write amount to the result
            result.amount = succ_res.amount;

            // write message to the result
            result.msg = (char*)malloc(succ_res.message.size() + 1);
            std::memcpy(
                result.msg,
                succ_res.message.c_str(),
                succ_res.message.size() + 1);

            SERIALIZE_AND_COPY(succ_res.gamma, result.gamma);
        }

        rv->result = BLSCT_SUCCESS;
        rv->value = TO_VOID(result_vec);
        return rv;

    } catch (...) {
    }

    rv->result = BLSCT_EXCEPTION;
    return rv;
}

void* create_amount_recovery_req_vec()
{
    auto vec = new (std::nothrow) std::vector<BlsctAmountRecoveryReq>;
    RETURN_RET_VAL_IF_NULL(vec, nullptr);
    return static_cast<void*>(vec);
}

void add_to_amount_recovery_req_vec(
    void* vp_amt_recovery_req_vec,
    void* vp_amt_recovery_req)
{
    RETURN_IF_NULL(vp_amt_recovery_req_vec);
    RETURN_IF_NULL(vp_amt_recovery_req);

    auto vec = static_cast<std::vector<BlsctAmountRecoveryReq>*>(vp_amt_recovery_req_vec);
    auto req = static_cast<BlsctAmountRecoveryReq*>(vp_amt_recovery_req);
    vec->push_back(*req);
}

void delete_amount_recovery_req_vec(void* vp_amt_recovery_req_vec)
{
    RETURN_IF_NULL(vp_amt_recovery_req_vec);
    auto vec = static_cast<const std::vector<BlsctAmountRecoveryReq>*>(vp_amt_recovery_req_vec);
    for (auto& req : *vec) {
        free(req.range_proof);
    }
    delete vec;
}

// functions to retrieve attrs of amount recovery result
size_t get_amount_recovery_result_size(
    void* vp_amt_recovery_res_vec)
{
    if (vp_amt_recovery_res_vec == nullptr) {
        return -1;
    }
    auto vec = static_cast<std::vector<BlsctAmountRecoveryResult>*>(vp_amt_recovery_res_vec);

    return vec->size();
}

bool get_amount_recovery_result_is_succ(
    void* vp_amt_recovery_req_vec,
    size_t idx)
{
    RETURN_RET_VAL_IF_NULL(vp_amt_recovery_req_vec, false);

    auto vec = static_cast<std::vector<BlsctAmountRecoveryResult>*>(vp_amt_recovery_req_vec);
    if (idx >= vec->size()) return false;

    return vec->at(idx).is_succ;
}

uint64_t get_amount_recovery_result_amount(
    void* vp_amt_recovery_req_vec,
    size_t idx)
{
    RETURN_RET_VAL_IF_NULL(vp_amt_recovery_req_vec, -1);

    auto vec = static_cast<std::vector<BlsctAmountRecoveryResult>*>(vp_amt_recovery_req_vec);
    if (idx >= vec->size()) return 0;

    return vec->at(idx).amount;
}

const char* get_amount_recovery_result_msg(
    void* vp_amt_recovery_req_vec,
    size_t idx)
{
    RETURN_RET_VAL_IF_NULL(vp_amt_recovery_req_vec, nullptr);

    auto vec = static_cast<std::vector<BlsctAmountRecoveryResult>*>(vp_amt_recovery_req_vec);
    if (idx >= vec->size()) return nullptr;

    return vec->at(idx).msg;
}

const BlsctScalar* get_amount_recovery_result_gamma(
    void* vp_amt_recovery_req_vec,
    size_t idx)
{
    RETURN_RET_VAL_IF_NULL(vp_amt_recovery_req_vec, nullptr);

    auto vec = static_cast<std::vector<BlsctAmountRecoveryResult>*>(vp_amt_recovery_req_vec);
    if (idx >= vec->size()) return nullptr;

    return &vec->at(idx).gamma;
}

// ctx
void* create_tx_in_vec()
{
    auto* tx_in_vec = new (std::nothrow) std::vector<BlsctTxIn>;
    return reinterpret_cast<void*>(tx_in_vec);
}

void add_to_tx_in_vec(void* vp_tx_in_vec, const BlsctTxIn* tx_in)
{
    auto* tx_in_vec = reinterpret_cast<std::vector<BlsctTxIn>*>(vp_tx_in_vec);
    tx_in_vec->push_back(*tx_in);
}

void delete_tx_in_vec(void* vp_tx_in_vec)
{
    auto* tx_in_vec = reinterpret_cast<std::vector<BlsctTxIn>*>(vp_tx_in_vec);
    delete tx_in_vec;
}

void* create_tx_out_vec()
{
    auto* tx_out_vec = new (std::nothrow) std::vector<BlsctTxOut>;
    return reinterpret_cast<void*>(tx_out_vec);
}

void add_to_tx_out_vec(void* vp_tx_out_vec, const BlsctTxOut* tx_out)
{
    auto* tx_out_vec = reinterpret_cast<std::vector<BlsctTxOut>*>(vp_tx_out_vec);
    tx_out_vec->push_back(*tx_out);
}

void delete_tx_out_vec(void* vp_tx_out_vec)
{
    auto* tx_out_vec = reinterpret_cast<std::vector<BlsctTxOut>*>(vp_tx_out_vec);
    delete tx_out_vec;
}

namespace {
// Shared implementation for build_ctx / build_ctx_with_change. Exceptions
// from the C++ layer (oversized memo, too many inputs, invalid keys, OOM)
// must never cross the extern "C" boundary — they would std::terminate the
// host process — so everything runs inside the catch-all below.
BlsctCTxRetVal* BuildCtxImpl(
    const std::vector<BlsctTxIn>* tx_ins,
    const std::vector<BlsctTxOut>* tx_outs,
    const blsct::DoublePublicKey& change_dest)
{
    blsct::TxFactoryBase tx_factory;
    MALLOC_BYTES(BlsctCTxRetVal, rv, sizeof(BlsctCTxRetVal));
    RETURN_IF_MEM_ALLOC_FAILED(rv);
    // Initialise all fields: every error return below hands rv to the caller.
    rv->result = BLSCT_FAILURE;
    rv->ctx = nullptr;
    rv->in_amount_err_index = 0;
    rv->out_amount_err_index = 0;

    try {
        for (size_t i = 0; i < tx_ins->size(); ++i) {
        // unserialize tx_in fields and add to TxFactoryBase
        const BlsctTxIn& tx_in = tx_ins->at(i);

        // check if the amount is within the range
        // amount is uint64_t and not serialized
        if (tx_in.amount > std::numeric_limits<int64_t>::max()) {
            rv->result = BLSCT_IN_AMOUNT_ERROR;
            rv->in_amount_err_index = i;
            return rv;
        }

        Scalar gamma;
        UNSERIALIZE_FROM_BYTE_ARRAY_WITH_STREAM(tx_in.gamma, SCALAR_SIZE, gamma);

        // unserialize spending_key
        blsct::PrivateKey spending_key =
            blsct_scalar_to_priv_key(&tx_in.spending_key);

        // unserialize token_id
        TokenId token_id;
        UNSERIALIZE_FROM_BYTE_ARRAY_WITH_STREAM(
            tx_in.token_id, TOKEN_ID_SIZE, token_id);

        // unserialize out_point
        COutPoint out_point;
        UNSERIALIZE_FROM_BYTE_ARRAY_WITH_STREAM(
            tx_in.out_point, OUT_POINT_SIZE, out_point);

        // add all to TxFactoryBase
        tx_factory.AddInput(
            tx_in.amount,
            gamma,
            spending_key,
            token_id,
            out_point,
            tx_in.staked_commitment,
            tx_in.rbf);
    }

    // Wire the caller's transcript-v2 request through to the factory: if any
    // output asks for v2, build the whole transaction under v2 (all outputs of a
    // transaction share one transcript version, and BuildTx then stamps
    // BLSCT_PROOF_V2_MARKER). Without this, a set_tx_out_transcript_v2 request
    // would be silently dropped and the transaction rejected above the gate.
    for (size_t i = 0; i < tx_outs->size(); ++i) {
        if (tx_outs->at(i).transcript_v2) {
            tx_factory.SetTranscriptV2(true);
            break;
        }
    }

    for (size_t i = 0; i < tx_outs->size(); ++i) {
        // unserialize tx_out fields and add to TxFactoryBase
        const BlsctTxOut& tx_out = tx_outs->at(i);

        // check if the amount is within the range
        // amount is uint64_t and not serialized
        if (tx_out.amount > std::numeric_limits<int64_t>::max()) {
            rv->result = BLSCT_OUT_AMOUNT_ERROR;
            rv->out_amount_err_index = i;
            return rv;
        }

        // unserialize destination
        blsct::DoublePublicKey dest;
        UNSERIALIZE_FROM_BYTE_ARRAY_WITH_STREAM(
            tx_out.dest, DOUBLE_PUBLIC_KEY_SIZE, dest);

        // create memo std::string from memo c_str
        std::string memo_str(tx_out.memo_c_str);

        // unserialize token_id
        TokenId token_id;
        UNSERIALIZE_FROM_BYTE_ARRAY_WITH_STREAM(
            tx_out.token_id, TOKEN_ID_SIZE, token_id);

        // create out_type from blsct::TxOutputType
        blsct::CreateTransactionType out_type;
        if (tx_out.output_type == TxOutputType::Normal) {
            out_type = blsct::CreateTransactionType::NORMAL;
        } else if (tx_out.output_type == TxOutputType::StakedCommitment) {
            out_type = blsct::CreateTransactionType::STAKED_COMMITMENT;
        } else {
            rv->result = BLSCT_BAD_OUT_TYPE;
            return rv;
        }

        // unserialize blinding key
        Scalar blinding_key;
        UNSERIALIZE_FROM_BYTE_ARRAY_WITH_STREAM(
            tx_out.blinding_key, SCALAR_SIZE, blinding_key
        );

        // add all to TxFactoryBase
        tx_factory.AddOutput(
            dest,
            tx_out.amount,
            memo_str,
            token_id,
            out_type,
            tx_out.min_stake,
            tx_out.subtract_fee_from_amount,
            blinding_key
        );
    }

    // build ctx. If the selected inputs exceed outputs+fee, BuildTx creates
    // a change output paid to `change_dest`. A null (all-zero / point at
    // infinity) change destination would produce an anyone-can-spend output:
    // the ownership keys collapse to publicly-derivable values. Callers who
    // cannot guarantee exact inputs must use build_ctx_with_change; passing
    // an invalid change destination here fails closed. The factory also
    // reports some failures by throwing (an unsettled fee fixpoint, a
    // consolidation that cannot be built); the enclosing try translates those
    // into the failure code instead of letting them terminate at the
    // extern "C" frame.
    auto maybe_ctx = tx_factory.BuildTx(change_dest);
    if (!maybe_ctx.has_value()) {
        rv->result = BLSCT_FAILURE;
        return rv;
    }

    // move the ctx to newly created ctx in heap
    CMutableTransaction* ctx_in_heap = new (std::nothrow) CMutableTransaction;
    if (ctx_in_heap == nullptr) {
        rv->result = BLSCT_MEM_ALLOC_FAILED;
        return rv;
    }
    *ctx_in_heap = std::move(maybe_ctx->tx);

    rv->result = BLSCT_SUCCESS;
    rv->ctx = static_cast<void*>(ctx_in_heap);

    return rv;
    } catch (const std::exception&) {
        return rv; // rv->result already set to a failure code
    } catch (...) {
        return rv;
    }
}
} // namespace

BlsctCTxRetVal* build_ctx(
    const void* void_tx_ins,
    const void* void_tx_outs)
{
    UNVOID(std::vector<BlsctTxIn>, tx_ins);
    UNVOID(std::vector<BlsctTxOut>, tx_outs);

    // No caller-supplied change address: safe only when inputs exactly cover
    // outputs+fee. If change is needed the build now fails instead of paying
    // it to a zero-key destination (see BuildCtxImpl).
    return BuildCtxImpl(tx_ins, tx_outs, blsct::DoublePublicKey{});
}

BlsctCTxRetVal* build_ctx_with_change(
    const void* void_tx_ins,
    const void* void_tx_outs,
    const BlsctSubAddr* change_addr)
{
    UNVOID(std::vector<BlsctTxIn>, tx_ins);
    UNVOID(std::vector<BlsctTxOut>, tx_outs);

    if (change_addr == nullptr) return build_ctx(void_tx_ins, void_tx_outs);

    blsct::SubAddress change_sub_addr;
    try {
        UNSERIALIZE_FROM_BYTE_ARRAY_WITH_STREAM(change_addr, SUB_ADDR_SIZE, change_sub_addr);
    } catch (const std::exception&) {
        MALLOC_BYTES(BlsctCTxRetVal, rv, sizeof(BlsctCTxRetVal));
        RETURN_IF_MEM_ALLOC_FAILED(rv);
        rv->result = BLSCT_FAILURE;
        rv->ctx = nullptr;
        rv->in_amount_err_index = 0;
        rv->out_amount_err_index = 0;
        return rv;
    }

    return BuildCtxImpl(tx_ins, tx_outs, change_sub_addr.GetKeys());
}

const char* get_ctx_id(void* vp_ctx)
{
    CMutableTransaction* ctx = reinterpret_cast<CMutableTransaction*>(vp_ctx);
    Txid ctxid = ctx->GetHash();
    std::string ctxid_hex = ctxid.GetHex();

    return StrToAllocCStr(ctxid_hex);
}

const void* get_ctx_ins(void* vp_ctx)
{
    CMutableTransaction* ctx = reinterpret_cast<CMutableTransaction*>(vp_ctx);
    return &ctx->vin;
}

const void* get_ctx_outs(void* vp_ctx)
{
    CMutableTransaction* ctx = reinterpret_cast<CMutableTransaction*>(vp_ctx);
    return &ctx->vout;
}

void delete_ctx(void* vp_ctx)
{
    auto ctx = reinterpret_cast<CMutableTransaction*>(vp_ctx);
    delete ctx;
}

const char* serialize_ctx(void* vp_ctx)
{
    DataStream st{};
    TransactionSerParams params{.allow_witness = true};
    ParamsStream ps{params, st};

    auto ctx = reinterpret_cast<CMutableTransaction*>(vp_ctx);
    ctx->Serialize(ps);

    return SerializeToHex(
        reinterpret_cast<uint8_t*>(st.data()),
        st.size());
}

BlsctRetVal* deserialize_ctx(const char* hex)
{
    if (hex == nullptr) return blsct_err(BLSCT_FAILURE);
    CMutableTransaction* ctx = nullptr;

    try {
        ctx = new CMutableTransaction();

        std::string hex_str(hex);

        std::vector<uint8_t> vec;
        if (!TryParseHexWrap(hex_str, vec)) {
            delete ctx;
            return blsct_err(BLSCT_FAILURE);
        }

        DataStream st;
        TransactionSerParams params{.allow_witness = true};
        ParamsStream ps{params, st};
        st.write(MakeByteSpan(vec));
        ctx->Unserialize(ps);
    } catch (const std::exception&) {
        delete ctx;
        return blsct_err(BLSCT_DESER_FAILED);
    }

    // the object will be deleted after use. the size will not be used
    return blsct_succ(ctx, 0);
}

// ctx id
const char* serialize_ctx_id(const BlsctCTxId* blsct_ctx_id)
{
    return SerializeToHex(*blsct_ctx_id, CTX_ID_SIZE);
}

BlsctRetVal* deserialize_ctx_id(const char* hex)
{
    BlsctCTxId* blsct_ctx_id = static_cast<BlsctCTxId*>(
        DeserializeFromHex(hex, CTX_ID_SIZE));
    if (blsct_ctx_id == nullptr) return blsct_err(BLSCT_DESER_FAILED);
    return blsct_succ(blsct_ctx_id, CTX_ID_SIZE);
}

void* create_tx_hex_vec()
{
    auto* tx_hex_vec = new (std::nothrow) std::vector<std::string>;
    return static_cast<void*>(tx_hex_vec);
}

void add_to_tx_hex_vec(void* vp_tx_hex_vec, const char* tx_hex)
{
    RETURN_IF_NULL(vp_tx_hex_vec);
    RETURN_IF_NULL(tx_hex);
    auto* tx_hex_vec = static_cast<std::vector<std::string>*>(vp_tx_hex_vec);
    tx_hex_vec->emplace_back(tx_hex);
}

void delete_tx_hex_vec(void* vp_tx_hex_vec)
{
    if (vp_tx_hex_vec == nullptr) return;
    delete static_cast<std::vector<std::string>*>(vp_tx_hex_vec);
}

BlsctRetVal* aggregate_transactions(const void* vp_tx_hex_vec)
{
    RETURN_RET_VAL_IF_NULL(vp_tx_hex_vec, blsct_err(BLSCT_FAILURE));

    const auto* tx_hex_vec = static_cast<const std::vector<std::string>*>(vp_tx_hex_vec);
    if (tx_hex_vec->empty()) {
        return blsct_err(BLSCT_FAILURE);
    }

    std::vector<CTransactionRef> txs;
    txs.reserve(tx_hex_vec->size());

    for (const auto& tx_hex : *tx_hex_vec) {
        std::vector<uint8_t> tx_bytes;
        if (!TryParseHexWrap(tx_hex, tx_bytes) || tx_bytes.empty()) {
            return blsct_err(BLSCT_DESER_FAILED);
        }

        CMutableTransaction mutable_tx;
        try {
            DataStream st{};
            TransactionSerParams params{.allow_witness = true};
            ParamsStream ps{params, st};
            st.write(MakeByteSpan(tx_bytes));
            mutable_tx.Unserialize(ps);
        } catch (const std::exception&) {
            return blsct_err(BLSCT_DESER_FAILED);
        }

        txs.push_back(MakeTransactionRef(std::move(mutable_tx)));
    }

    try {
        const auto aggregated_tx = blsct::AggregateTransactions(txs);

        DataStream st{};
        TransactionSerParams params{.allow_witness = true};
        ParamsStream ps{params, st};
        aggregated_tx->Serialize(ps);
        const char* hex_c_str = SerializeToHex(
            reinterpret_cast<uint8_t*>(st.data()),
            st.size());
        if (hex_c_str == nullptr) {
            return blsct_err(BLSCT_MEM_ALLOC_FAILED);
        }
        return blsct_succ(const_cast<char*>(hex_c_str), st.size() * 2 + 1);
    } catch (const std::exception&) {
        return blsct_err(BLSCT_FAILURE);
    }
}

// ctx ins
bool are_ctx_ins_equal(const void* vp_a, const void* vp_b)
{
    auto* a = static_cast<const std::vector<CTxIn>*>(vp_a);
    auto* b = static_cast<const std::vector<CTxIn>*>(vp_b);
    if (a == nullptr || b == nullptr) return false;
    return *a == *b;
}

size_t get_ctx_ins_size(const void* vp_ctx_ins)
{
    auto* ctx_ins = static_cast<const std::vector<CTxIn>*>(vp_ctx_ins);
    return ctx_ins->size();
}

const void* get_ctx_in_at(const void* vp_ctx_ins, const size_t i)
{
    auto* ctx_ins = static_cast<const std::vector<CTxIn>*>(vp_ctx_ins);
    if (ctx_ins == nullptr || i >= ctx_ins->size()) return nullptr;
    const CTxIn* ctx_in = &ctx_ins->at(i);
    return static_cast<const void*>(ctx_in);
}

// ctx in
bool are_ctx_in_equal(const void* vp_a, const void* vp_b)
{
    auto* a = static_cast<const CTxIn*>(vp_a);
    auto* b = static_cast<const CTxIn*>(vp_b);
    return *a == *b;
}

const BlsctCTxId* get_ctx_in_prev_out_hash(const void* vp_ctx_in)
{
    auto* ctx_in = static_cast<const CTxIn*>(vp_ctx_in);
    auto copy = static_cast<BlsctCTxId*>(malloc(CTX_ID_SIZE));
    std::memcpy(copy, &ctx_in->prevout.hash, CTX_ID_SIZE);
    return copy;
}

namespace {
// Copy the serialized bytes of a script into a fresh fixed-size BlsctScript
// buffer. CScript is a prevector: memcpy'ing the OBJECT (the previous
// implementation) copied internal pointers/size fields, not script bytes, and
// for CScriptWitness read past the end of the enclosing CTxIn. Returns nullptr
// when the script does not fit — BlsctScript is fixed-size by ABI, so callers
// must be able to detect overflow instead of silently receiving garbage.
const BlsctScript* CopyScriptBytes(const unsigned char* data, size_t size)
{
    if (data == nullptr || size > SCRIPT_SIZE) return nullptr;
    auto* copy = static_cast<BlsctScript*>(malloc(SCRIPT_SIZE));
    if (copy == nullptr) return nullptr;
    std::memset(copy, 0, SCRIPT_SIZE);
    std::memcpy(copy, data, size);
    return copy;
}

const BlsctScript* CopyScriptBytes(const std::vector<unsigned char>& script_bytes)
{
    return CopyScriptBytes(script_bytes.data(), script_bytes.size());
}

const BlsctScript* CopyScriptBytes(const CScript& script)
{
    return CopyScriptBytes(script.data(), script.size());
}
} // namespace

const BlsctScript* get_ctx_in_script_sig(const void* vp_ctx_in)
{
    auto* ctx_in = static_cast<const CTxIn*>(vp_ctx_in);
    if (ctx_in == nullptr) return nullptr;
    return CopyScriptBytes(ctx_in->scriptSig);
}

uint32_t get_ctx_in_sequence(const void* vp_ctx_in)
{
    auto* ctx_in = static_cast<const CTxIn*>(vp_ctx_in);
    return ctx_in->nSequence;
}

const BlsctScript* get_ctx_in_script_witness(const void* vp_ctx_in)
{
    auto* ctx_in = static_cast<const CTxIn*>(vp_ctx_in);
    if (ctx_in == nullptr) return nullptr;
    // The witness stack has no flat in-memory layout; serialize it the same
    // way it appears on the wire (CompactSize-prefixed stack elements).
    DataStream st{};
    st << ctx_in->scriptWitness.stack;
    std::vector<unsigned char> bytes(st.size());
    std::memcpy(bytes.data(), st.data(), st.size());
    return CopyScriptBytes(bytes);
}

const char* get_ctx_in_script_sig_hex(const void* vp_ctx_in)
{
    auto* ctx_in = static_cast<const CTxIn*>(vp_ctx_in);
    if (ctx_in == nullptr) return nullptr;
    return SerializeToHex(ctx_in->scriptSig.data(), ctx_in->scriptSig.size());
}

const char* get_ctx_in_script_witness_hex(const void* vp_ctx_in)
{
    auto* ctx_in = static_cast<const CTxIn*>(vp_ctx_in);
    if (ctx_in == nullptr) return nullptr;
    DataStream st{};
    st << ctx_in->scriptWitness.stack;
    return SerializeToHex(reinterpret_cast<const uint8_t*>(st.data()), st.size());
}

// ctx outs
bool are_ctx_outs_equal(const void* vp_a, const void* vp_b)
{
    auto* a = static_cast<const std::vector<CTxOut>*>(vp_a);
    auto* b = static_cast<const std::vector<CTxOut>*>(vp_b);
    if (a == nullptr || b == nullptr) return false;
    return *a == *b;
}

size_t get_ctx_outs_size(const void* vp_ctx_outs)
{
    auto* ctx_outs = static_cast<const std::vector<CTxOut>*>(vp_ctx_outs);
    return ctx_outs->size();
}

const void* get_ctx_out_at(const void* vp_ctx_outs, const size_t i)
{
    auto* ctx_outs = static_cast<const std::vector<CTxOut>*>(vp_ctx_outs);
    if (ctx_outs == nullptr || i >= ctx_outs->size()) return nullptr;
    const CTxOut* ctx_out = &ctx_outs->at(i);
    return static_cast<const void*>(ctx_out);
}

// ctx out
BlsctRetVal* deserialize_ctx_out(const char* hex)
{
    if (hex == nullptr) return blsct_err(BLSCT_FAILURE);
    CTxOut* ctx_out = nullptr;

    try {
        std::vector<uint8_t> vec;
        if (!TryParseHexWrap(std::string(hex), vec)) {
            return blsct_err(BLSCT_FAILURE);
        }

        ctx_out = new CTxOut();
        DataStream st{vec};
        st >> *ctx_out;
        // A CTxOut has no length prefix of its own, so bytes left over mean
        // the hex was not exactly one output.
        if (!st.empty()) {
            delete ctx_out;
            return blsct_err(BLSCT_DESER_FAILED);
        }
    } catch (const std::exception&) {
        delete ctx_out;
        return blsct_err(BLSCT_DESER_FAILED);
    }

    // the object will be deleted after use. the size will not be used
    return blsct_succ(ctx_out, 0);
}

void delete_ctx_out(void* vp_ctx_out)
{
    if (vp_ctx_out == nullptr) return;
    delete static_cast<CTxOut*>(vp_ctx_out);
}

const char* serialize_ctx_out(const void* vp_ctx_out)
{
    RETURN_RET_VAL_IF_NULL(vp_ctx_out, nullptr);
    return SerializeSerializableObject(*static_cast<const CTxOut*>(vp_ctx_out));
}

bool are_ctx_out_equal(const void* vp_a, const void* vp_b)
{
    auto* a = static_cast<const CTxOut*>(vp_a);
    auto* b = static_cast<const CTxOut*>(vp_b);
    return *a == *b;
}

uint64_t get_ctx_out_value(const void* vp_ctx_out)
{
    auto* ctx_out = static_cast<const CTxOut*>(vp_ctx_out);
    return ctx_out->nValue;
}

const BlsctScript* get_ctx_out_script_pub_key(const void* vp_ctx_out)
{
    auto* ctx_out = static_cast<const CTxOut*>(vp_ctx_out);
    if (ctx_out == nullptr) return nullptr;
    return CopyScriptBytes(ctx_out->scriptPubKey);
}

const char* get_ctx_out_script_pub_key_hex(const void* vp_ctx_out)
{
    auto* ctx_out = static_cast<const CTxOut*>(vp_ctx_out);
    if (ctx_out == nullptr) return nullptr;
    return SerializeToHex(ctx_out->scriptPubKey.data(), ctx_out->scriptPubKey.size());
}

const BlsctPoint* get_ctx_out_spending_key(const void* vp_ctx_out)
{
    auto* ctx_out = static_cast<const CTxOut*>(vp_ctx_out);
    auto copy = static_cast<BlsctPoint*>(malloc(POINT_SIZE));
    auto org = ctx_out->blsctData.spendingKey.GetVch();
    std::memcpy(copy, &org[0], POINT_SIZE);
    return copy;
}

const BlsctPoint* get_ctx_out_ephemeral_key(const void* vp_ctx_out)
{
    auto* ctx_out = static_cast<const CTxOut*>(vp_ctx_out);
    auto copy = static_cast<BlsctPoint*>(malloc(POINT_SIZE));
    auto org = ctx_out->blsctData.ephemeralKey.GetVch();
    std::memcpy(copy, &org[0], POINT_SIZE);
    return copy;
}

const BlsctPoint* get_ctx_out_blinding_key(const void* vp_ctx_out)
{
    auto* ctx_out = static_cast<const CTxOut*>(vp_ctx_out);
    auto copy = static_cast<BlsctPoint*>(malloc(POINT_SIZE));
    auto org = ctx_out->blsctData.blindingKey.GetVch();
    std::memcpy(copy, &org[0], POINT_SIZE);
    return copy;
}

const BlsctRetVal* get_ctx_out_range_proof(const void* vp_ctx_out)
{
    auto* ctx_out = static_cast<const CTxOut*>(vp_ctx_out);
    DataStream st{};
    ctx_out->blsctData.rangeProof.Serialize(st);
    auto copy = static_cast<BlsctRangeProof*>(malloc(st.size()));
    std::memcpy(copy, st.data(), st.size());
    return blsct_succ(copy, st.size());
    ;
};

uint16_t get_ctx_out_view_tag(const void* vp_ctx_out)
{
    auto* ctx_out = static_cast<const CTxOut*>(vp_ctx_out);
    return ctx_out->blsctData.viewTag;
}

const BlsctTokenId* get_ctx_out_token_id(const void* vp_ctx_out)
{
    auto* ctx_out = static_cast<const CTxOut*>(vp_ctx_out);
    auto copy = static_cast<BlsctTokenId*>(malloc(TOKEN_ID_SIZE));
    std::memcpy(copy, &ctx_out->tokenId, TOKEN_ID_SIZE);
    return copy;
}

BlsctRetVal* get_ctx_out_vector_predicate(const void* vp_ctx_out)
{
    auto* ctx_out = static_cast<const CTxOut*>(vp_ctx_out);
    auto& pred = ctx_out->predicate;
    MALLOC_BYTES(uint8_t, buf, pred.size());
    RETURN_IF_MEM_ALLOC_FAILED(buf)

    std::memcpy(buf, pred.data(), pred.size());
    return blsct_succ(buf, pred.size());
}

// delegators of blsct/wallet/helpers
uint64_t calc_view_tag(
    const BlsctPubKey* blsct_blinding_pub_key,
    const BlsctScalar* blsct_view_key)
{
    blsct::PublicKey blinding_pub_key;
    UNSERIALIZE_FROM_BYTE_ARRAY_WITH_STREAM(blsct_blinding_pub_key, PUBLIC_KEY_SIZE, blinding_pub_key);

    Scalar view_key;
    UNSERIALIZE_FROM_BYTE_ARRAY_WITH_STREAM(blsct_view_key, SCALAR_SIZE, view_key);

    return blsct::CalculateViewTag(
        blinding_pub_key.GetG1Point(),
        view_key);
}

BlsctPoint* calc_nonce(
    const BlsctPubKey* blsct_blinding_pub_key,
    const BlsctScalar* blsct_view_key)
{
    blsct::PublicKey blinding_pub_key;
    UNSERIALIZE_FROM_BYTE_ARRAY_WITH_STREAM(blsct_blinding_pub_key, PUBLIC_KEY_SIZE, blinding_pub_key);

    Scalar view_key;
    UNSERIALIZE_FROM_BYTE_ARRAY_WITH_STREAM(blsct_view_key, SCALAR_SIZE, view_key);

    auto nonce = blsct::CalculateNonce(
        blinding_pub_key.GetG1Point(),
        view_key);
    BlsctPoint* blsct_nonce = static_cast<BlsctPoint*>(
        malloc(POINT_SIZE));
    SERIALIZE_AND_COPY(nonce, blsct_nonce);

    return blsct_nonce;
}

// delegators of blsct/wallet/delegation
bool is_stake_delegation_data(const uint8_t* data, const size_t data_len)
{
    if (data == nullptr) return false;
    return blsct::delegation::IsDelegationData(std::vector<unsigned char>(data, data + data_len));
}

BlsctRetVal* build_stake_delegation_data(
    const uint64_t value,
    const BlsctScalar* gamma,
    const char* reward_address,
    const BlsctPoint* delegate_key,
    const BlsctPoint* nonce)
{
    RETURN_RET_VAL_IF_NULL(gamma, blsct_err(BLSCT_FAILURE));
    RETURN_RET_VAL_IF_NULL(reward_address, blsct_err(BLSCT_FAILURE));
    RETURN_RET_VAL_IF_NULL(delegate_key, blsct_err(BLSCT_FAILURE));
    RETURN_RET_VAL_IF_NULL(nonce, blsct_err(BLSCT_FAILURE));

    blsct::delegation::DelegationInfo info;
    if (!AmountFromUint64Checked(value, info.value)) {
        return blsct_err(BLSCT_VALUE_OUTSIDE_THE_RANGE);
    }

    std::optional<std::vector<unsigned char>> data;
    try {
        UNSERIALIZE_FROM_BYTE_ARRAY_WITH_STREAM(gamma, SCALAR_SIZE, info.gamma);
        info.rewardAddress = reward_address;

        blsct::delegation::DelegationRequest request;
        UNSERIALIZE_FROM_BYTE_ARRAY_WITH_STREAM(delegate_key, POINT_SIZE, request.delegateKey);
        request.rewardAddress = info.rewardAddress;

        Point nonce_point;
        UNSERIALIZE_FROM_BYTE_ARRAY_WITH_STREAM(nonce, POINT_SIZE, nonce_point);

        data = EncryptStakeDelegation(info, request, nonce_point);
    } catch (const std::exception&) {
        return blsct_err(BLSCT_DESER_FAILED);
    }
    if (!data.has_value()) {
        return blsct_err(BLSCT_FAILURE);
    }

    MALLOC_BYTES(uint8_t, buf, data->size());
    RETURN_ERR_IF_MEM_ALLOC_FAILED(buf);
    std::memcpy(buf, data->data(), data->size());
    return blsct_succ(buf, data->size());
}

BlsctRetVal* recover_stake_delegation_owner_info(
    const uint8_t* data,
    const size_t data_len,
    const BlsctPoint* nonce)
{
    RETURN_RET_VAL_IF_NULL(data, blsct_err(BLSCT_FAILURE));
    RETURN_RET_VAL_IF_NULL(nonce, blsct_err(BLSCT_FAILURE));

    std::optional<blsct::delegation::DelegationRequest> request;
    try {
        Point nonce_point;
        UNSERIALIZE_FROM_BYTE_ARRAY_WITH_STREAM(nonce, POINT_SIZE, nonce_point);
        request = blsct::delegation::RecoverOwnerInfo(std::vector<unsigned char>(data, data + data_len), nonce_point);
    } catch (const std::exception&) {
        return blsct_err(BLSCT_DESER_FAILED);
    }
    if (!request.has_value()) {
        return blsct_err(BLSCT_FAILURE);
    }

    MALLOC_BYTES(BlsctStakeDelegationOwnerInfo, owner_info, sizeof(BlsctStakeDelegationOwnerInfo));
    RETURN_ERR_IF_MEM_ALLOC_FAILED(owner_info);
    SERIALIZE_AND_COPY(request->delegateKey, owner_info->delegate_key);
    owner_info->reward_address = const_cast<char*>(StrToAllocCStr(request->rewardAddress));
    if (owner_info->reward_address == nullptr) {
        free(owner_info);
        return blsct_err(BLSCT_MEM_ALLOC_FAILED);
    }
    return blsct_succ(owner_info, sizeof(BlsctStakeDelegationOwnerInfo));
}

void delete_stake_delegation_owner_info(void* vp_owner_info)
{
    if (vp_owner_info == nullptr) return;
    auto* owner_info = static_cast<BlsctStakeDelegationOwnerInfo*>(vp_owner_info);
    free(owner_info->reward_address);
    free(owner_info);
}

// double public key
BlsctRetVal* gen_double_pub_key(
    const BlsctPubKey* blsct_pk1,
    const BlsctPubKey* blsct_pk2)
{
    auto blsct_pk1_u8 = U8C(blsct_pk1);
    auto blsct_pk2_u8 = U8C(blsct_pk2);

    blsct::PublicKey pk1, pk2;
    std::vector<uint8_t> blsct_pk1_vec{
        blsct_pk1_u8,
        blsct_pk1_u8 + blsct::PublicKey::SIZE};
    std::vector<uint8_t> blsct_pk2_vec{
        blsct_pk2_u8,
        blsct_pk2_u8 + blsct::PublicKey::SIZE};
    pk1.SetVch(blsct_pk1_vec);
    pk2.SetVch(blsct_pk2_vec);

    MALLOC_BYTES(BlsctDoublePubKey, blsct_dpk, DOUBLE_PUBLIC_KEY_SIZE);
    RETURN_ERR_IF_MEM_ALLOC_FAILED(blsct_dpk);
    blsct::DoublePublicKey dpk(pk1, pk2);
    SERIALIZE_AND_COPY(dpk, blsct_dpk);

    return blsct_succ(blsct_dpk, sizeof(BlsctDoublePubKey));
}

BlsctRetVal* dpk_to_sub_addr(
    const BlsctDoublePubKey* blsct_dpk)
{
    // unserialize double public key
    blsct::DoublePublicKey dpk;
    UNSERIALIZE_FROM_BYTE_ARRAY_WITH_STREAM(
        blsct_dpk, DOUBLE_PUBLIC_KEY_SIZE, dpk);

    // create sub address from dpk
    blsct::SubAddress sub_addr(dpk);

    // allocate memory for serialized sub address
    MALLOC_BYTES(BlsctSubAddr, blsct_sub_addr, SUB_ADDR_SIZE);
    RETURN_IF_MEM_ALLOC_FAILED(blsct_sub_addr);

    // serialize sub address
    SERIALIZE_AND_COPY_WITH_STREAM(sub_addr, blsct_sub_addr);

    return blsct_succ(blsct_sub_addr, sizeof(blsct::SubAddress));
}

BlsctDoublePubKey* sub_addr_to_dpk(
    const BlsctSubAddr* blsct_sub_addr
) {
    // unserialize sub address
    blsct::SubAddress sub_addr;
    UNSERIALIZE_FROM_BYTE_ARRAY_WITH_STREAM(
        blsct_sub_addr, SUB_ADDR_SIZE, sub_addr
    );

    // allocate memory for serialized double public key
    MALLOC_BYTES(BlsctDoublePubKey, blsct_dpk, DOUBLE_PUBLIC_KEY_SIZE);
    RETURN_IF_MEM_ALLOC_FAILED(blsct_dpk);

    blsct::DoublePublicKey dpk = sub_addr.GetKeys();

    // serialize double public key
    SERIALIZE_AND_COPY_WITH_STREAM(dpk, blsct_dpk);

    return blsct_dpk;
}

BlsctDoublePubKey* gen_dpk_with_keys_acct_addr(
    const BlsctScalar* blsct_view_key,
    const BlsctPubKey* blsct_spending_pub_key,
    const int64_t account,
    const uint64_t address)
{
    try {
    Scalar view_key;
    UNSERIALIZE_FROM_BYTE_ARRAY_WITH_STREAM(blsct_view_key, SCALAR_SIZE, view_key);

    blsct::PublicKey spending_pub_key;
    UNSERIALIZE_FROM_BYTE_ARRAY_WITH_STREAM(blsct_spending_pub_key, PUBLIC_KEY_SIZE, spending_pub_key);

    blsct::SubAddressIdentifier sub_addr_id{account, address};
    blsct::SubAddress sub_addr(view_key, spending_pub_key, sub_addr_id);

    auto dpk = std::get<blsct::DoublePublicKey>(sub_addr.GetDestination());
    BlsctDoublePubKey* blsct_dpk = static_cast<BlsctDoublePubKey*>(
        malloc(DOUBLE_PUBLIC_KEY_SIZE));
    if (blsct_dpk == nullptr) return nullptr;
    SERIALIZE_AND_COPY_WITH_STREAM(dpk, blsct_dpk);

    return blsct_dpk;
    } catch (const std::exception&) {
        return nullptr;
    }
}

const char* serialize_dpk(const BlsctDoublePubKey* blsct_dpk)
{
    return SerializeToHex(*blsct_dpk, DOUBLE_PUBLIC_KEY_SIZE);
}

BlsctRetVal* deserialize_dpk(const char* hex)
{
    BlsctDoublePubKey* blsct_dpk = static_cast<BlsctDoublePubKey*>(
        DeserializeFromHex(hex, DOUBLE_PUBLIC_KEY_SIZE));
    if (blsct_dpk == nullptr) return blsct_err(BLSCT_DESER_FAILED);
    return blsct_succ(blsct_dpk, DOUBLE_PUBLIC_KEY_SIZE);
}

// key id
BlsctKeyId* calc_key_id(
    const BlsctPubKey* blsct_blinding_pub_key,
    const BlsctPubKey* blsct_spending_pub_key,
    const BlsctScalar* blsct_view_key)
{
    blsct::PublicKey blinding_pub_key;
    UNSERIALIZE_FROM_BYTE_ARRAY_WITH_STREAM(blsct_blinding_pub_key, PUBLIC_KEY_SIZE, blinding_pub_key);

    blsct::PublicKey spending_pub_key;
    UNSERIALIZE_FROM_BYTE_ARRAY_WITH_STREAM(blsct_spending_pub_key, PUBLIC_KEY_SIZE, spending_pub_key);

    Scalar view_key;
    UNSERIALIZE_FROM_BYTE_ARRAY_WITH_STREAM(blsct_view_key, SCALAR_SIZE, view_key);

    auto key_id = blsct::CalculateHashId(
        blinding_pub_key.GetG1Point(),
        spending_pub_key.GetG1Point(),
        view_key);
    BlsctKeyId* blsct_key_id = static_cast<BlsctKeyId*>(
        malloc(KEY_ID_SIZE));
    SERIALIZE_AND_COPY_WITH_STREAM(key_id, blsct_key_id);

    return blsct_key_id;
}

const char* serialize_key_id(
    const BlsctKeyId* blsct_key_id)
{
    return SerializeToHex(*blsct_key_id, KEY_ID_SIZE);
}

BlsctRetVal* deserialize_key_id(const char* hex)
{
    BlsctKeyId* blsct_key_id = static_cast<BlsctKeyId*>(
        DeserializeFromHex(hex, KEY_ID_SIZE));
    if (blsct_key_id == nullptr) return blsct_err(BLSCT_DESER_FAILED);
    return blsct_succ(blsct_key_id, KEY_ID_SIZE);
}

// out point
BlsctRetVal* gen_out_point(
    const char* ctx_id_c_str)
{
    if (ctx_id_c_str == nullptr) return blsct_err(BLSCT_FAILURE);
    // Constructing std::string(ptr, CTX_ID_STR_LEN) would read 64 bytes
    // unconditionally — past the end of a shorter caller string. Take the
    // NUL-terminated length and require exactly one hex txid.
    const std::string ctx_id_str(ctx_id_c_str);
    if (ctx_id_str.size() != CTX_ID_STR_LEN || !IsHex(ctx_id_str)) {
        return blsct_err(BLSCT_FAILURE);
    }

    MALLOC_BYTES(BlsctOutPoint, blsct_out_point, OUT_POINT_SIZE);
    RETURN_IF_MEM_ALLOC_FAILED(blsct_out_point);

    auto ctx_id = TxidFromString(ctx_id_str);
    COutPoint out_point{ctx_id};

    SERIALIZE_AND_COPY_WITH_STREAM(
        out_point,
        blsct_out_point);
    return blsct_succ(blsct_out_point, OUT_POINT_SIZE);
}

const char* serialize_out_point(const BlsctOutPoint* blsct_out_point)
{
    return SerializeToHex(*blsct_out_point, OUT_POINT_SIZE);
}

BlsctRetVal* deserialize_out_point(const char* hex)
{
    BlsctOutPoint* blsct_out_point =
        static_cast<BlsctOutPoint*>(DeserializeFromHex(hex, OUT_POINT_SIZE));
    if (blsct_out_point == nullptr) return blsct_err(BLSCT_DESER_FAILED);
    return blsct_succ(blsct_out_point, OUT_POINT_SIZE);
}

// point
BlsctRetVal* gen_base_point() {
    MALLOC_BYTES(BlsctPoint, blsct_point, POINT_SIZE);
    RETURN_IF_MEM_ALLOC_FAILED(blsct_point);

    auto x = Point::GetBasePoint();
    SERIALIZE_AND_COPY(x, blsct_point);

    return blsct_succ(blsct_point, POINT_SIZE);
}

BlsctRetVal* gen_random_point() {
    MALLOC_BYTES(BlsctPoint, blsct_point, POINT_SIZE);
    RETURN_IF_MEM_ALLOC_FAILED(blsct_point);

    auto x = Point::Rand();
    SERIALIZE_AND_COPY(x, blsct_point);

    return blsct_succ(blsct_point, POINT_SIZE);
}

const char* serialize_point(const BlsctPoint* blsct_point)
{
    Point point;
    UNSERIALIZE_FROM_BYTE_ARRAY_WITH_STREAM(blsct_point, POINT_SIZE, point);
    auto ser_point = point.GetVch();
    auto hex = HexStr(ser_point);

    return StrToAllocCStr(hex);
}

BlsctRetVal* deserialize_point(const char* hex)
{
    std::vector<uint8_t> vec;
    if (!TryParseHexWrap(hex, vec)) {
        return blsct_err(BLSCT_FAILURE);
    }
    Point point;
    if (!point.SetVch(vec)) {
        return blsct_err(BLSCT_DESER_FAILED);
    }

    MALLOC_BYTES(BlsctPoint, blsct_point, POINT_SIZE);
    RETURN_ERR_IF_MEM_ALLOC_FAILED(blsct_point);
    SERIALIZE_AND_COPY(point, blsct_point);

    return blsct_succ(blsct_point, POINT_SIZE);
}

int are_point_equal(const BlsctPoint* blsct_a, const BlsctPoint* blsct_b)
{
    if (blsct_a == nullptr || blsct_b == nullptr) {
        return 0;
    }
    Point a, b;
    UNSERIALIZE_FROM_BYTE_ARRAY_WITH_STREAM(blsct_a, POINT_SIZE, a);
    UNSERIALIZE_FROM_BYTE_ARRAY_WITH_STREAM(blsct_b, POINT_SIZE, b);
    return a == b ? 1 : 0;
}

BlsctPoint* scalar_muliply_point(
    const BlsctPoint* blsct_point,
    const BlsctScalar* blsct_scalar
) {
    Point p;
    UNSERIALIZE_FROM_BYTE_ARRAY_WITH_STREAM(blsct_point, POINT_SIZE, p);

    Scalar s;
    UNSERIALIZE_FROM_BYTE_ARRAY_WITH_STREAM(blsct_scalar, SCALAR_SIZE, s);

    Point sp = p * s;

    MALLOC_BYTES(BlsctPoint, blsct_sp, POINT_SIZE);
    if (blsct_sp == nullptr) return nullptr;
    SERIALIZE_AND_COPY(sp, blsct_sp);

    return blsct_sp;
}

const char* point_to_str(const BlsctPoint* blsct_point) {
    Point point;
    UNSERIALIZE_FROM_BYTE_ARRAY_WITH_STREAM(blsct_point, POINT_SIZE, point);
    auto str = point.GetString();
    return StrToAllocCStr(str);
}

BlsctPoint* point_from_scalar(const BlsctScalar* blsct_scalar)
{
    Scalar scalar;
    UNSERIALIZE_FROM_BYTE_ARRAY_WITH_STREAM(blsct_scalar, SCALAR_SIZE, scalar);

    Point g = Point::GetBasePoint();
    Point point = g * scalar;

    MALLOC_BYTES(BlsctPoint, blsct_point, POINT_SIZE);
    if (blsct_point == nullptr) return nullptr;
    SERIALIZE_AND_COPY(point, blsct_point);

    return blsct_point;
}

bool is_valid_point(
    const BlsctPoint* blsct_point)
{
    Point point;
    UNSERIALIZE_FROM_BYTE_ARRAY_WITH_STREAM(blsct_point, POINT_SIZE, point);

    return point.IsValid();
}

// public key
BlsctRetVal* gen_random_public_key()
{
    auto vec = Point::Rand().GetVch();
    blsct::PublicKey pub_key(vec);

    MALLOC_BYTES(BlsctPubKey, blsct_pub_key, PUBLIC_KEY_SIZE);
    RETURN_IF_MEM_ALLOC_FAILED(blsct_pub_key);
    SERIALIZE_AND_COPY(pub_key, blsct_pub_key);

    return blsct_succ(blsct_pub_key, PUBLIC_KEY_SIZE);
}

BlsctPoint* get_public_key_point(const BlsctPubKey* blsct_pub_key)
{
    blsct::PublicKey pub_key;
    UNSERIALIZE_FROM_BYTE_ARRAY_WITH_STREAM(blsct_pub_key, PUBLIC_KEY_SIZE, pub_key);
    auto point = pub_key.GetG1Point();

    MALLOC_BYTES(BlsctPoint, blsct_point, POINT_SIZE);
    RETURN_IF_MEM_ALLOC_FAILED(blsct_point);
    SERIALIZE_AND_COPY(point, blsct_point);

    return blsct_point;
}

BlsctPubKey* point_to_public_key(const BlsctPoint* blsct_point)
{
    Point point;
    UNSERIALIZE_FROM_BYTE_ARRAY_WITH_STREAM(blsct_point, POINT_SIZE, point);
    blsct::PublicKey pub_key(point);

    MALLOC_BYTES(BlsctPubKey, blsct_pub_key, PUBLIC_KEY_SIZE);
    RETURN_IF_MEM_ALLOC_FAILED(blsct_pub_key);
    SERIALIZE_AND_COPY(pub_key, blsct_pub_key);

    return blsct_pub_key;
}

const char* serialize_public_key(const BlsctPubKey* blsct_pubkey)
{
    blsct::PublicKey pubkey;

    UNSERIALIZE_FROM_BYTE_ARRAY_WITH_STREAM(blsct_pubkey, PUBLIC_KEY_SIZE, pubkey);
    auto ser_pubkey = pubkey.GetVch();
    auto hex = HexStr(ser_pubkey);

    return StrToAllocCStr(hex);
}

BlsctRetVal* deserialize_public_key(const char* hex)
{
    std::vector<uint8_t> vec;
    if (!TryParseHexWrap(hex, vec)) {
        return blsct_err(BLSCT_FAILURE);
    }
    blsct::PublicKey pubkey;
    if (!pubkey.SetVch(vec)) {
        return blsct_err(BLSCT_DESER_FAILED);
    }

    MALLOC_BYTES(BlsctPubKey, blsct_pubkey, PUBLIC_KEY_SIZE);
    RETURN_ERR_IF_MEM_ALLOC_FAILED(blsct_pubkey);
    SERIALIZE_AND_COPY(pubkey, blsct_pubkey);

    return blsct_succ(blsct_pubkey, PUBLIC_KEY_SIZE);
}

// range proof
BlsctRetVal* build_range_proof(
    const void* vp_uint64_vec,
    const BlsctPoint* blsct_nonce,
    const char* blsct_msg,
    const size_t msg_len,
    const BlsctTokenId* blsct_token_id)
{
    if (blsct_msg == nullptr && msg_len != 0) {
        return blsct_err(BLSCT_FAILURE);
    }
    // The message is recovered as a C string (get_amount_recovery_result_msg),
    // so an embedded NUL would silently truncate it. Reject it instead.
    if (msg_len != 0 && std::memchr(blsct_msg, '\0', msg_len) != nullptr) {
        return blsct_err(BLSCT_FAILURE);
    }

    try {
        auto uint64_vec = static_cast<const std::vector<uint64_t>*>(vp_uint64_vec);
        // uint64_t to Scalar
        Scalars vs;
        for (uint64_t v : *uint64_vec) {
            if (v > INT64_MAX) {
                return blsct_err(BLSCT_VALUE_OUTSIDE_THE_RANGE);
            }
            Blst::Scalar x(static_cast<int64_t>(v));
            vs.Add(x);
        }

        // blsct_nonce to nonce
        Blst::Point nonce = Blst::Point::GetBasePoint();
        auto blsct_nonce_u8 = U8C(blsct_nonce);
        std::vector<uint8_t> ser_point(
            blsct_nonce_u8, blsct_nonce_u8 + POINT_SIZE);
        nonce.SetVch(ser_point);

        // blsct_message to message
        const auto* msg_u8 = reinterpret_cast<const uint8_t*>(blsct_msg);
        std::vector<uint8_t> msg_vec(msg_u8, msg_u8 + msg_len);

        // blsct_token_id to token_id
        TokenId token_id;
        auto blsct_token_id_u8 = U8C(blsct_token_id);
        UNSERIALIZE_FROM_BYTE_ARRAY_WITH_STREAM(blsct_token_id_u8, TOKEN_ID_SIZE, token_id);

        // range_proof to blsct_range_proof
        // Emit the v2 transcript: verify_range_proofs is v2-only (a proof
        // under the unsound legacy transcript is refused there), and every
        // network is at/above its transcript-v2 activation height. The blst
        // migration (74e2a36d2f) dropped these two arguments, which made every
        // proof built through this entry point fail its own verifier.
        auto range_proof = g_rpl->Prove(
            vs,
            nonce,
            msg_vec,
            token_id,
            /*minValue=*/0,
            /*transcript_v2=*/true);
        DataStream size_st{};
        range_proof.Serialize(size_st);
        size_t range_proof_size = size_st.size();

        MALLOC_BYTES(BlsctRangeProof, blsct_range_proof, range_proof_size);
        RETURN_ERR_IF_MEM_ALLOC_FAILED(blsct_range_proof);
        SERIALIZE_AND_COPY_WITH_STREAM(range_proof, blsct_range_proof);

        return blsct_succ(blsct_range_proof, range_proof_size);

    } catch (...) {
    }

    return blsct_err(BLSCT_EXCEPTION);
}

BlsctBoolRetVal* verify_range_proofs(
    const void* vp_range_proofs)
{
    try {
        auto range_proofs = static_cast<const std::vector<bulletproofs_plus::RangeProof<Blst>>*>(vp_range_proofs);

        auto seeds_for = [&](bool transcript_v2) {
            std::vector<bulletproofs_plus::RangeProofWithSeed<Blst>> seeds;
            seeds.reserve(range_proofs->size());
            for (const auto& rp : *range_proofs) {
                bulletproofs_plus::RangeProofWithSeed<Blst> s(rp);
                s.transcript_v2 = transcript_v2;
                seeds.push_back(s);
            }
            return seeds;
        };

        // v2 only. This entry point has no version context, so accepting a proof
        // under whichever transcript happens to verify it would let a proof
        // forged under the unsound legacy (v1) transcript verify true -- the same
        // downgrade the balance-proof version floor closes. Refuse v1 here; a
        // caller that wants to check a v1 proof deliberately must use
        // verify_range_proofs_with_transcript(..., /*transcript_v2=*/false).
        return blsct_succ_bool(g_rpl->Verify(seeds_for(/*transcript_v2=*/true)));

    } catch (...) {
    }

    return blsct_err_bool(BLSCT_EXCEPTION);
}

BlsctBoolRetVal* verify_range_proofs_with_transcript(
    const void* vp_range_proofs,
    const bool transcript_v2)
{
    try {
        auto range_proofs = static_cast<const std::vector<bulletproofs_plus::RangeProof<Blst>>*>(vp_range_proofs);

        std::vector<bulletproofs_plus::RangeProofWithSeed<Blst>> seeds;
        seeds.reserve(range_proofs->size());
        for (const auto& rp : *range_proofs) {
            bulletproofs_plus::RangeProofWithSeed<Blst> s(rp);
            s.transcript_v2 = transcript_v2;
            seeds.push_back(s);
        }
        return blsct_succ_bool(g_rpl->Verify(seeds));

    } catch (...) {
    }

    return blsct_err_bool(BLSCT_EXCEPTION);
}

#define DEFINE_RANGE_PROOF_POINT_GETTER(field)                                                                   \
    BlsctPoint* get_range_proof_##field(const BlsctRangeProof* blsct_range_proof, const size_t range_proof_size) \
    {                                                                                                            \
        try {                                                                                                    \
            bulletproofs_plus::RangeProof<Blst> range_proof;                                                      \
            UNSERIALIZE_AND_COPY_WITH_STREAM(blsct_range_proof, range_proof_size, range_proof);                  \
            auto copy = static_cast<BlsctPoint*>(malloc(POINT_SIZE));                                            \
            if (copy == nullptr) return nullptr;                                                                 \
            auto org = range_proof.field.GetVch();                                                               \
            std::memcpy(copy, &org[0], POINT_SIZE);                                                              \
            return copy;                                                                                         \
        } catch (const std::exception&) {                                                                        \
            return nullptr;                                                                                      \
        }                                                                                                        \
    }

DEFINE_RANGE_PROOF_POINT_GETTER(A)
DEFINE_RANGE_PROOF_POINT_GETTER(A_wip)
DEFINE_RANGE_PROOF_POINT_GETTER(B)

#undef DEFINE_RANGE_PROOF_POINT_GETTER

#define DEFINE_RANGE_PROOF_SCALAR_GETTER(field)                                                                   \
    BlsctScalar* get_range_proof_##field(const BlsctRangeProof* blsct_range_proof, const size_t range_proof_size) \
    {                                                                                                             \
        try {                                                                                                     \
            bulletproofs_plus::RangeProof<Blst> range_proof;                                                       \
            UNSERIALIZE_AND_COPY_WITH_STREAM(blsct_range_proof, range_proof_size, range_proof);                   \
            auto copy = static_cast<BlsctScalar*>(malloc(SCALAR_SIZE));                                           \
            if (copy == nullptr) return nullptr;                                                                  \
            auto org = range_proof.field.GetVch();                                                                \
            std::memcpy(copy, &org[0], SCALAR_SIZE);                                                              \
            return copy;                                                                                          \
        } catch (const std::exception&) {                                                                         \
            return nullptr;                                                                                       \
        }                                                                                                         \
    }

DEFINE_RANGE_PROOF_SCALAR_GETTER(r_prime)
DEFINE_RANGE_PROOF_SCALAR_GETTER(s_prime)
DEFINE_RANGE_PROOF_SCALAR_GETTER(delta_prime)
DEFINE_RANGE_PROOF_SCALAR_GETTER(alpha_hat)
DEFINE_RANGE_PROOF_SCALAR_GETTER(tau_x)

#undef DEFINE_RANGE_PROOF_SCALAR_GETTER

const char* serialize_range_proof(
    const BlsctRangeProof* blsct_range_proof,
    const size_t range_proof_size)
{
    return SerializeToHex(blsct_range_proof, range_proof_size);
}

BlsctRetVal* deserialize_range_proof(
    const char* hex,
    const size_t range_proof_size)
{
    BlsctRangeProof* blsct_range_proof =
        static_cast<BlsctRangeProof*>(DeserializeFromHex(hex, range_proof_size));
    if (blsct_range_proof == nullptr) return blsct_err(BLSCT_DESER_FAILED);
    return blsct_succ(blsct_range_proof, range_proof_size);
}

void* create_range_proof_vec()
{
    auto vec = new (std::nothrow) std::vector<bulletproofs_plus::RangeProof<Blst>>;
    HANDLE_MEM_ALLOC_FAILURE(vec);
    return static_cast<void*>(vec);
}

void add_to_range_proof_vec(
    void* vp_range_proofs,
    const BlsctRangeProof* blsct_range_proof,
    size_t blsct_range_proof_size)
{
    try {
        auto range_proofs = static_cast<std::vector<bulletproofs_plus::RangeProof<Blst>>*>(vp_range_proofs);
        if (range_proofs == nullptr || blsct_range_proof == nullptr) return;
        // unserialize range proof; Unserialize throws ios_base::failure on
        // truncated/malformed bytes — must not escape extern "C"
        bulletproofs_plus::RangeProof<Blst> range_proof;

        DataStream st{};
        for (size_t i = 0; i < blsct_range_proof_size; ++i) {
            st << blsct_range_proof[i];
        }
        range_proof.Unserialize(st);

        // and move to the vector
        range_proofs->push_back(std::move(range_proof));
    } catch (const std::exception&) {
        return;
    }
}

void delete_range_proof_vec(const void* vp_range_proofs)
{
    if (vp_range_proofs == nullptr) return;
    auto range_proofs = static_cast<const std::vector<bulletproofs_plus::RangeProof<Blst>>*>(vp_range_proofs);
    delete range_proofs;
}

// scalar
BlsctRetVal* gen_random_scalar() {
    MALLOC_BYTES(BlsctScalar, blsct_scalar, SCALAR_SIZE);
    RETURN_IF_MEM_ALLOC_FAILED(blsct_scalar);

    auto x = Scalar::Rand(true);
    SERIALIZE_AND_COPY(x, blsct_scalar);

    return blsct_succ(blsct_scalar, SCALAR_SIZE);
}

BlsctRetVal* gen_scalar(
    const uint64_t n)
{
    Scalar scalar(n);
    MALLOC_BYTES(BlsctScalar, blsct_scalar, SCALAR_SIZE);
    RETURN_IF_MEM_ALLOC_FAILED(blsct_scalar);
    SERIALIZE_AND_COPY(scalar, blsct_scalar);

    return blsct_succ(blsct_scalar, SCALAR_SIZE);
}

uint64_t scalar_to_uint64(const BlsctScalar* blsct_scalar)
{
    Scalar scalar;
    UNSERIALIZE_FROM_BYTE_ARRAY_WITH_STREAM(blsct_scalar, SCALAR_SIZE, scalar);
    return scalar.GetUint64();
}

const char* serialize_scalar(const BlsctScalar* blsct_scalar)
{
    Scalar scalar;
    UNSERIALIZE_FROM_BYTE_ARRAY_WITH_STREAM(blsct_scalar, SCALAR_SIZE, scalar);
    auto hex = scalar.GetString();
    return StrToAllocCStr(hex);
}

BlsctRetVal* deserialize_scalar(const char* hex)
{
    std::vector<uint8_t> vec;
    if (!TryParseHexWrap(hex, vec)) {
        return blsct_err(BLSCT_FAILURE);
    }
    Scalar scalar;
    scalar.SetVch(vec);

    MALLOC_BYTES(BlsctScalar, blsct_scalar, SCALAR_SIZE);
    RETURN_ERR_IF_MEM_ALLOC_FAILED(blsct_scalar);
    SERIALIZE_AND_COPY(scalar, blsct_scalar);

    return blsct_succ(blsct_scalar, SCALAR_SIZE);
}

int are_scalar_equal(const BlsctScalar* blsct_a, const BlsctScalar* blsct_b)
{
    if (blsct_a == nullptr || blsct_b == nullptr) {
        return 0;
    }
    Scalar a, b;
    UNSERIALIZE_FROM_BYTE_ARRAY_WITH_STREAM(blsct_a, SCALAR_SIZE, a);
    UNSERIALIZE_FROM_BYTE_ARRAY_WITH_STREAM(blsct_b, SCALAR_SIZE, b);
    return a == b ? 1 : 0;
}

const char* scalar_to_str(const BlsctScalar* blsct_scalar)
{
    Scalar scalar;
    UNSERIALIZE_FROM_BYTE_ARRAY_WITH_STREAM(blsct_scalar, SCALAR_SIZE, scalar);
    auto str = scalar.GetString(10);
    return StrToAllocCStr(str);
}

BlsctPubKey* scalar_to_pub_key(
    const BlsctScalar* blsct_scalar)
{
    Scalar scalar;
    UNSERIALIZE_FROM_BYTE_ARRAY_WITH_STREAM(
        blsct_scalar, SCALAR_SIZE, scalar);
    auto priv_key = blsct::PrivateKey(scalar);
    auto pub_key = priv_key.GetPublicKey();

    BlsctPubKey* blsct_pub_key = static_cast<BlsctPubKey*>(
        malloc(PUBLIC_KEY_SIZE));
    SERIALIZE_AND_COPY(pub_key, blsct_pub_key);
    return blsct_pub_key;
}

// script
const char* serialize_script(const BlsctScript* blsct_script)
{
    return SerializeToHex(*blsct_script, SCRIPT_SIZE);
}

BlsctRetVal* deserialize_script(const char* hex)
{
    BlsctScript* blsct_script =
        static_cast<BlsctScript*>(DeserializeFromHex(hex, SCRIPT_SIZE));
    if (blsct_script == nullptr) return blsct_err(BLSCT_DESER_FAILED);
    return blsct_succ(blsct_script, SCRIPT_SIZE);
}

const char* serialize_signature(const BlsctSignature* blsct_signature)
{
    return SerializeToHex(*blsct_signature, SIGNATURE_SIZE);
}

BlsctRetVal* deserialize_signature(const char* hex)
{
    BlsctSignature* blsct_signature =
        static_cast<BlsctSignature*>(DeserializeFromHex(hex, SIGNATURE_SIZE));
    if (blsct_signature == nullptr) return blsct_err(BLSCT_DESER_FAILED);
    return blsct_succ(blsct_signature, SIGNATURE_SIZE);
}

// signature
const BlsctSignature* sign_message(
    const BlsctScalar* blsct_priv_key,
    const char* blsct_msg,
    const size_t msg_len)
{
    if (blsct_msg == nullptr && msg_len != 0) return nullptr;

    Scalar scalar_priv_key;
    UNSERIALIZE_FROM_BYTE_ARRAY_WITH_STREAM(
        blsct_priv_key, SCALAR_SIZE, scalar_priv_key);
    auto priv_key = blsct::PrivateKey(scalar_priv_key);

    const auto* msg_u8 = reinterpret_cast<const uint8_t*>(blsct_msg);
    blsct::Message msg(msg_u8, msg_u8 + msg_len);
    blsct::Signature sig = priv_key.Sign(msg);

    BlsctSignature* blsct_sig = static_cast<BlsctSignature*>(
        malloc(SIGNATURE_SIZE));
    SERIALIZE_AND_COPY(sig, blsct_sig);

    return blsct_sig;
}

bool verify_msg_sig(
    const BlsctPubKey* blsct_pub_key,
    const char* blsct_msg,
    const size_t msg_len,
    const BlsctSignature* blsct_signature)
{
    if (blsct_msg == nullptr && msg_len != 0) return false;

    blsct::PublicKey pub_key;
    UNSERIALIZE_FROM_BYTE_ARRAY_WITH_STREAM(blsct_pub_key, PUBLIC_KEY_SIZE, pub_key);

    const auto* msg_u8 = reinterpret_cast<const uint8_t*>(blsct_msg);
    blsct::Message msg(msg_u8, msg_u8 + msg_len);

    blsct::Signature signature;
    UNSERIALIZE_FROM_BYTE_ARRAY_WITH_STREAM(blsct_signature, SIGNATURE_SIZE, signature);

    return pub_key.Verify(msg, signature);
}

// sub addr
BlsctSubAddr* derive_sub_address(
    const BlsctScalar* blsct_view_key,
    const BlsctPubKey* blsct_spending_pub_key,
    const BlsctSubAddrId* blsct_sub_addr_id)
{
    // DeriveSubAddress throws on invalid (e.g. zero) keys — firewall it.
    try {
        Scalar view_key;
        UNSERIALIZE_FROM_BYTE_ARRAY_WITH_STREAM(blsct_view_key, SCALAR_SIZE, view_key);

        blsct::PublicKey spending_pub_key;
        UNSERIALIZE_FROM_BYTE_ARRAY_WITH_STREAM(blsct_spending_pub_key, PUBLIC_KEY_SIZE, spending_pub_key);

        blsct::SubAddressIdentifier sub_addr_id;
        UNSERIALIZE_FROM_BYTE_ARRAY_WITH_STREAM(blsct_sub_addr_id, SUB_ADDR_ID_SIZE, sub_addr_id);

        auto sub_addr = blsct::DeriveSubAddress(view_key, spending_pub_key, sub_addr_id);
        BlsctSubAddr* blsct_sub_addr = static_cast<BlsctSubAddr*>(
            malloc(SUB_ADDR_SIZE));
        if (blsct_sub_addr == nullptr) return nullptr;
        SERIALIZE_AND_COPY_WITH_STREAM(sub_addr, blsct_sub_addr);

        return blsct_sub_addr;
    } catch (const std::exception&) {
        return nullptr;
    }
}

const char* serialize_sub_addr(const BlsctSubAddr* blsct_sub_addr)
{
    return SerializeToHex(*blsct_sub_addr, SUB_ADDR_SIZE);
}

BlsctRetVal* deserialize_sub_addr(const char* hex)
{
    BlsctSubAddr* blsct_sub_addr =
        static_cast<BlsctSubAddr*>(DeserializeFromHex(hex, SUB_ADDR_SIZE));
    if (blsct_sub_addr == nullptr) return blsct_err(BLSCT_DESER_FAILED);
    return blsct_succ(blsct_sub_addr, SUB_ADDR_SIZE);
}

// sub addr id
BlsctSubAddrId* gen_sub_addr_id(
    const int64_t account,
    const uint64_t address)
{
    blsct::SubAddressIdentifier sub_addr_id;
    sub_addr_id.account = account;
    sub_addr_id.address = address;

    MALLOC_BYTES(BlsctSubAddrId, blsct_sub_addr_id, SUB_ADDR_ID_SIZE);
    RETURN_IF_MEM_ALLOC_FAILED(blsct_sub_addr_id);
    SERIALIZE_AND_COPY_WITH_STREAM(sub_addr_id, blsct_sub_addr_id);

    return blsct_sub_addr_id;
}

const char* serialize_sub_addr_id(const BlsctSubAddrId* blsct_sub_addr_id)
{
    return SerializeToHex(*blsct_sub_addr_id, SUB_ADDR_ID_SIZE);
}

BlsctRetVal* deserialize_sub_addr_id(const char* hex)
{
    BlsctSubAddrId* blsct_sub_addr_id =
        static_cast<BlsctSubAddrId*>(DeserializeFromHex(hex, SUB_ADDR_ID_SIZE));
    if (blsct_sub_addr_id == nullptr) return blsct_err(BLSCT_DESER_FAILED);
    return blsct_succ(blsct_sub_addr_id, SUB_ADDR_ID_SIZE);
}

int64_t get_sub_addr_id_account(
    const BlsctSubAddrId* blsct_sub_addr_id)
{
    blsct::SubAddressIdentifier sub_addr_id;
    UNSERIALIZE_FROM_BYTE_ARRAY_WITH_STREAM(blsct_sub_addr_id, SUB_ADDR_ID_SIZE, sub_addr_id);
    return sub_addr_id.account;
}

uint64_t get_sub_addr_id_address(
    const BlsctSubAddrId* blsct_sub_addr_id)
{
    blsct::SubAddressIdentifier sub_addr_id;
    UNSERIALIZE_FROM_BYTE_ARRAY_WITH_STREAM(blsct_sub_addr_id, SUB_ADDR_ID_SIZE, sub_addr_id);
    return sub_addr_id.address;
}

// token id
BlsctRetVal* gen_token_id_with_token_and_subid(
    const uint64_t token,
    const uint64_t subid)
{
    uint256 token_uint256;
    auto data = token_uint256.data();
    uint64_t n = token;
    for (size_t i = 0; i < 8; i++) {
        data[i] = n & 0xFF;
        n >>= 8; // Shift the value right by 8 bits to process the next byte
    }
    TokenId token_id(token_uint256, subid);
    MALLOC_BYTES(BlsctTokenId, blsct_token_id, TOKEN_ID_SIZE);
    RETURN_IF_MEM_ALLOC_FAILED(blsct_token_id);
    SERIALIZE_AND_COPY_WITH_STREAM(token_id, blsct_token_id);

    return blsct_succ(blsct_token_id, TOKEN_ID_SIZE);
}

BlsctRetVal* gen_token_id(
    const uint64_t token)
{
    return gen_token_id_with_token_and_subid(
        token,
        UINT64_MAX);
}

BlsctRetVal* gen_default_token_id()
{
    TokenId token_id;
    MALLOC_BYTES(BlsctTokenId, blsct_token_id, TOKEN_ID_SIZE);
    RETURN_IF_MEM_ALLOC_FAILED(blsct_token_id);
    SERIALIZE_AND_COPY_WITH_STREAM(token_id, blsct_token_id);

    return blsct_succ(blsct_token_id, TOKEN_ID_SIZE);
}

uint64_t get_token_id_token(const BlsctTokenId* blsct_token_id)
{
    TokenId token_id;
    UNSERIALIZE_FROM_BYTE_ARRAY_WITH_STREAM(blsct_token_id, TOKEN_ID_SIZE, token_id);
    return token_id.token.GetUint64(0);
}

uint64_t get_token_id_subid(const BlsctTokenId* blsct_token_id)
{
    TokenId token_id;
    UNSERIALIZE_FROM_BYTE_ARRAY_WITH_STREAM(blsct_token_id, TOKEN_ID_SIZE, token_id);
    return token_id.subid;
}

const char* serialize_token_id(const BlsctTokenId* blsct_token_id)
{
    // BlsctTokenId is a serialization of TokenId
    // so just need to convert it to hex
    std::vector<uint8_t> vec((*blsct_token_id), (*blsct_token_id) + TOKEN_ID_SIZE);
    auto hex_str = HexStr(vec);
    return StrToAllocCStr(hex_str);
}

BlsctRetVal* deserialize_token_id(const char* hex)
{
    std::vector<uint8_t> vec;
    if (!TryParseHexWrap(hex, vec)) {
        return blsct_err(BLSCT_FAILURE);
    }
    // vec.size() is caller-controlled; without this check the memcpy below
    // overflows the 40-byte heap buffer (long hex) or publishes uninitialized
    // bytes (short hex).
    if (vec.size() != TOKEN_ID_SIZE) {
        return blsct_err(BLSCT_BAD_SIZE);
    }
    MALLOC_BYTES(BlsctTokenId, blsct_token_id, TOKEN_ID_SIZE);
    RETURN_IF_MEM_ALLOC_FAILED(blsct_token_id);
    std::memcpy(blsct_token_id, &vec[0], vec.size());

    return blsct_succ(blsct_token_id, TOKEN_ID_SIZE);
}

// generic string map helpers
void* create_string_map()
{
    auto* string_map = new (std::nothrow) std::map<std::string, std::string>;
    return static_cast<void*>(string_map);
}

void add_to_string_map(void* vp_string_map, const char* key, const char* value)
{
    RETURN_IF_NULL(vp_string_map);
    RETURN_IF_NULL(key);
    RETURN_IF_NULL(value);
    auto* string_map = static_cast<std::map<std::string, std::string>*>(vp_string_map);
    (*string_map)[key] = value;
}

void delete_string_map(const void* vp_string_map)
{
    if (vp_string_map == nullptr) return;
    delete static_cast<const std::map<std::string, std::string>*>(vp_string_map);
}

size_t get_string_map_size(const void* vp_string_map)
{
    RETURN_RET_VAL_IF_NULL(vp_string_map, 0);
    return static_cast<const std::map<std::string, std::string>*>(vp_string_map)->size();
}

const char* get_string_map_key_at(const void* vp_string_map, size_t idx)
{
    return StringMapEntryAt(vp_string_map, idx, /*want_key=*/true);
}

const char* get_string_map_value_at(const void* vp_string_map, size_t idx)
{
    return StringMapEntryAt(vp_string_map, idx, /*want_key=*/false);
}

// token info helpers
BlsctRetVal* build_token_info(
    enum BlsctTokenType type,
    const BlsctPubKey* blsct_public_key,
    const void* vp_metadata,
    const uint64_t total_supply)
{
    RETURN_RET_VAL_IF_NULL(blsct_public_key, blsct_err(BLSCT_FAILURE));

    CAmount supply;
    if (!AmountFromUint64Checked(total_supply, supply)) {
        return blsct_err(BLSCT_VALUE_OUTSIDE_THE_RANGE);
    }

    blsct::PublicKey public_key;
    UNSERIALIZE_FROM_BYTE_ARRAY_WITH_STREAM(blsct_public_key, PUBLIC_KEY_SIZE, public_key);

    auto* token_info = new (std::nothrow) blsct::TokenInfo{
        TokenTypeFromC(type),
        public_key,
        StringMapFromOpaque(vp_metadata),
        supply};
    if (token_info == nullptr) {
        return blsct_err(BLSCT_MEM_ALLOC_FAILED);
    }

    return blsct_succ(static_cast<void*>(token_info), sizeof(blsct::TokenInfo));
}

void delete_token_info(void* vp_token_info)
{
    if (vp_token_info == nullptr) return;
    delete static_cast<blsct::TokenInfo*>(vp_token_info);
}

const char* serialize_token_info(const void* vp_token_info)
{
    RETURN_RET_VAL_IF_NULL(vp_token_info, nullptr);
    return SerializeSerializableObject(*static_cast<const blsct::TokenInfo*>(vp_token_info));
}

BlsctRetVal* deserialize_token_info(const char* hex)
{
    return DeserializeSerializableObject<blsct::TokenInfo>(hex);
}

enum BlsctTokenType get_token_info_type(const void* vp_token_info)
{
    RETURN_RET_VAL_IF_NULL(vp_token_info, BlsctToken);
    return TokenTypeToC(static_cast<const blsct::TokenInfo*>(vp_token_info)->type);
}

const BlsctPubKey* get_token_info_public_key(const void* vp_token_info)
{
    RETURN_RET_VAL_IF_NULL(vp_token_info, nullptr);
    MALLOC_BYTES(BlsctPubKey, blsct_pub_key, PUBLIC_KEY_SIZE);
    RETURN_IF_MEM_ALLOC_FAILED(blsct_pub_key);
    SERIALIZE_AND_COPY(static_cast<const blsct::TokenInfo*>(vp_token_info)->publicKey, blsct_pub_key);
    return blsct_pub_key;
}

uint64_t get_token_info_total_supply(const void* vp_token_info)
{
    RETURN_RET_VAL_IF_NULL(vp_token_info, 0);
    return static_cast<uint64_t>(static_cast<const blsct::TokenInfo*>(vp_token_info)->nTotalSupply);
}

void* get_token_info_metadata(const void* vp_token_info)
{
    RETURN_RET_VAL_IF_NULL(vp_token_info, nullptr);
    return CloneStringMap(static_cast<const blsct::TokenInfo*>(vp_token_info)->mapMetadata);
}

// collection token hash and token key derivation
BlsctRetVal* calc_collection_token_hash(
    const void* vp_metadata,
    const uint64_t total_supply)
{
    CAmount supply;
    if (!AmountFromUint64Checked(total_supply, supply)) {
        return blsct_err(BLSCT_VALUE_OUTSIDE_THE_RANGE);
    }

    const uint256 hash = (HashWriter{} << StringMapFromOpaque(vp_metadata) << supply).GetHash();
    return MallocAndCopyUint256(hash);
}

BlsctRetVal* derive_collection_token_key(
    const BlsctScalar* blsct_master_token_key,
    const BlsctUint256* blsct_collection_token_hash)
{
    RETURN_RET_VAL_IF_NULL(blsct_master_token_key, blsct_err(BLSCT_FAILURE));
    RETURN_RET_VAL_IF_NULL(blsct_collection_token_hash, blsct_err(BLSCT_FAILURE));

    Scalar master_token_key;
    UNSERIALIZE_FROM_BYTE_ARRAY_WITH_STREAM(blsct_master_token_key, SCALAR_SIZE, master_token_key);

    uint256 collection_hash;
    std::memcpy(collection_hash.begin(), blsct_collection_token_hash, UINT256_SIZE);

    Scalar token_key = BLS12_381_KeyGen::derive_child_SK_hash(master_token_key, collection_hash);
    MALLOC_BYTES(BlsctScalar, blsct_token_key, SCALAR_SIZE);
    RETURN_IF_MEM_ALLOC_FAILED(blsct_token_key);
    SERIALIZE_AND_COPY(token_key, blsct_token_key);

    return blsct_succ(blsct_token_key, SCALAR_SIZE);
}

const BlsctPubKey* derive_collection_token_public_key(
    const BlsctScalar* blsct_master_token_key,
    const BlsctUint256* blsct_collection_token_hash)
{
    auto token_key_rv = derive_collection_token_key(blsct_master_token_key, blsct_collection_token_hash);
    if (token_key_rv == nullptr || token_key_rv->result != BLSCT_SUCCESS) {
        if (token_key_rv != nullptr) {
            free(token_key_rv);
        }
        return nullptr;
    }

    const auto* pub_key = scalar_to_pub_key(static_cast<const BlsctScalar*>(token_key_rv->value));
    free_obj(token_key_rv->value);
    free(token_key_rv);
    return pub_key;
}

// tx_in
BlsctRetVal* build_tx_in(
    const uint64_t amount,
    const BlsctScalar* gamma,
    const BlsctScalar* spending_key,
    const BlsctTokenId* token_id,
    const BlsctOutPoint* out_point,
    const bool staked_commitment,
    const bool rbf
) {
    MALLOC_BYTES(BlsctTxIn, tx_in, sizeof(BlsctTxIn));
    RETURN_IF_MEM_ALLOC_FAILED(tx_in);

    tx_in->amount = amount;
    BLSCT_COPY(gamma, tx_in->gamma);
    BLSCT_COPY(spending_key, tx_in->spending_key);
    BLSCT_COPY(token_id, tx_in->token_id);
    BLSCT_COPY(out_point, tx_in->out_point);
    tx_in->staked_commitment = staked_commitment;
    tx_in->rbf = rbf;

    return blsct_succ(tx_in, sizeof(BlsctTxIn));
}

uint64_t get_tx_in_amount(const BlsctTxIn* tx_in)
{
    return tx_in->amount;
}

const BlsctScalar* get_tx_in_gamma(const BlsctTxIn* tx_in)
{
    return &tx_in->gamma;
}

const BlsctScalar* get_tx_in_spending_key(const BlsctTxIn* tx_in) {
    MALLOC_BYTES(BlsctScalar, spending_key, SCALAR_SIZE);
    RETURN_IF_MEM_ALLOC_FAILED(spending_key);
    BLSCT_COPY(tx_in->spending_key, *spending_key);
    return spending_key;
}

const BlsctTokenId* get_tx_in_token_id(const BlsctTxIn* tx_in) {
    MALLOC_BYTES(BlsctTokenId, token_id, TOKEN_ID_SIZE);
    RETURN_IF_MEM_ALLOC_FAILED(token_id);
    BLSCT_COPY(tx_in->token_id, *token_id);
    return token_id;
}

const BlsctOutPoint* get_tx_in_out_point(const BlsctTxIn* tx_in) {
    MALLOC_BYTES(BlsctOutPoint, out_point, OUT_POINT_SIZE);
    RETURN_IF_MEM_ALLOC_FAILED(out_point);
    BLSCT_COPY(tx_in->out_point, *out_point);
    return out_point;
}

bool get_tx_in_staked_commitment(const BlsctTxIn* tx_in)
{
    return tx_in->staked_commitment;
}

bool get_tx_in_rbf(const BlsctTxIn* tx_in)
{
    return tx_in->rbf;
}

// tx out
BlsctRetVal* build_tx_out(
    const BlsctSubAddr* blsct_dest,
    const uint64_t amount,
    const char* memo,
    const size_t memo_len,
    const BlsctTokenId* blsct_token_id,
    const TxOutputType output_type,
    const uint64_t min_stake,
    const bool subtract_fee_from_amount,
    const BlsctScalar* blsct_blinding_key
) {
    // Validate the memo before allocating tx_out, so a rejected call does not
    // leak the BlsctTxOut allocation (blsct_err() returns a separate object). The
    // length is the caller's: the buffer is never scanned for a terminator.
    if (memo_len > MAX_MEMO_LEN) {
        return blsct_err(BLSCT_MEMO_TOO_LONG);
    }
    if (memo == nullptr && memo_len != 0) {
        return blsct_err(BLSCT_FAILURE);
    }
    // The memo is stored, read back and built into the output as a C string,
    // so an embedded NUL would silently truncate it. Reject it instead.
    if (memo_len != 0 && std::memchr(memo, '\0', memo_len) != nullptr) {
        return blsct_err(BLSCT_FAILURE);
    }

    MALLOC_BYTES(BlsctTxOut, tx_out, sizeof(BlsctTxOut));
    RETURN_IF_MEM_ALLOC_FAILED(tx_out);

    BLSCT_COPY(blsct_dest, tx_out->dest);
    tx_out->amount = amount;

    // copy memo to tx_out; memo_len <= MAX_MEMO_LEN leaves room for the NUL
    if (memo_len != 0) std::memcpy(tx_out->memo_c_str, memo, memo_len);
    tx_out->memo_c_str[memo_len] = '\0';

    BLSCT_COPY(blsct_token_id, tx_out->token_id);
    tx_out->output_type = output_type;
    tx_out->min_stake = min_stake;
    tx_out->subtract_fee_from_amount = subtract_fee_from_amount;
    BLSCT_COPY(blsct_blinding_key, tx_out->blinding_key);
    // Always initialise: the struct is malloc'd, and CreateOutput reads this
    // field. The C API builds v1 (legacy transcript) outputs; constructing v2
    // outputs above the activation height is not supported through this API.
    tx_out->transcript_v2 = false;

    return blsct_succ(tx_out, sizeof(BlsctTxOut));
}

const BlsctSubAddr* get_tx_out_destination(const BlsctTxOut* tx_out) {
    MALLOC_BYTES(BlsctSubAddr, sub_addr, SUB_ADDR_SIZE);
    RETURN_IF_MEM_ALLOC_FAILED(sub_addr);
    BLSCT_COPY(tx_out->dest, *sub_addr);
    return sub_addr;
}

uint64_t get_tx_out_amount(const BlsctTxOut* tx_out)
{
    return tx_out->amount;
}

const char* get_tx_out_memo(const BlsctTxOut* tx_out)
{
    size_t memo_c_str_len = std::strlen(tx_out->memo_c_str);
    char* memo_c_str = (char*)malloc(memo_c_str_len + 1);
    RETURN_IF_MEM_ALLOC_FAILED(memo_c_str);
    std::memcpy(memo_c_str, tx_out->memo_c_str, memo_c_str_len + 1);
    return memo_c_str;
}

const BlsctTokenId* get_tx_out_token_id(const BlsctTxOut* tx_out) {
    MALLOC_BYTES(BlsctTokenId, token_id, TOKEN_ID_SIZE);
    RETURN_IF_MEM_ALLOC_FAILED(token_id);
    BLSCT_COPY(tx_out->token_id, *token_id);
    return token_id;
}

TxOutputType get_tx_out_output_type(const BlsctTxOut* tx_out)
{
    return tx_out->output_type;
}

uint64_t get_tx_out_min_stake(const BlsctTxOut* tx_out)
{
    return tx_out->min_stake;
}

bool get_tx_out_subtract_fee_from_amount(const BlsctTxOut* tx_out) {
    return tx_out->subtract_fee_from_amount;
}

const BlsctScalar* get_tx_out_blinding_key(const BlsctTxOut* tx_out) {
    MALLOC_BYTES(BlsctScalar, blinding_key, SCALAR_SIZE);
    RETURN_IF_MEM_ALLOC_FAILED(blinding_key);
    BLSCT_COPY(tx_out->blinding_key, *blinding_key);
    return blinding_key;
}

void set_tx_out_transcript_v2(BlsctTxOut* tx_out, const bool transcript_v2) {
    tx_out->transcript_v2 = transcript_v2;
}

bool get_tx_out_transcript_v2(const BlsctTxOut* tx_out) {
    return tx_out->transcript_v2;
}

// unsigned input/output/transaction helpers
BlsctRetVal* build_unsigned_input(const BlsctTxIn* tx_in)
{
    RETURN_RET_VAL_IF_NULL(tx_in, blsct_err(BLSCT_FAILURE));

    auto input = UnsignedInputFromC(*tx_in);
    if (!input.has_value()) {
        return blsct_err(BLSCT_VALUE_OUTSIDE_THE_RANGE);
    }

    auto* unsigned_input = new (std::nothrow) blsct::UnsignedInput(std::move(input.value()));
    if (unsigned_input == nullptr) {
        return blsct_err(BLSCT_MEM_ALLOC_FAILED);
    }

    return blsct_succ(static_cast<void*>(unsigned_input), sizeof(blsct::UnsignedInput));
}

void delete_unsigned_input(void* vp_unsigned_input)
{
    if (vp_unsigned_input == nullptr) return;
    delete static_cast<blsct::UnsignedInput*>(vp_unsigned_input);
}

const char* serialize_unsigned_input(const void* vp_unsigned_input)
{
    RETURN_RET_VAL_IF_NULL(vp_unsigned_input, nullptr);
    return SerializeSerializableObject(*static_cast<const blsct::UnsignedInput*>(vp_unsigned_input));
}

BlsctRetVal* deserialize_unsigned_input(const char* hex)
{
    return DeserializeSerializableObject<blsct::UnsignedInput>(hex);
}

BlsctRetVal* build_unsigned_output(const BlsctTxOut* tx_out)
{
    RETURN_RET_VAL_IF_NULL(tx_out, blsct_err(BLSCT_FAILURE));

    auto output = UnsignedOutputFromC(*tx_out);
    if (!output.has_value()) {
        return blsct_err(BLSCT_BAD_OUT_TYPE);
    }

    auto* unsigned_output = new (std::nothrow) blsct::UnsignedOutput(std::move(output.value()));
    if (unsigned_output == nullptr) {
        return blsct_err(BLSCT_MEM_ALLOC_FAILED);
    }

    return blsct_succ(static_cast<void*>(unsigned_output), sizeof(blsct::UnsignedOutput));
}

BlsctRetVal* build_unsigned_create_token_output(
    const BlsctScalar* blsct_token_key,
    const void* vp_token_info)
{
    RETURN_RET_VAL_IF_NULL(blsct_token_key, blsct_err(BLSCT_FAILURE));
    RETURN_RET_VAL_IF_NULL(vp_token_info, blsct_err(BLSCT_FAILURE));

    Scalar token_key;
    UNSERIALIZE_FROM_BYTE_ARRAY_WITH_STREAM(blsct_token_key, SCALAR_SIZE, token_key);

    auto* unsigned_output = new (std::nothrow) blsct::UnsignedOutput(
        blsct::CreateOutput(token_key, *static_cast<const blsct::TokenInfo*>(vp_token_info)));
    if (unsigned_output == nullptr) {
        return blsct_err(BLSCT_MEM_ALLOC_FAILED);
    }

    return blsct_succ(static_cast<void*>(unsigned_output), sizeof(blsct::UnsignedOutput));
}

BlsctRetVal* build_unsigned_mint_token_output(
    const BlsctSubAddr* blsct_dest,
    const uint64_t amount,
    const BlsctScalar* blsct_blinding_key,
    const BlsctScalar* blsct_token_key,
    const BlsctPubKey* blsct_token_public_key)
{
    return build_unsigned_mint_token_output_with_transcript(
        blsct_dest, amount, blsct_blinding_key, blsct_token_key, blsct_token_public_key, /*transcript_v2=*/false);
}

BlsctRetVal* build_unsigned_mint_token_output_with_transcript(
    const BlsctSubAddr* blsct_dest,
    const uint64_t amount,
    const BlsctScalar* blsct_blinding_key,
    const BlsctScalar* blsct_token_key,
    const BlsctPubKey* blsct_token_public_key,
    const bool transcript_v2)
{
    RETURN_RET_VAL_IF_NULL(blsct_dest, blsct_err(BLSCT_FAILURE));
    RETURN_RET_VAL_IF_NULL(blsct_blinding_key, blsct_err(BLSCT_FAILURE));
    RETURN_RET_VAL_IF_NULL(blsct_token_key, blsct_err(BLSCT_FAILURE));
    RETURN_RET_VAL_IF_NULL(blsct_token_public_key, blsct_err(BLSCT_FAILURE));

    CAmount mint_amount;
    if (!AmountFromUint64Checked(amount, mint_amount)) {
        return blsct_err(BLSCT_VALUE_OUTSIDE_THE_RANGE);
    }

    blsct::SubAddress destination;
    UNSERIALIZE_FROM_BYTE_ARRAY_WITH_STREAM(blsct_dest, SUB_ADDR_SIZE, destination);

    Scalar blinding_key;
    UNSERIALIZE_FROM_BYTE_ARRAY_WITH_STREAM(blsct_blinding_key, SCALAR_SIZE, blinding_key);

    Scalar token_key;
    UNSERIALIZE_FROM_BYTE_ARRAY_WITH_STREAM(blsct_token_key, SCALAR_SIZE, token_key);

    blsct::PublicKey token_public_key;
    UNSERIALIZE_FROM_BYTE_ARRAY_WITH_STREAM(blsct_token_public_key, PUBLIC_KEY_SIZE, token_public_key);

    auto* unsigned_output = new (std::nothrow) blsct::UnsignedOutput(
        blsct::CreateOutput(destination.GetKeys(), mint_amount, blinding_key, token_key, token_public_key, transcript_v2));
    if (unsigned_output == nullptr) {
        return blsct_err(BLSCT_MEM_ALLOC_FAILED);
    }

    return blsct_succ(static_cast<void*>(unsigned_output), sizeof(blsct::UnsignedOutput));
}

BlsctRetVal* build_unsigned_mint_nft_output(
    const BlsctSubAddr* blsct_dest,
    const BlsctScalar* blsct_blinding_key,
    const BlsctScalar* blsct_token_key,
    const BlsctPubKey* blsct_token_public_key,
    const uint64_t nft_id,
    const void* vp_metadata)
{
    RETURN_RET_VAL_IF_NULL(blsct_dest, blsct_err(BLSCT_FAILURE));
    RETURN_RET_VAL_IF_NULL(blsct_blinding_key, blsct_err(BLSCT_FAILURE));
    RETURN_RET_VAL_IF_NULL(blsct_token_key, blsct_err(BLSCT_FAILURE));
    RETURN_RET_VAL_IF_NULL(blsct_token_public_key, blsct_err(BLSCT_FAILURE));

    blsct::SubAddress destination;
    UNSERIALIZE_FROM_BYTE_ARRAY_WITH_STREAM(blsct_dest, SUB_ADDR_SIZE, destination);

    Scalar blinding_key;
    UNSERIALIZE_FROM_BYTE_ARRAY_WITH_STREAM(blsct_blinding_key, SCALAR_SIZE, blinding_key);

    Scalar token_key;
    UNSERIALIZE_FROM_BYTE_ARRAY_WITH_STREAM(blsct_token_key, SCALAR_SIZE, token_key);

    blsct::PublicKey token_public_key;
    UNSERIALIZE_FROM_BYTE_ARRAY_WITH_STREAM(blsct_token_public_key, PUBLIC_KEY_SIZE, token_public_key);

    auto* unsigned_output = new (std::nothrow) blsct::UnsignedOutput(
        blsct::CreateOutput(destination.GetKeys(), blinding_key, token_key, token_public_key, nft_id, StringMapFromOpaque(vp_metadata)));
    if (unsigned_output == nullptr) {
        return blsct_err(BLSCT_MEM_ALLOC_FAILED);
    }

    return blsct_succ(static_cast<void*>(unsigned_output), sizeof(blsct::UnsignedOutput));
}

void delete_unsigned_output(void* vp_unsigned_output)
{
    if (vp_unsigned_output == nullptr) return;
    delete static_cast<blsct::UnsignedOutput*>(vp_unsigned_output);
}

const char* serialize_unsigned_output(const void* vp_unsigned_output)
{
    RETURN_RET_VAL_IF_NULL(vp_unsigned_output, nullptr);
    return SerializeSerializableObject(*static_cast<const blsct::UnsignedOutput*>(vp_unsigned_output));
}

BlsctRetVal* deserialize_unsigned_output(const char* hex)
{
    return DeserializeSerializableObject<blsct::UnsignedOutput>(hex);
}

const BlsctScalar* get_unsigned_output_gamma(const void* vp_unsigned_output)
{
    if (vp_unsigned_output == nullptr) return nullptr;
    const auto* unsigned_output = static_cast<const blsct::UnsignedOutput*>(vp_unsigned_output);

    MALLOC_BYTES(BlsctScalar, gamma, SCALAR_SIZE);
    RETURN_IF_MEM_ALLOC_FAILED(gamma);
    SERIALIZE_AND_COPY(unsigned_output->gamma, gamma);
    return gamma;
}

bool set_unsigned_output_data_predicate(void* vp_unsigned_output, const char* data_hex)
{
    if (vp_unsigned_output == nullptr || data_hex == nullptr) return false;

    std::vector<uint8_t> data;
    if (!TryParseHexWrap(data_hex, data)) return false;

    auto* unsigned_output = static_cast<blsct::UnsignedOutput*>(vp_unsigned_output);
    unsigned_output->out.predicate = blsct::DataPredicate(std::vector<unsigned char>(data.begin(), data.end())).GetVch();
    return true;
}

bool set_unsigned_output_stake_delegation(
    void* vp_unsigned_output,
    const BlsctSubAddr* blsct_dest,
    const BlsctPoint* blsct_delegate_key,
    const char* reward_address)
{
    if (vp_unsigned_output == nullptr || blsct_dest == nullptr ||
        blsct_delegate_key == nullptr || reward_address == nullptr) return false;

    auto* unsigned_output = static_cast<blsct::UnsignedOutput*>(vp_unsigned_output);
    if (unsigned_output->type != blsct::CreateTransactionType::STAKED_COMMITMENT ||
        !unsigned_output->out.tokenId.IsNull() ||
        !unsigned_output->out.IsStakedCommitment()) return false;

    // Mirrors TxFactoryBase::MaterializeOutput. Exceptions (an undecodable
    // key, an invalid destination) must not cross the extern "C" boundary.
    try {
        blsct::SubAddress destination;
        UNSERIALIZE_FROM_BYTE_ARRAY_WITH_STREAM(blsct_dest, SUB_ADDR_SIZE, destination);

        // The owner section is keyed on the nonce derived from the
        // destination, so a destination other than the one the output was
        // built for would produce a payload its owner can never open.
        // Re-deriving the output keys proves the match.
        blsct::UnsignedOutput probe;
        probe.GenerateKeys(unsigned_output->blindingKey, destination.GetKeys());
        if (probe.out.blsctData.spendingKey != unsigned_output->out.blsctData.spendingKey) return false;

        // The output keeps its value as a scalar; it must round-trip through
        // a CAmount to be the committed amount.
        CAmount value;
        if (!AmountFromUint64Checked(unsigned_output->value.GetUint64(), value) ||
            Scalar(value) != unsigned_output->value) return false;

        blsct::delegation::DelegationRequest request;
        UNSERIALIZE_FROM_BYTE_ARRAY_WITH_STREAM(blsct_delegate_key, POINT_SIZE, request.delegateKey);
        request.rewardAddress = reward_address;

        blsct::delegation::DelegationInfo info;
        info.value = value;
        info.gamma = unsigned_output->gamma;
        info.rewardAddress = request.rewardAddress;

        Point vk;
        if (!destination.GetKeys().GetViewKey(vk)) return false;
        const Point nonce = vk * unsigned_output->blindingKey;

        auto data = EncryptStakeDelegation(info, request, nonce);
        if (!data.has_value()) return false;

        unsigned_output->out.predicate = blsct::DataPredicate(*data).GetVch();
        return true;
    } catch (const std::exception&) {
        return false;
    }
}

void* create_unsigned_transaction()
{
    auto* unsigned_tx = new (std::nothrow) blsct::UnsignedTransaction{};
    return static_cast<void*>(unsigned_tx);
}

void add_unsigned_transaction_input(void* vp_unsigned_transaction, const void* vp_unsigned_input)
{
    RETURN_IF_NULL(vp_unsigned_transaction);
    RETURN_IF_NULL(vp_unsigned_input);
    auto* unsigned_tx = static_cast<blsct::UnsignedTransaction*>(vp_unsigned_transaction);
    unsigned_tx->AddInput(*static_cast<const blsct::UnsignedInput*>(vp_unsigned_input));
}

void add_unsigned_transaction_output(void* vp_unsigned_transaction, const void* vp_unsigned_output)
{
    RETURN_IF_NULL(vp_unsigned_transaction);
    RETURN_IF_NULL(vp_unsigned_output);
    auto* unsigned_tx = static_cast<blsct::UnsignedTransaction*>(vp_unsigned_transaction);
    unsigned_tx->AddOutput(*static_cast<const blsct::UnsignedOutput*>(vp_unsigned_output));
}

void set_unsigned_transaction_fee(void* vp_unsigned_transaction, const uint64_t fee)
{
    RETURN_IF_NULL(vp_unsigned_transaction);

    CAmount tx_fee;
    if (!AmountFromUint64Checked(fee, tx_fee)) {
        return;
    }

    static_cast<blsct::UnsignedTransaction*>(vp_unsigned_transaction)->SetFee(tx_fee);
}

uint64_t get_unsigned_transaction_fee(const void* vp_unsigned_transaction)
{
    RETURN_RET_VAL_IF_NULL(vp_unsigned_transaction, 0);
    return static_cast<uint64_t>(static_cast<const blsct::UnsignedTransaction*>(vp_unsigned_transaction)->GetFee());
}

void set_unsigned_transaction_emit_fee_output(void* vp_unsigned_transaction, const bool emit_fee_output)
{
    RETURN_IF_NULL(vp_unsigned_transaction);
    static_cast<blsct::UnsignedTransaction*>(vp_unsigned_transaction)->SetEmitFeeOutput(emit_fee_output);
}

bool get_unsigned_transaction_emit_fee_output(const void* vp_unsigned_transaction)
{
    RETURN_RET_VAL_IF_NULL(vp_unsigned_transaction, true);
    return static_cast<const blsct::UnsignedTransaction*>(vp_unsigned_transaction)->GetEmitFeeOutput();
}

size_t get_unsigned_transaction_inputs_size(const void* vp_unsigned_transaction)
{
    RETURN_RET_VAL_IF_NULL(vp_unsigned_transaction, 0);
    return static_cast<const blsct::UnsignedTransaction*>(vp_unsigned_transaction)->GetInputs().size();
}

size_t get_unsigned_transaction_outputs_size(const void* vp_unsigned_transaction)
{
    RETURN_RET_VAL_IF_NULL(vp_unsigned_transaction, 0);
    return static_cast<const blsct::UnsignedTransaction*>(vp_unsigned_transaction)->GetOutputs().size();
}

void delete_unsigned_transaction(void* vp_unsigned_transaction)
{
    if (vp_unsigned_transaction == nullptr) return;
    delete static_cast<blsct::UnsignedTransaction*>(vp_unsigned_transaction);
}

const char* serialize_unsigned_transaction(const void* vp_unsigned_transaction)
{
    RETURN_RET_VAL_IF_NULL(vp_unsigned_transaction, nullptr);
    const auto bytes = static_cast<const blsct::UnsignedTransaction*>(vp_unsigned_transaction)->Serialize();
    return StrToAllocCStr(HexStr(bytes));
}

BlsctRetVal* deserialize_unsigned_transaction(const char* hex)
{
    std::vector<uint8_t> vec;
    if (!TryParseHexWrap(hex, vec)) {
        return blsct_err(BLSCT_FAILURE);
    }

    auto tx = blsct::UnsignedTransaction::Deserialize(vec);
    if (!tx.has_value()) {
        return blsct_err(BLSCT_DESER_FAILED);
    }

    auto* unsigned_tx = new (std::nothrow) blsct::UnsignedTransaction(std::move(tx.value()));
    if (unsigned_tx == nullptr) {
        return blsct_err(BLSCT_MEM_ALLOC_FAILED);
    }

    return blsct_succ(static_cast<void*>(unsigned_tx), sizeof(blsct::UnsignedTransaction));
}

BlsctRetVal* sign_unsigned_transaction(const void* vp_unsigned_transaction)
{
    RETURN_RET_VAL_IF_NULL(vp_unsigned_transaction, blsct_err(BLSCT_FAILURE));

    try {
        auto signed_tx = static_cast<const blsct::UnsignedTransaction*>(vp_unsigned_transaction)->Sign();
        if (!signed_tx.has_value()) {
            return blsct_err(BLSCT_FAILURE);
        }

        DataStream st{};
        TransactionSerParams params{.allow_witness = true};
        ParamsStream ps{params, st};

        CMutableTransaction mutable_tx(signed_tx.value());
        mutable_tx.Serialize(ps);

        const auto hex = HexStr(st);
        const char* hex_c_str = StrToAllocCStr(hex);
        if (hex_c_str == nullptr) {
            return blsct_err(BLSCT_MEM_ALLOC_FAILED);
        }
        return blsct_succ(const_cast<char*>(hex_c_str), hex.size() + 1);
    } catch (const std::exception&) {
        return blsct_err(BLSCT_EXCEPTION);
    }
}

// vector predicate
int are_vector_predicate_equal(
    const BlsctVectorPredicate* a,
    const size_t a_size,
    const BlsctVectorPredicate* b,
    const size_t b_size)
{
    if (a_size != b_size) {
        return 0;
    }
    for (size_t i = 0; i < a_size; ++i) {
        if (a[i] != b[i]) {
            return 0;
        }
    }
    return 1;
}

const char* serialize_vector_predicate(
    const BlsctVectorPredicate* blsct_vector_predicate,
    size_t obj_size)
{
    return SerializeToHex(
        blsct_vector_predicate,
        obj_size);
}

BlsctRetVal* deserialize_vector_predicate(
    const char* hex)
{
    std::vector<uint8_t> vec;
    if (!TryParseHexWrap(hex, vec)) {
        return blsct_err(BLSCT_FAILURE);
    }
    size_t obj_size = vec.size();
    MALLOC_BYTES(BlsctVectorPredicate, x, obj_size);
    RETURN_ERR_IF_MEM_ALLOC_FAILED(x);

    std::memcpy(x, &vec[0], obj_size);

    return blsct_succ(x, obj_size);
}

enum BlsctPredicateType get_vector_predicate_type(
    const BlsctVectorPredicate* blsct_vector_predicate,
    size_t obj_size)
{
    auto predicate = ParseOpaquePredicate(blsct_vector_predicate, obj_size);
    if (!predicate.has_value()) {
        return BlsctInvalidPredicateType;
    }
    return PredicateTypeToC(predicate.value());
}

BlsctRetVal* build_create_token_predicate(
    const void* vp_token_info)
{
    RETURN_RET_VAL_IF_NULL(vp_token_info, blsct_err(BLSCT_FAILURE));
    auto predicate = blsct::CreateTokenPredicate(*static_cast<const blsct::TokenInfo*>(vp_token_info)).GetVch();

    MALLOC_BYTES(BlsctVectorPredicate, blsct_predicate, predicate.size());
    if (blsct_predicate == nullptr) {
        return blsct_err(BLSCT_MEM_ALLOC_FAILED);
    }
    std::memcpy(blsct_predicate, predicate.data(), predicate.size());
    return blsct_succ(blsct_predicate, predicate.size());
}

BlsctRetVal* build_mint_token_predicate(
    const BlsctPubKey* blsct_token_public_key,
    const uint64_t amount)
{
    RETURN_RET_VAL_IF_NULL(blsct_token_public_key, blsct_err(BLSCT_FAILURE));

    CAmount mint_amount;
    if (!AmountFromUint64Checked(amount, mint_amount)) {
        return blsct_err(BLSCT_VALUE_OUTSIDE_THE_RANGE);
    }

    blsct::PublicKey token_public_key;
    UNSERIALIZE_FROM_BYTE_ARRAY_WITH_STREAM(blsct_token_public_key, PUBLIC_KEY_SIZE, token_public_key);
    auto predicate = blsct::MintTokenPredicate(token_public_key, mint_amount).GetVch();

    MALLOC_BYTES(BlsctVectorPredicate, blsct_predicate, predicate.size());
    if (blsct_predicate == nullptr) {
        return blsct_err(BLSCT_MEM_ALLOC_FAILED);
    }
    std::memcpy(blsct_predicate, predicate.data(), predicate.size());
    return blsct_succ(blsct_predicate, predicate.size());
}

BlsctRetVal* build_mint_nft_predicate(
    const BlsctPubKey* blsct_token_public_key,
    const uint64_t nft_id,
    const void* vp_metadata)
{
    RETURN_RET_VAL_IF_NULL(blsct_token_public_key, blsct_err(BLSCT_FAILURE));

    blsct::PublicKey token_public_key;
    UNSERIALIZE_FROM_BYTE_ARRAY_WITH_STREAM(blsct_token_public_key, PUBLIC_KEY_SIZE, token_public_key);
    auto predicate = blsct::MintNftPredicate(token_public_key, nft_id, StringMapFromOpaque(vp_metadata)).GetVch();

    MALLOC_BYTES(BlsctVectorPredicate, blsct_predicate, predicate.size());
    if (blsct_predicate == nullptr) {
        return blsct_err(BLSCT_MEM_ALLOC_FAILED);
    }
    std::memcpy(blsct_predicate, predicate.data(), predicate.size());
    return blsct_succ(blsct_predicate, predicate.size());
}

BlsctRetVal* get_create_token_predicate_token_info(
    const BlsctVectorPredicate* blsct_vector_predicate,
    size_t obj_size)
{
    auto predicate = ParseOpaquePredicate(blsct_vector_predicate, obj_size);
    if (!predicate.has_value() || !predicate->IsCreateTokenPredicate()) {
        return blsct_err(BLSCT_FAILURE);
    }

    auto* token_info = new (std::nothrow) blsct::TokenInfo(predicate->GetTokenInfo());
    if (token_info == nullptr) {
        return blsct_err(BLSCT_MEM_ALLOC_FAILED);
    }
    return blsct_succ(static_cast<void*>(token_info), sizeof(blsct::TokenInfo));
}

const BlsctPubKey* get_mint_token_predicate_public_key(
    const BlsctVectorPredicate* blsct_vector_predicate,
    size_t obj_size)
{
    auto predicate = ParseOpaquePredicate(blsct_vector_predicate, obj_size);
    if (!predicate.has_value() || !predicate->IsMintTokenPredicate()) {
        return nullptr;
    }

    MALLOC_BYTES(BlsctPubKey, blsct_pub_key, PUBLIC_KEY_SIZE);
    RETURN_IF_MEM_ALLOC_FAILED(blsct_pub_key);
    SERIALIZE_AND_COPY(predicate->GetPublicKey(), blsct_pub_key);
    return blsct_pub_key;
}

uint64_t get_mint_token_predicate_amount(
    const BlsctVectorPredicate* blsct_vector_predicate,
    size_t obj_size)
{
    auto predicate = ParseOpaquePredicate(blsct_vector_predicate, obj_size);
    if (!predicate.has_value() || !predicate->IsMintTokenPredicate()) {
        return 0;
    }
    return static_cast<uint64_t>(predicate->GetAmount());
}

const BlsctPubKey* get_mint_nft_predicate_public_key(
    const BlsctVectorPredicate* blsct_vector_predicate,
    size_t obj_size)
{
    auto predicate = ParseOpaquePredicate(blsct_vector_predicate, obj_size);
    if (!predicate.has_value() || !predicate->IsMintNftPredicate()) {
        return nullptr;
    }

    MALLOC_BYTES(BlsctPubKey, blsct_pub_key, PUBLIC_KEY_SIZE);
    RETURN_IF_MEM_ALLOC_FAILED(blsct_pub_key);
    SERIALIZE_AND_COPY(predicate->GetPublicKey(), blsct_pub_key);
    return blsct_pub_key;
}

uint64_t get_mint_nft_predicate_nft_id(
    const BlsctVectorPredicate* blsct_vector_predicate,
    size_t obj_size)
{
    auto predicate = ParseOpaquePredicate(blsct_vector_predicate, obj_size);
    if (!predicate.has_value() || !predicate->IsMintNftPredicate()) {
        return 0;
    }
    return predicate->GetNftId();
}

void* get_mint_nft_predicate_metadata(
    const BlsctVectorPredicate* blsct_vector_predicate,
    size_t obj_size)
{
    auto predicate = ParseOpaquePredicate(blsct_vector_predicate, obj_size);
    if (!predicate.has_value() || !predicate->IsMintNftPredicate()) {
        return nullptr;
    }
    return CloneStringMap(predicate->GetNftMetaData());
}

BlsctRetVal* get_data_predicate_data(
    const BlsctVectorPredicate* blsct_vector_predicate,
    size_t obj_size)
{
    RETURN_RET_VAL_IF_NULL(blsct_vector_predicate, blsct_err(BLSCT_FAILURE));
    auto predicate = ParseOpaquePredicate(blsct_vector_predicate, obj_size);
    if (!predicate.has_value() || !predicate->IsDataPredicate()) {
        return blsct_err(BLSCT_FAILURE);
    }

    const auto data = predicate->GetData();
    // malloc(0) may return nullptr, which would read as an allocation
    // failure; an empty payload still gets a valid buffer.
    MALLOC_BYTES(uint8_t, buf, std::max<size_t>(data.size(), 1));
    RETURN_ERR_IF_MEM_ALLOC_FAILED(buf);
    std::memcpy(buf, data.data(), data.size());
    return blsct_succ(buf, data.size());
}

// key derivation functions

BlsctScalar* from_seed_to_child_key(
    const BlsctScalar* blsct_seed)
{
    Scalar seed;
    UNSERIALIZE_FROM_BYTE_ARRAY_WITH_STREAM(blsct_seed, SCALAR_SIZE, seed);

    auto child_key = blsct::FromSeedToChildKey(seed);
    BlsctScalar* blsct_child_key = static_cast<BlsctScalar*>(
        malloc(SCALAR_SIZE));
    SERIALIZE_AND_COPY(child_key, blsct_child_key);

    return blsct_child_key;
}

BlsctScalar* from_child_key_to_blinding_key(
    const BlsctScalar* blsct_child_key)
{
    Scalar child_key;
    UNSERIALIZE_FROM_BYTE_ARRAY_WITH_STREAM(blsct_child_key, SCALAR_SIZE, child_key);

    Scalar blinding_key = blsct::FromChildToBlindingKey(child_key);
    BlsctScalar* blsct_blinding_key = static_cast<BlsctScalar*>(
        malloc(SCALAR_SIZE));
    SERIALIZE_AND_COPY(blinding_key, blsct_blinding_key);

    return blsct_blinding_key;
}

BlsctScalar* from_child_key_to_token_key(
    const BlsctScalar* blsct_child_key)
{
    Scalar child_key;
    UNSERIALIZE_FROM_BYTE_ARRAY_WITH_STREAM(blsct_child_key, SCALAR_SIZE, child_key);

    auto token_key = blsct::FromChildToTokenKey(child_key);
    BlsctScalar* blsct_token_key = static_cast<BlsctScalar*>(
        malloc(SCALAR_SIZE));
    SERIALIZE_AND_COPY(token_key, blsct_token_key);

    return blsct_token_key;
}

BlsctScalar* from_child_key_to_tx_key(
    const BlsctScalar* blsct_child_key)
{
    Scalar child_key;
    UNSERIALIZE_FROM_BYTE_ARRAY_WITH_STREAM(blsct_child_key, SCALAR_SIZE, child_key);

    auto tx_key = blsct::FromChildToTransactionKey(child_key);
    BlsctScalar* blsct_tx_key = static_cast<BlsctScalar*>(
        malloc(SCALAR_SIZE));
    SERIALIZE_AND_COPY(tx_key, blsct_tx_key);

    return blsct_tx_key;
}

BlsctScalar* from_tx_key_to_view_key(
    const BlsctScalar* blsct_tx_key)
{
    Scalar tx_key;
    UNSERIALIZE_FROM_BYTE_ARRAY_WITH_STREAM(blsct_tx_key, SCALAR_SIZE, tx_key);

    auto view_key = blsct::FromTransactionToViewKey(tx_key);
    BlsctScalar* blsct_view_key = static_cast<BlsctScalar*>(
        malloc(SCALAR_SIZE));
    SERIALIZE_AND_COPY(view_key, blsct_view_key);

    return blsct_view_key;
}

BlsctScalar* from_tx_key_to_spending_key(
    const BlsctScalar* blsct_tx_key)
{
    Scalar tx_key;
    UNSERIALIZE_FROM_BYTE_ARRAY_WITH_STREAM(blsct_tx_key, SCALAR_SIZE, tx_key);

    auto spending_key = blsct::FromTransactionToSpendKey(tx_key);
    BlsctScalar* blsct_spending_key = static_cast<BlsctScalar*>(
        malloc(SCALAR_SIZE));
    SERIALIZE_AND_COPY(spending_key, blsct_spending_key);

    return blsct_spending_key;
}

BlsctScalar* calc_priv_spending_key(
    const BlsctPubKey* blsct_blinding_pub_key,
    const BlsctScalar* blsct_view_key,
    const BlsctScalar* blsct_spending_key,
    const int64_t account,
    const uint64_t address)
{
    blsct::PublicKey blinding_pub_key;
    UNSERIALIZE_FROM_BYTE_ARRAY_WITH_STREAM(blsct_blinding_pub_key, PUBLIC_KEY_SIZE, blinding_pub_key);

    Scalar view_key;
    UNSERIALIZE_FROM_BYTE_ARRAY_WITH_STREAM(blsct_view_key, SCALAR_SIZE, view_key);

    Scalar spending_key;
    UNSERIALIZE_FROM_BYTE_ARRAY_WITH_STREAM(blsct_spending_key, SCALAR_SIZE, spending_key);

    auto priv_spending_key = blsct::CalculatePrivateSpendingKey(
        blinding_pub_key.GetG1Point(),
        view_key,
        spending_key,
        account,
        address);
    BlsctScalar* blsct_priv_spending_key = static_cast<BlsctScalar*>(
        malloc(SCALAR_SIZE));
    SERIALIZE_AND_COPY(priv_spending_key, blsct_priv_spending_key);

    return blsct_priv_spending_key;
}

// Misc helper functions

// uint64_t vector
void* create_uint64_vec()
{
    auto vec = new (std::nothrow) std::vector<uint64_t>;
    HANDLE_MEM_ALLOC_FAILURE(vec);
    return static_cast<void*>(vec);
}

void add_to_uint64_vec(void* vp_uint64_vec, const uint64_t n)
{
    RETURN_IF_NULL(vp_uint64_vec);
    auto uint64_vec = static_cast<std::vector<uint64_t>*>(vp_uint64_vec);
    uint64_vec->push_back(n);
}

void delete_uint64_vec(const void* vp_vec)
{
    if (vp_vec == nullptr) return;
    auto vec = static_cast<const std::vector<uint64_t>*>(vp_vec);
    delete vec;
}

// Tested in Rust bindings
uint8_t* hex_to_malloced_buf(const char* hex)
{
    size_t hex_len = std::strlen(hex);
    size_t buf_len = hex_len / 2;

    uint8_t* buf = static_cast<uint8_t*>(malloc(buf_len));
    const char* p = hex;

    for (size_t i = 0; i < buf_len; ++i) {
        uint8_t x = 0;
        [[maybe_unused]] auto _ = std::from_chars(p, p + 2, x, 16);
        buf[i] = x;
        p += 2;
    }
    return buf;
}

// Tested in Rust bindings
const char* buf_to_malloced_hex_c_str(const uint8_t* buf, size_t size)
{
    // +1 for null terminator at the end
    size_t hex_str_len = size * 2 + 1;

    char* hex_c_str = static_cast<char*>(malloc(hex_str_len));
    if (hex_c_str == nullptr) {
        return nullptr;
    }

    static const char hex_table[] = "0123456789abcdef";

    for (size_t i = 0; i < size; ++i) {
        uint8_t b = buf[i];
        size_t p = 2 * i;
        hex_c_str[p] = hex_table[b >> 4];       // high nibble
        hex_c_str[p + 1] = hex_table[b & 0x0F]; // low nibble
    }
    hex_c_str[hex_str_len - 1] = '\0';

    return hex_c_str;
}
