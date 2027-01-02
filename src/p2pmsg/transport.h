// Copyright (c) 2026 The Navio Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_P2PMSG_TRANSPORT_H
#define BITCOIN_P2PMSG_TRANSPORT_H

#include <p2pmsg/crypto.h>
#include <p2pmsg/fmd.h>
#include <p2pmsg/pow.h>
#include <p2pmsg/worker_pool.h>

#include <cuckoocache.h>
#include <serialize.h>
#include <sync.h>
#include <uint256.h>
#include <util/hasher.h>

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <optional>
#include <span>
#include <utility>
#include <vector>

namespace p2pmsg {

//! Whether the p2p messaging subsystem is enabled by default. The feature set
//! (aggregation cover traffic, RFQ swaps, standing orders) is implemented and
//! integration-tested end-to-end on a live chain, so it is on by default;
//! disable with -p2pmsg=0.
static constexpr bool DEFAULT_P2PMSG_ENABLE{true};
//! Whether this node takes part as a leaf, which receives and sends but does
//! not relay (-p2pmsgleaf).
static constexpr bool DEFAULT_LEAF_ENABLE{false};

//! Application identifier carried (opaque) by every message. p2pmsg is an
//! APP-AGNOSTIC encrypted broadcast bus: nodes relay any well-formed message to
//! their peers regardless of whether they understand or can decrypt this `kind`.
//! A new application simply claims a new byte and ships a handler in a wallet or
//! daemon; existing nodes propagate it network-wide with no upgrade. The values
//! below are the kinds this build's own apps handle locally; the wire field is a
//! plain u8 and unknown kinds are still relayed.
enum class PayloadKind : uint8_t {
    PING = 0,
    PONG = 1,
    AGG_ANN = 2,
    CANDIDATE_TX = 3,
    RFQ_REQ = 4,
    RFQ_QUOTE = 5,
    ORDER_ANN = 6,
    //! Opaque application payload addressed 1:1 to a node's inbox, delivered
    //! to the user via listp2pmsgs. The node never interprets the body.
    USER_DATA = 7,
    // 8..255 reserved for future applications. The relay layer never inspects
    // this value beyond keying handler dispatch on the receiving node.
};

//! Upper bound on the detection flag. A flag of exactly FMD_FLAG_SIZE is an
//! FMD2 flag this build can test; other non-empty sizes are RESERVED -- relayed
//! and stored unchanged (kind-blind relay applies to flags too, so a future
//! gamma propagates without a node upgrade) but never matched. The bound keeps
//! envelope overhead predictable.
static constexpr size_t MAX_FLAG_BYTES = 128;

//! The wire envelope for a `p2pmsg`/`dp2pmsg` net message:
//!   u8 kind || PoWHeader || CompactSize flen || u8[flen] flag || EciesPacket
//! PoW is MANDATORY on every message: it is the universal admission gate that
//! makes kind-blind relay safe (no free amplification). The header's
//! payload_hash binds the ciphertext AND the flag, so the cheap net-thread PoW
//! check vouches for both before any worker decrypts or any peer relays it.
//!
//! `flag` is optional (empty is normal and is the only thing the bus's own
//! aggregation/RFQ kinds ever send). It exists so a recipient who was OFFLINE
//! can later retrieve the message from an archiving node without the envelope
//! ever carrying a recipient identifier -- see p2pmsg/fmd.h.
struct Envelope {
    uint8_t kind{0};
    PoWHeader pow;
    std::vector<uint8_t> flag;
    EciesPacket enc;

    SERIALIZE_METHODS(Envelope, obj)
    {
        READWRITE(obj.kind, obj.pow, LIMITED_BYTES(obj.flag, MAX_FLAG_BYTES), obj.enc);
    }

    //! What pow.payload_hash must equal for this envelope.
    uint256 ExpectedPayloadHash() const
    {
        // Constructed explicitly: libc++ 14 (the Ubuntu 22.04 CI compiler)
        // ships no std::span range constructor, so a const vector does not
        // convert on its own.
        return p2pmsg::PayloadHash(pow.version, enc.MsgHash(),
                                   std::span<const uint8_t>{flag.data(), flag.size()});
    }
};

//! Broadcasts a fresh envelope to the stem successor (Dandelion) or, if no stem
//! route exists, to all relay peers.
using BroadcastFn = std::function<void(bool stem, const Envelope&)>;
//! Relay an already-received envelope to all peers EXCEPT its origin, so it
//! floods the network. Kind-blind: called for every new valid message whether
//! or not this node understands or can decrypt it.
//!
//! `wire_stem` is how the envelope ARRIVED (dp2pmsg or p2pmsg), which is not
//! the same as `stem`: a received stem packet is rolled over into fluff with
//! some probability, and a duplicate is always re-flooded. The router needs
//! the wire fact, because an envelope that arrived as a flood was already
//! flooded by its sender and must not be reflected back at it.
using RelayFn = std::function<void(int64_t origin_peer, bool stem, bool wire_stem, const Envelope&)>;

//! Which local key class decrypted an inbound message.
enum class RecipientKey : uint8_t {
    INBOX,     //!< our stable node inbox key
    BROADCAST, //!< the well-known broadcast key (anyone can read)
    SESSION,   //!< a per-request session key registered via AddSessionKey
};

//! The local key classes a kind may arrive under, fixed per kind at
//! RegisterHandler. The transport drops a message that decrypts under any
//! other class before its handler runs, exactly as if it had decrypted under
//! no key, so how a node treats a key cannot be probed by sending it other
//! kinds. Every field defaults to false: a kind accepts nothing it does not
//! name, and a user reply key, handed to a correspondent for replies, is
//! accepted only by kinds that say so.
struct AllowedRecipients {
    bool inbox{false};
    bool broadcast{false};
    bool session{false};    //!< internal session keys (RFQ replies, candidate pulls)
    bool user_reply{false}; //!< session keys minted by mintp2pmsgreplykey
};

//! The set each built-in kind is registered with, named after the key its
//! senders encrypt to.
//! PING: sendp2pping addresses a node by its published inbox key (debug).
inline constexpr AllowedRecipients RECIPIENTS_PING{.inbox = true};
//! AGG_ANN, RFQ_REQ, ORDER_ANN: public announcements, always sent to the
//! broadcast key. Under our inbox key an AGG_ANN would get a candidate built
//! from our coins sent back, and an RFQ_REQ would queue a match the operator
//! may answer, either linking our published identity to coins.
inline constexpr AllowedRecipients RECIPIENTS_AGG_ANN{.broadcast = true};
inline constexpr AllowedRecipients RECIPIENTS_RFQ_REQ{.broadcast = true};
inline constexpr AllowedRecipients RECIPIENTS_ORDER_ANN{.broadcast = true};
//! CANDIDATE_TX, RFQ_QUOTE: replies to a pull or RFQ request, encrypted to the
//! internal session key the request carried.
inline constexpr AllowedRecipients RECIPIENTS_CANDIDATE_TX{.session = true};
inline constexpr AllowedRecipients RECIPIENTS_RFQ_QUOTE{.session = true};
//! USER_DATA: sendp2pmsg to an inbox key, a minted reply key or "broadcast".
//! Never an internal session key: those are broadcast on the bus, so anyone
//! could inject entries indistinguishable from real replies.
inline constexpr AllowedRecipients RECIPIENTS_USER_DATA{.inbox = true, .broadcast = true, .user_reply = true};

// Invariants the handlers rely on now that they no longer recheck the key.
// Widening a set past one of these reopens the hole named beside it.
static_assert(!RECIPIENTS_USER_DATA.session,
              "internal session keys are public on the bus: USER_DATA under one would be an injected reply");
static_assert(!RECIPIENTS_CANDIDATE_TX.inbox && !RECIPIENTS_CANDIDATE_TX.broadcast,
              "cover readable outside our own pull key is unsolicited or public, and can be subtracted from an aggregate");
static_assert(!RECIPIENTS_AGG_ANN.inbox && !RECIPIENTS_RFQ_REQ.inbox,
              "answering a request sent to our published inbox key links our identity to our coins");
static_assert(!RECIPIENTS_PING.user_reply && !RECIPIENTS_AGG_ANN.user_reply && !RECIPIENTS_RFQ_REQ.user_reply &&
                  !RECIPIENTS_ORDER_ANN.user_reply && !RECIPIENTS_CANDIDATE_TX.user_reply && !RECIPIENTS_RFQ_QUOTE.user_reply,
              "a user reply key is handed to a correspondent for USER_DATA only");

//! Decrypted, authenticated inbound message handed to a feature module.
struct InboundMessage {
    PayloadKind kind;
    int64_t from_peer;
    blsct::PublicKey sender_session; //!< the envelope's ephemeral pubkey
    RecipientKey recipient{RecipientKey::INBOX}; //!< which local key decrypted it
    //! For RecipientKey::SESSION: the session PUBKEY that decrypted the
    //! message, and whether it was minted for the user (mintp2pmsgreplykey)
    //! rather than opened by an internal subsystem (RFQ reply, candidate
    //! pull). Internal session keys are broadcast on the bus, so anyone can
    //! encrypt to them -- a kind that stores "session-scoped" user data must
    //! accept user_reply but not session (see AllowedRecipients), or an
    //! observer can inject entries that look like replies to the app's own
    //! minted keys.
    blsct::PublicKey recipient_session;
    bool recipient_user_reply{false};
    std::vector<uint8_t> body;       //!< decrypted terminal payload
};
using MessageHandler = std::function<void(const InboundMessage&)>;

//! Sink for FLAGGED envelopes this node relayed, so a peer that was offline can
//! retrieve them later (see p2pmsg/archive.h). Receives the envelope exactly as
//! it arrived on the wire -- ciphertext, undecrypted, and undecryptable by this
//! node in the general case. Called on a WORKER thread, never the net thread,
//! because it writes to disk.
using ArchiveFn = std::function<void(int64_t received_at, uint8_t kind,
                                     std::span<const uint8_t> flag,
                                     std::span<const uint8_t> envelope)>;

/**
 * Owns the node's inbound session key, the worker pool feeding heavy crypto,
 * the replay cache, and the per-kind feature handlers. The net thread calls
 * OnWire() which does only cheap checks + enqueue; decryption and dispatch run
 * on the worker pool.
 */
class Transport
{
public:
    struct Options {
        uint32_t pow_bits{DEFAULT_POW_BITS};
        size_t replay_cache_bytes{1 << 20}; // 1 MiB
        //! Relay rate limit (token bucket). PoW gates per-message cost but is
        //! reusable across all peers, so a sender that grinds continuously could
        //! otherwise make this node fan every message out to all peers without
        //! bound. Cap the messages this node relays per second (sustained) with a
        //! burst allowance. Exceeding the budget drops the *relay* only; we still
        //! decrypt and handle messages addressed to us.
        uint32_t relay_tokens_per_sec{200};
        uint32_t relay_burst{400};
        //! Encryption-prekey rotation. The node has a stable IDENTITY key (its
        //! address, which signs prekeys) and a rotating PREKEY that peers
        //! actually encrypt confidential messages to. Rotating the prekey bounds
        //! two things without disturbing reachability: linkage of confidential
        //! replies resets each epoch, and an in-memory prekey extraction exposes
        //! at most one epoch (plus the grace ring) of past traffic rather than
        //! the whole run. `prekey_grace_keys` previous prekeys are retained for
        //! trial-decryption so a message encrypted to the prekey we published
        //! just before a rotation still decrypts.
        //!
        //! Rotation is MANUAL by default (`prekey_rotation_secs == 0`): the inbox
        //! prekey is a contact address, and rotating it on a timer would silently
        //! break senders who cached it beyond the grace window. A user can force a
        //! privacy reset with the `rotatep2pmsginbox` RPC, or opt into periodic
        //! rotation by setting `prekey_rotation_secs > 0`.
        int64_t prekey_rotation_secs{0};
        size_t prekey_grace_keys{1};
    };

    //! What a session key was opened for. USER_REPLY keys (mintp2pmsgreplykey)
    //! get their own registration bound and never evict INTERNAL keys (RFQ
    //! replies, candidate pulls) or vice versa: a chat app minting one key
    //! per conversation must not silently kill in-flight swap/pull traffic.
    enum class SessionPurpose : uint8_t { INTERNAL, USER_REPLY };

    //! Hard cap on simultaneously-registered session keys. Each open key is
    //! trial-decrypted against every inbound message that misses the inbox and
    //! broadcast keys (O(keys) heavy BLS ops per message), so the set must stay
    //! bounded even if a caller opens many requests without dropping them.
    static constexpr size_t MAX_SESSION_KEYS = 256;
    //! Separate bound for user-minted reply keys within the table above.
    static constexpr size_t MAX_USER_REPLY_KEYS = 64;

    Transport(WorkerPool& pool, BroadcastFn broadcast, RelayFn relay, Options opts);
    Transport(WorkerPool& pool, BroadcastFn broadcast, RelayFn relay)
        : Transport(pool, std::move(broadcast), std::move(relay), Options{}) {}

    //! The node's stable IDENTITY key: its p2pmsg address. Signs the rotating
    //! prekey so a sender can verify a fetched prekey belongs to this identity.
    //! Ephemeral per run by default; persisted across runs when the operator
    //! injects a saved key via SetIdentity (opt-in, see -p2pmsgpersistidentity).
    blsct::PublicKey IdentityPubKey() const EXCLUSIVE_LOCKS_REQUIRED(!m_inbox_mutex);

    //! The current inbox PREKEY: peers encrypt confidential messages to this.
    //! Returns a copy because the prekey rotates, so a caller must re-read it
    //! rather than cache a reference.
    blsct::PublicKey InboxPubKey() const EXCLUSIVE_LOCKS_REQUIRED(!m_inbox_mutex);

    //! The identity's signature over the current prekey (over prekey.GetVch()).
    //! Published alongside IdentityPubKey()/InboxPubKey() as a prekey bundle so a
    //! sender can authenticate the prekey before encrypting to it.
    blsct::Signature PrekeySig() const EXCLUSIVE_LOCKS_REQUIRED(!m_inbox_mutex);

    //! Replace the identity keypair (e.g. with a persisted one loaded at
    //! startup) and re-sign the current prekey under it. Call before the node is
    //! live. Safe to call from any thread.
    void SetIdentity(const blsct::PrivateKey& priv) EXCLUSIVE_LOCKS_REQUIRED(!m_inbox_mutex);

    //! Export the raw identity private scalar (for persistence). Empty span-safe;
    //! the caller must treat the bytes as secret.
    std::vector<unsigned char> IdentityPrivBytes() const EXCLUSIVE_LOCKS_REQUIRED(!m_inbox_mutex);

    //! The node's FMD clue key (FMD_CLUE_KEY_SIZE bytes): what a sender needs
    //! in order to flag a message so this node can retrieve it from an archive
    //! after being offline. Rotates with the inbox prekey -- a detection key
    //! keeps working on future flags, so its lifetime is bounded by the epoch.
    std::vector<uint8_t> FmdClueKeyBytes() const EXCLUSIVE_LOCKS_REQUIRED(!m_inbox_mutex);

    //! The identity's signature over the clue key bytes, published in the
    //! bundle so a sender can authenticate a fetched clue key. Flagging to an
    //! attacker-substituted clue key hands them the retrieval side.
    blsct::Signature FmdSig() const EXCLUSIVE_LOCKS_REQUIRED(!m_inbox_mutex);

    //! Detection key at false-positive rate 2^-precision. SECRET: whoever holds
    //! it can test every future flag at that precision until the next rotation.
    //! Empty when precision is 0 or above FMD_GAMMA.
    std::vector<uint8_t> FmdDetectionKey(size_t precision) const EXCLUSIVE_LOCKS_REQUIRED(!m_inbox_mutex);

    //! Install a sink for flagged envelopes. Call before the node is live.
    //! Without one, flags are still relayed and verified but nothing is kept.
    void SetArchiveSink(ArchiveFn fn) EXCLUSIVE_LOCKS_REQUIRED(!m_archive_mutex);

    //! Rotate the inbox prekey now: the current prekey priv moves into the grace
    //! ring (trimmed to Options::prekey_grace_keys), a fresh prekey becomes
    //! current, and it is re-signed under the identity. Safe from any thread.
    void RotatePrekey() EXCLUSIVE_LOCKS_REQUIRED(!m_inbox_mutex);

    //! Rotate iff at least Options::prekey_rotation_secs have elapsed since the
    //! last rotation (no-op when periodic rotation is disabled, the default).
    void MaybeRotatePrekey() EXCLUSIVE_LOCKS_REQUIRED(!m_inbox_mutex);

    //! Sign a 32-byte digest under this node's stable identity key. Prefer
    //! SignEphemeral for anything that goes on the wire; identity signatures link
    //! the signature to this node.
    blsct::Signature SignWithIdentity(const uint256& digest) const
        EXCLUSIVE_LOCKS_REQUIRED(!m_inbox_mutex);

    //! Sign `digest` under a FRESH, single-use keypair and return the matching
    //! pubkey to publish as the quote's `session_eph`. A self-signed quote only
    //! needs integrity, not identity — signing every quote/order with the stable
    //! inbox key instead makes all of a node's RFQ activity linkable to one
    //! pubkey (and, via getp2pmsginfo, to the node). A per-quote key gives the
    //! same tamper-resistance with no cross-quote linkage. Prefer this over
    //! SignWithIdentity for anything that goes on the wire.
    std::pair<blsct::PublicKey, blsct::Signature> SignEphemeral(const uint256& digest) const;

    //! Register a per-request session keypair so inbound messages encrypted to
    //! `pub` (e.g. an RFQ taker's fresh `reply_key`) are decrypted alongside the
    //! node inbox key. `expiry` is a unix-seconds bound past which the key is
    //! pruned (0 = no expiry; caller must DropSessionKey explicitly). Cheap; safe
    //! to call from any thread. Trial-decrypt cost is O(open session keys), so
    //! callers should drop keys once their request window closes.
    //! Returns false only for USER_REPLY keys when MAX_USER_REPLY_KEYS live
    //! keys already exist (INTERNAL keys evict their own oldest instead).
    bool AddSessionKey(const blsct::PublicKey& pub, const blsct::PrivateKey& priv,
                       int64_t expiry, SessionPurpose purpose = SessionPurpose::INTERNAL)
        EXCLUSIVE_LOCKS_REQUIRED(!m_session_mutex);

    //! Forget a previously registered session key. No-op if absent.
    void DropSessionKey(const blsct::PublicKey& pub)
        EXCLUSIVE_LOCKS_REQUIRED(!m_session_mutex);

    //! True if `pub` is a live session key this node registered. Lets a handler
    //! recognise its own request when the network hands it back (see OnWire's
    //! self-echo delivery).
    bool HasSessionKey(const blsct::PublicKey& pub) const
        EXCLUSIVE_LOCKS_REQUIRED(!m_session_mutex);

    //! Register the handler for an application kind, and the key classes it
    //! is accepted under (see AllowedRecipients). The set comes before the
    //! handler so it reads at the top of a long lambda. Call before the net
    //! is live.
    void RegisterHandler(PayloadKind kind, AllowedRecipients allowed, MessageHandler handler);

    //! Net-thread entrypoint. `stem` = arrived as dp2pmsg. Parses the envelope,
    //! verifies the mandatory PoW + timestamp, checks the replay cache. If the
    //! message is new and valid it is RELAYED to all other peers (kind-blind, so
    //! the bus carries apps this node does not implement) and a decrypt job is
    //! enqueued for our own handlers. Returns the disposition.
    enum class WireResult { Enqueued, RejectInvalid, RejectPoW, RejectStale, RejectReplay, Dropped };
    //! `wire_stem` is whether the envelope arrived as dp2pmsg, which the caller
    //! may have already rolled over into fluff in `stem`. The overload without
    //! it is for callers that did no rollover, where the two are the same.
    WireResult OnWire(int64_t from_peer, bool stem, bool wire_stem, std::span<const uint8_t> body)
        EXCLUSIVE_LOCKS_REQUIRED(!m_replay_mutex, !m_relay_limit_mutex);
    WireResult OnWire(int64_t from_peer, bool stem, std::span<const uint8_t> body)
        EXCLUSIVE_LOCKS_REQUIRED(!m_replay_mutex, !m_relay_limit_mutex)
    {
        return OnWire(from_peer, stem, /*wire_stem=*/stem, body);
    }

    //! Whether `recipient` can be encrypted to: false for the identity or an
    //! invalid point. A network-supplied reply key can be exactly that, and
    //! encrypting to it would derive the AEAD key from a public constant with
    //! ZERO_NONCE reuse.
    static bool IsValidRecipient(const blsct::PublicKey& recipient);

    //! Build + encrypt + PoW-stamp + broadcast an outbound message to
    //! `recipient`'s session key. PoW is always applied. Heavy; call off the net
    //! thread.
    //! Returns false without sending when `recipient` fails IsValidRecipient
    //! or the PoW grind is interrupted by shutdown. It never throws, so it is
    //! safe on a background thread, where a throw would reach TraceThread and
    //! terminate the node.
    //!
    //! Concurrent calls for the same (kind, recipient) leave in the order they
    //! entered Send(), not in PoW-grind completion order — see SendStream.
    //!
    //! `flag`, when non-empty, is an FMD detection flag (see p2pmsg/fmd.h)
    //! produced from the RECIPIENT's clue key. It is bound by the proof of
    //! work. Callers that do not care about offline retrieval pass nothing.
    [[nodiscard]] bool Send(const blsct::PublicKey& recipient, PayloadKind kind,
                            std::vector<uint8_t> body, bool stem,
                            std::vector<uint8_t> flag = {})
        EXCLUSIVE_LOCKS_REQUIRED(!m_send_order_mutex, !m_replay_mutex);

    //! Signal that the node is shutting down so any in-flight PoW grind on a
    //! worker aborts promptly instead of blocking the pool-stop join. Call
    //! before stopping the worker pool. Idempotent, safe from any thread.
    void Interrupt() EXCLUSIVE_LOCKS_REQUIRED(!m_send_order_mutex)
    {
        m_interrupt.store(true, std::memory_order_relaxed);
        // Wake senders parked on the send-order gate so they abandon promptly
        // instead of waiting out a predecessor's (also aborting) grind. Pass
        // through the gate's mutex first: a sender that read the flag before
        // the store above holds it until wait() releases it, so the
        // notification cannot land in that gap and be lost.
        { LOCK(m_send_order_mutex); }
        m_send_order_cv.notify_all();
    }

    //! Total PING payloads decrypted+dispatched to us. Debug/observability.
    uint64_t PingsReceived() const { return m_pings_received.load(std::memory_order_relaxed); }

    //! Test hook: if non-zero, used as "now". Atomic because Now() is read from
    //! both the net thread (OnWire) and worker threads (HandleJob).
    std::atomic<int64_t> now_override{0};

private:
    //! Decrypt + dispatch one enqueued job. Runs on a worker thread; touches no
    //! shared state guarded by m_replay_mutex.
    void HandleJob(const Job& job)
        EXCLUSIVE_LOCKS_REQUIRED(!m_session_mutex, !m_inbox_mutex);
    int64_t Now() const;

    //! Token-bucket gate for relay fan-out. Returns true (and consumes a token)
    //! if this node may relay another message now; false when the budget is
    //! spent. See Options::relay_tokens_per_sec.
    bool AllowRelay() EXCLUSIVE_LOCKS_REQUIRED(!m_relay_limit_mutex);

    //! FIFO gate that makes outbound order match SUBMISSION order.
    //!
    //! Send() grinds the mandatory PoW on the caller's thread, and a grind is a
    //! geometric search: its duration has the same order of magnitude as its
    //! mean (~2^pow_bits hashes), so two messages handed to Send() a few
    //! milliseconds apart routinely finish grinding in the opposite order. With
    //! each sender broadcasting the moment its own grind lands, an application
    //! that sends a burst (a few chat lines typed in a row, one RPC each) puts
    //! them on the wire in an order unrelated to the order it asked for, and
    //! the recipient stores them that way.
    //!
    //! So a sender takes a ticket when it ENTERS Send(), grinds in parallel
    //! with everyone else, and only then waits for its turn to broadcast. The
    //! CPU work stays concurrent; just the emission is serialized.
    //!
    //! Tickets are per (kind, recipient) — one conversation, one queue — so a
    //! slow grind delays only the stream it belongs to, never RFQ/aggregation
    //! traffic to other keys. This orders what THIS node emits; multi-hop
    //! propagation can still deliver out of order, so an application that
    //! needs a total order must carry its own sequence in the payload.
    struct SendStream {
        uint64_t next_ticket{0}; //!< handed to the next caller
        uint64_t now_serving{0}; //!< ticket currently allowed to broadcast
        size_t holders{0};       //!< live tickets; the entry dies at 0
    };
    using StreamKey = std::pair<uint8_t, std::vector<unsigned char>>;

    //! Take this stream's next ticket. Pair with exactly one ReleaseSendTurn.
    uint64_t TakeSendTicket(const StreamKey& key)
        EXCLUSIVE_LOCKS_REQUIRED(!m_send_order_mutex);

public:
    //! Tickets issued across all streams since startup.
    //!
    //! Exists for tests. Submission order is only defined once a caller has
    //! actually CLAIMED its ticket, and a test that submits concurrently has no
    //! other way to observe that moment: the claim happens inside Send(), after
    //! the argument checks, so "the thread is about to call Send()" is a
    //! different event. Waiting on this instead of sleeping across that gap is
    //! what makes such a test deterministic.
    uint64_t SendTicketsIssued() const { return m_send_tickets_issued.load(std::memory_order_acquire); }

private:
    //! Block until `ticket` may broadcast. False = shutting down, abandon.
    bool AwaitSendTurn(const StreamKey& key, uint64_t ticket)
        EXCLUSIVE_LOCKS_REQUIRED(!m_send_order_mutex);
    //! Hand the stream to the next ticket. Must run on every exit path.
    void ReleaseSendTurn(const StreamKey& key, uint64_t ticket)
        EXCLUSIVE_LOCKS_REQUIRED(!m_send_order_mutex);

    WorkerPool& m_pool;
    //! Set by Interrupt() at shutdown; polled by the PoW grind so a worker
    //! mid-grind does not hold up the pool-stop join.
    std::atomic<bool> m_interrupt{false};
    BroadcastFn m_broadcast;
    RelayFn m_relay;
    Options m_opts;

    //! Identity + inbox-prekey state, all under one lock because RotatePrekey /
    //! SetIdentity (RPC/scheduler), the pubkey accessors (RPC/net) and HandleJob
    //! (workers) all touch it. Heavy BLS decrypts snapshot the privs under the
    //! lock and run outside it.
    mutable Mutex m_inbox_mutex;
    //! Stable identity: the node's address, and the signer of the prekey.
    blsct::PrivateKey m_identity_priv GUARDED_BY(m_inbox_mutex);
    blsct::PublicKey m_identity_pub GUARDED_BY(m_inbox_mutex);
    //! Current inbox prekey: the actual ECIES target for confidential messages.
    blsct::PrivateKey m_inbox_priv GUARDED_BY(m_inbox_mutex);
    blsct::PublicKey m_inbox_pub GUARDED_BY(m_inbox_mutex);
    //! Identity's signature over m_inbox_pub.GetVch(), published in the bundle.
    blsct::Signature m_prekey_sig GUARDED_BY(m_inbox_mutex);
    //! Sink for flagged envelopes, if this node archives. The atomic lets the
    //! common case (no archive, or an unflagged envelope) skip the lock.
    mutable Mutex m_archive_mutex;
    ArchiveFn m_archive GUARDED_BY(m_archive_mutex);
    std::atomic<bool> m_has_archive{false};

    //! FMD root secret and the identity's signature over the derived clue key.
    //! Rotated with the prekey, for the same reason: both are contact material
    //! whose compromise window should be bounded by the epoch.
    FmdSecretKey m_fmd_key GUARDED_BY(m_inbox_mutex);
    blsct::Signature m_fmd_sig GUARDED_BY(m_inbox_mutex);
    //! Recently-retired prekey privs, newest first, kept for a grace window so a
    //! message encrypted to the prekey we just rotated out still decrypts.
    //! Bounded by Options::prekey_grace_keys; entries drop (and their key
    //! material frees) past that, bounding the key-extraction decryption window.
    std::deque<blsct::PrivateKey> m_inbox_prev GUARDED_BY(m_inbox_mutex);
    int64_t m_inbox_rotated_at GUARDED_BY(m_inbox_mutex){0};

    //! Per-request session keys (e.g. RFQ taker reply_keys) trial-decrypted in
    //! addition to the inbox key. Snapshotted under the lock, then used outside
    //! it so heavy BLS decrypts never run while the mutex is held.
    struct SessionKey {
        blsct::PrivateKey priv;
        int64_t expiry; //!< unix seconds; 0 = no auto-expiry
        SessionPurpose purpose{SessionPurpose::INTERNAL};
    };
    mutable Mutex m_session_mutex;
    std::vector<std::pair<blsct::PublicKey, SessionKey>> m_session_keys GUARDED_BY(m_session_mutex);

    std::array<MessageHandler, 256> m_handlers{};
    std::array<AllowedRecipients, 256> m_allowed{};

    std::atomic<uint64_t> m_pings_received{0};

    Mutex m_replay_mutex;
    CuckooCache::cache<uint256, SignatureCacheHasher> m_replay GUARDED_BY(m_replay_mutex);
    //! Messages this node has already relayed in FLUFF mode (see OnWire's
    //! loop-tolerant relay policy). Together with m_replay this gives each
    //! message a per-node relay budget of one stem pass plus one flood pass,
    //! which is what lets a message escape a stem loop instead of dying in
    //! the loop members' replay caches.
    CuckooCache::cache<uint256, SignatureCacheHasher> m_fluff_relayed GUARDED_BY(m_replay_mutex);
    //! Hashes of messages THIS node originated (inserted by Send). The echo
    //! of our own message must relay exactly like any other node's duplicate
    //! (one metered fluff, then drops) or the originator is distinguishable
    //! on the wire -- but unlike a true duplicate it still gets one local
    //! decrypt/dispatch, so sending to one's own inbox keeps working.
    CuckooCache::cache<uint256, SignatureCacheHasher> m_sent GUARDED_BY(m_replay_mutex);

    Mutex m_relay_limit_mutex;
    double m_relay_tokens GUARDED_BY(m_relay_limit_mutex){0.0};
    int64_t m_relay_last_refill GUARDED_BY(m_relay_limit_mutex){0};

    //! Live send streams. Only streams with a send in flight are present, so
    //! the map is bounded by concurrent senders, not by peers or keys ever seen.
    Mutex m_send_order_mutex;
    //! Monotonic count of tickets handed out; see SendTicketsIssued().
    std::atomic<uint64_t> m_send_tickets_issued{0};
    std::map<StreamKey, SendStream> m_send_streams GUARDED_BY(m_send_order_mutex);
    std::condition_variable m_send_order_cv;
};

//! Process-wide active transport, set by init when -p2pmsg is enabled and
//! cleared on shutdown. The net thread reads it to dispatch inbound p2pmsg
//! packets. nullptr means the feature is disabled — net code must null-check.
//!
//! These process-global accessors also let the wallet module reach the p2pmsg
//! subsystems: a wallet RPC's request.context is a WalletContext, not a
//! NodeContext, so it cannot use EnsureAnyNodeContext. The subsystems are
//! single-instance per process, so a global handle (set at init, cleared at
//! shutdown) is the clean seam — same pattern the net thread already uses.
void SetActiveTransport(Transport* transport);
Transport* GetActiveTransport();

} // namespace p2pmsg

#endif // BITCOIN_P2PMSG_TRANSPORT_H
