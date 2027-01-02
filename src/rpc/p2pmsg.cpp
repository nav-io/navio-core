// Copyright (c) 2026 The Navio Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <aggregation/combine.h>
#include <aggregation/pool.h>
#include <aggregation/pull.h>
#include <aggregation/session.h>
#include <blsct/arith/blst/blst_scalar.h>
#include <blsct/private_key.h>
#include <blsct/public_key.h>
#include <chainparams.h>
#include <consensus/amount.h>
#include <core_io.h>
#include <ctokens/tokenid.h>
#include <net.h>
#include <node/context.h>
#include <node/transaction.h>
#include <p2pmsg/archive.h>
#include <p2pmsg/crypto.h>
#include <p2pmsg/fmd.h>
#include <p2pmsg/transport.h>
#include <p2pmsg/user_inbox.h>
#include <policy/policy.h>
#include <primitives/transaction.h>
#include <protocol.h>
#include <random.h>
#include <rfq/intent_store.h>
#include <rfq/matcher.h>
#include <rfq/order_cache.h>
#include <rfq/quote.h>
#include <rfq/request.h>
#include <rpc/protocol.h>
#include <rpc/request.h>
#include <rpc/server.h>
#include <rpc/server_util.h>
#include <rpc/util.h>
#include <streams.h>
#include <univalue.h>
#include <util/check.h>
#include <util/strencodings.h>
#include <util/time.h>
#include <util/transaction_identifier.h>
#include <validation.h>

#include <algorithm>
#include <cmath>
#include <limits>
#include <optional>

static RPCHelpMan getp2pmsginfo()
{
    return RPCHelpMan{
        "getp2pmsginfo",
        "\nReturn state of the encrypted p2p messaging subsystem (debug).\n",
        {},
        RPCResult{
            RPCResult::Type::OBJ, "", "",
            {
                {RPCResult::Type::BOOL, "enabled", "Whether the subsystem is active"},
                {RPCResult::Type::STR_HEX, "identity_pubkey", /*optional=*/true, "This node's stable identity pubkey (its address; signs the rotating prekey)"},
                {RPCResult::Type::STR_HEX, "inbox_pubkey", /*optional=*/true, "The current inbox PREKEY peers encrypt confidential messages to (rotates; authenticate it with prekey_sig under identity_pubkey)"},
                {RPCResult::Type::STR_HEX, "prekey_sig", /*optional=*/true, "identity_pubkey's signature over inbox_pubkey, so a fetched prekey can be verified as belonging to this identity"},
                {RPCResult::Type::STR_HEX, "fmd_clue_key", /*optional=*/true, "This node's fuzzy-message-detection clue key: what a SENDER needs in order to flag a message so this node can retrieve it from an archiving node after being offline. Rotates with the prekey. Verify fmd_sig before using it"},
                {RPCResult::Type::STR_HEX, "fmd_sig", /*optional=*/true, "identity_pubkey's signature over fmd_clue_key"},
                {RPCResult::Type::NUM, "fmd_gamma", /*optional=*/true, "Number of flag bits, i.e. the maximum detection precision this build supports (2^-gamma)"},
                {RPCResult::Type::NUM, "pings_received", /*optional=*/true, "PING payloads decrypted and dispatched to us"},
                {RPCResult::Type::BOOL, "leaf", /*optional=*/true, "Whether this node is a leaf (-p2pmsgleaf): it receives and sends but does not relay"},
                {RPCResult::Type::NUM, "relay_capable_peers", /*optional=*/true, "Connected peers advertising NODE_P2PMSG_V2 but not NODE_P2PMSG_LEAF (can relay this envelope format for us, and may be chosen as our Dandelion++ stem successor). Block-relay-only connections are not counted: they carry no p2pmsg traffic. Note this is a lower bound on network participation: capability rides ADDR gossip, so many more nodes may be reachable indirectly."},
                {RPCResult::Type::NUM, "leaf_peers", /*optional=*/true, "Connected peers advertising NODE_P2PMSG_V2 plus NODE_P2PMSG_LEAF: receive-only bus clients that get our fluff traffic but are never chosen as a Dandelion++ stem successor. Block-relay-only connections are not counted."},
                {RPCResult::Type::NUM, "archive_peers", /*optional=*/true, "Connected peers advertising NODE_P2PMSG_ARCHIVE: peers that retain flagged envelopes and will serve them back, so a client that was offline can catch up through them."},
                {RPCResult::Type::OBJ, "archive", /*optional=*/true, "This node's own envelope archive (-p2pmsgarchive)", {
                    {RPCResult::Type::NUM, "entries", "Archived envelopes"},
                    {RPCResult::Type::NUM, "bytes", "Bytes they occupy"},
                    {RPCResult::Type::NUM, "oldest_id", "Lowest surviving entry id, 0 if empty. Anything below it was pruned and is gone"},
                    {RPCResult::Type::NUM, "newest_id", "Highest assigned entry id, 0 if empty"},
                    {RPCResult::Type::NUM, "retention_days", "Age cap in days, 0 = no age limit"},
                    {RPCResult::Type::NUM, "max_bytes", "Size cap"},
                    {RPCResult::Type::NUM, "query_base_bits", "Base proof-of-work difficulty a query must pay, before the term that scales with the size of the scan"},
                }},
                {RPCResult::Type::OBJ, "store", /*optional=*/true, "The user-message store listp2pmsgs reads (absent when -p2pmsgstoresize=0)", {
                    {RPCResult::Type::NUM, "entries", "Stored messages"},
                    {RPCResult::Type::NUM, "bytes", "Bytes they occupy"},
                    {RPCResult::Type::NUM, "last_id", "Highest message id assigned so far, 0 if none ever was. Ids never repeat, so it stays put when messages are cleared or pruned: pass it as listp2pmsgs' since_id to receive only messages from now on. Passed to clearp2pmsgs it drops everything stored by then, read or not; to drop only what you have read, pass the highest id listp2pmsgs returned instead"},
                    {RPCResult::Type::NUM, "undecodable", "Messages on disk this node cannot read, e.g. written under a different obfuscation key or an incompatible store format. They are kept, but not listed and not counted in entries, bytes or toward -p2pmsgstoresize; clearp2pmsgs removes those in its range"},
                }},
            }},
        RPCExamples{HelpExampleCli("getp2pmsginfo", "") + HelpExampleRpc("getp2pmsginfo", "")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            UniValue obj(UniValue::VOBJ);
            p2pmsg::Transport* t = p2pmsg::GetActiveTransport();
            if (t == nullptr) {
                obj.pushKV("enabled", false);
                return obj;
            }
            obj.pushKV("enabled", true);
            obj.pushKV("identity_pubkey", HexStr(t->IdentityPubKey().GetVch()));
            obj.pushKV("inbox_pubkey", HexStr(t->InboxPubKey().GetVch()));
            obj.pushKV("prekey_sig", HexStr(t->PrekeySig().GetVch()));
            obj.pushKV("fmd_clue_key", HexStr(t->FmdClueKeyBytes()));
            obj.pushKV("fmd_sig", HexStr(t->FmdSig().GetVch()));
            obj.pushKV("fmd_gamma", (uint64_t)p2pmsg::FMD_GAMMA);
            obj.pushKV("pings_received", (uint64_t)t->PingsReceived());
            node::NodeContext& node = EnsureAnyNodeContext(request.context);
            if (node.connman) {
                obj.pushKV("leaf", (node.connman->GetLocalServices() & NODE_P2PMSG_LEAF) != 0);
                uint64_t capable = 0;
                uint64_t leaves = 0;
                uint64_t archives = 0;
                node.connman->ForEachNode([&capable, &leaves, &archives](CNode* pnode) {
                    const uint64_t their = pnode->m_their_services.load();
                    // The format bit says the peer speaks v2 at all; the leaf
                    // bit says not to stem to it. A peer claiming neither is
                    // not part of this overlay, and neither is a
                    // block-relay-only connection whatever it claims: relay
                    // never sends p2pmsg traffic over one (see forward() in
                    // init.cpp), so counting it would overstate our routes.
                    if (!pnode->IsBlockOnlyConn() && (their & NODE_P2PMSG_V2) != 0) {
                        if ((their & NODE_P2PMSG_LEAF) != 0) ++leaves;
                        else ++capable;
                    }
                    // Archiving is orthogonal to relaying, so count it separately
                    // rather than as another branch of the same chain.
                    if ((their & NODE_P2PMSG_ARCHIVE) != 0) ++archives;
                });
                obj.pushKV("relay_capable_peers", capable);
                obj.pushKV("leaf_peers", leaves);
                obj.pushKV("archive_peers", archives);
            }
            if (p2pmsg::EnvelopeArchive* archive = p2pmsg::GetActiveArchive()) {
                UniValue a(UniValue::VOBJ);
                a.pushKV("entries", archive->Count());
                a.pushKV("bytes", archive->TotalBytes());
                a.pushKV("oldest_id", archive->OldestId());
                a.pushKV("newest_id", archive->NewestId());
                a.pushKV("retention_days", archive->RetentionSeconds() / (24 * 3600));
                a.pushKV("max_bytes", archive->MaxTotalBytes());
                a.pushKV("query_base_bits", (uint64_t)archive->StampBaseBits());
                obj.pushKV("archive", a);
            }
            if (node.p2pmsg_user_inbox) {
                const p2pmsg::UserInbox::Stats stats{node.p2pmsg_user_inbox->GetStats()};
                UniValue st(UniValue::VOBJ);
                st.pushKV("entries", stats.count);
                st.pushKV("bytes", stats.bytes);
                st.pushKV("last_id", stats.last_id);
                st.pushKV("undecodable", stats.undecodable);
                obj.pushKV("store", st);
            }
            return obj;
        },
    };
}

static RPCHelpMan rotatep2pmsginbox()
{
    return RPCHelpMan{
        "rotatep2pmsginbox",
        "\nRotate the p2p-messaging inbox prekey now (manual privacy reset). The\n"
        "stable node identity is unchanged; only the encryption prekey peers\n"
        "target is replaced and re-signed. The previous prekey stays decryptable\n"
        "for a short grace window so in-flight messages are not lost.\n",
        {},
        RPCResult{RPCResult::Type::OBJ, "", "", {
            {RPCResult::Type::STR_HEX, "inbox_pubkey", "The new inbox prekey"},
            {RPCResult::Type::STR_HEX, "prekey_sig", "identity's signature over the new prekey"},
            {RPCResult::Type::STR_HEX, "fmd_clue_key", "The new detection clue key. Rotated with the prekey, so detection keys issued under the previous one stop matching"},
            {RPCResult::Type::STR_HEX, "fmd_sig", "identity's signature over the new clue key"},
            {RPCResult::Type::NUM, "fmd_gamma", "Maximum detection precision (2^-gamma)"},
        }},
        RPCExamples{HelpExampleCli("rotatep2pmsginbox", "") + HelpExampleRpc("rotatep2pmsginbox", "")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            p2pmsg::Transport* t = p2pmsg::GetActiveTransport();
            if (t == nullptr) throw JSONRPCError(RPC_MISC_ERROR, "p2pmsg disabled");
            t->RotatePrekey();
            UniValue obj(UniValue::VOBJ);
            obj.pushKV("inbox_pubkey", HexStr(t->InboxPubKey().GetVch()));
            obj.pushKV("prekey_sig", HexStr(t->PrekeySig().GetVch()));
            obj.pushKV("fmd_clue_key", HexStr(t->FmdClueKeyBytes()));
            obj.pushKV("fmd_sig", HexStr(t->FmdSig().GetVch()));
            obj.pushKV("fmd_gamma", (uint64_t)p2pmsg::FMD_GAMMA);
            return obj;
        },
    };
}

static RPCHelpMan getp2pmsgdetectionkey()
{
    return RPCHelpMan{
        "getp2pmsgdetectionkey",
        "\nDerive a fuzzy-message-detection key for this node's inbox at a chosen\n"
        "false-positive rate.\n"
        "\nThis is what you hand an ARCHIVING node so it can pick out the messages you\n"
        "missed while offline. It matches your messages plus a 2^-precision fraction of\n"
        "everyone else's, and the holder cannot tell the two apart.\n"
        "\nSECRET, and long-lived: whoever holds it can test every FUTURE flag at this\n"
        "precision until the clue key rotates (rotatep2pmsginbox). Lower precision means\n"
        "more decoys, more bandwidth, and a larger anonymity set; higher precision means\n"
        "the opposite. Choosing the maximum tells the holder exactly which messages are\n"
        "yours.\n",
        {
            {"precision", RPCArg::Type::NUM, RPCArg::Optional::NO, strprintf("False-positive exponent n (rate 2^-n), 1-%d", p2pmsg::FMD_GAMMA)},
        },
        RPCResult{RPCResult::Type::OBJ, "", "", {
            {RPCResult::Type::STR_HEX, "detection_key", "The detection key"},
            {RPCResult::Type::NUM, "precision", "The n it was derived for"},
            {RPCResult::Type::STR, "false_positive_rate", "2^-n as a decimal, for sanity-checking the choice"},
        }},
        RPCExamples{HelpExampleCli("getp2pmsgdetectionkey", "8") + HelpExampleRpc("getp2pmsgdetectionkey", "8")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            p2pmsg::Transport* t = p2pmsg::GetActiveTransport();
            if (t == nullptr) throw JSONRPCError(RPC_MISC_ERROR, "p2pmsg disabled");
            const int precision = request.params[0].getInt<int>();
            if (precision < 1 || precision > (int)p2pmsg::FMD_GAMMA) {
                throw JSONRPCError(RPC_INVALID_PARAMETER,
                                   strprintf("precision must be 1-%d", p2pmsg::FMD_GAMMA));
            }
            const auto dk = t->FmdDetectionKey((size_t)precision);
            if (dk.empty()) throw JSONRPCError(RPC_MISC_ERROR, "detection key derivation failed");
            UniValue obj(UniValue::VOBJ);
            obj.pushKV("detection_key", HexStr(dk));
            obj.pushKV("precision", precision);
            obj.pushKV("false_positive_rate", strprintf("%.12g", std::ldexp(1.0, -precision)));
            return obj;
        },
    };
}

static RPCHelpMan sendp2pping()
{
    return RPCHelpMan{
        "sendp2pping",
        "\nEncrypt a PING to the given inbox pubkey and broadcast it over p2pmsg (debug).\n",
        {
            {"inbox_pubkey", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Recipient inbox pubkey (hex), from getp2pmsginfo"},
            {"stem", RPCArg::Type::BOOL, RPCArg::Default{true}, "Send via the Dandelion stem variant"},
        },
        RPCResult{RPCResult::Type::BOOL, "", "Whether the message was queued for broadcast"},
        RPCExamples{HelpExampleCli("sendp2pping", "\"<hex>\"")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            p2pmsg::Transport* t = p2pmsg::GetActiveTransport();
            if (t == nullptr) throw JSONRPCError(RPC_MISC_ERROR, "p2pmsg disabled");

            const std::vector<unsigned char> vch = ParseHex(request.params[0].get_str());
            blsct::PublicKey recipient;
            if (!recipient.SetVch(vch)) {
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "invalid inbox_pubkey");
            }
            const bool stem = request.params[1].isNull() ? true : request.params[1].get_bool();

            return t->Send(recipient, p2pmsg::PayloadKind::PING, /*body=*/{0x70, 0x69, 0x6e, 0x67}, stem);
        },
    };
}

static p2pmsg::UserInbox& EnsureUserInbox(const JSONRPCRequest& request)
{
    node::NodeContext& node = EnsureAnyNodeContext(request.context);
    if (!node.p2pmsg_user_inbox) throw JSONRPCError(RPC_MISC_ERROR, "p2pmsg user-message store disabled (-p2pmsgstoresize=0 or -p2pmsg=0)");
    return *node.p2pmsg_user_inbox;
}

static RPCHelpMan sendp2pmsg()
{
    return RPCHelpMan{
        "sendp2pmsg",
        "\nEncrypt an application message to a recipient key and broadcast it over the p2pmsg bus.\n"
        "`recipient` selects the delivery mode:\n"
        " - an inbox (prekey) pubkey hex: confidential 1:1 delivery. Obtain it from the recipient's\n"
        "   getp2pmsginfo and verify its prekey_sig against their stable identity_pubkey.\n"
        " - a reply pubkey minted with mintp2pmsgreplykey on the other side: 1:1 delivery to that\n"
        "   one-shot session key (the RFQ reply pattern; does not expose the recipient's inbox).\n"
        " - the literal string \"broadcast\": public pub/sub — every node can read it, and nodes\n"
        "   SUBSCRIBED to `topic` (subscribep2pmsgtopic) store it.\n"
        "With stem propagation (default) observers cannot tell where a message entered the network.\n"
        "Not so for a leaf (-p2pmsgleaf), whose peers can tell that what it sends is its own.\n"
        "\nThe node interprets only `topic` (the pub/sub routing key). Everything else an application\n"
        "needs — sender identity, a reply key, threading, content type — must be framed inside the\n"
        "payload by the application; the transport deliberately adds no sender information.\n"
        "\nCalls to this RPC for the same recipient go out in the order they are received, even when\n"
        "issued concurrently (each send grinds proof-of-work for a variable time before it can be\n"
        "broadcast). That orders only what THIS node emits: messages still travel the bus over\n"
        "independent paths, so an application that needs a guaranteed order must carry its own\n"
        "sequence number in the payload.\n",
        {
            {"recipient", RPCArg::Type::STR, RPCArg::Optional::NO, "Recipient pubkey hex (inbox prekey or minted reply key), or \"broadcast\""},
            {"topic", RPCArg::Type::STR, RPCArg::Optional::NO, strprintf("Topic string, 1-%d bytes. Routing key for broadcast subscriptions and the store's filter column", p2pmsg::MAX_USER_MSG_TOPIC_BYTES)},
            {"payload", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, strprintf("Payload hex; topic and payload together must serialize to at most %d bytes. Applications needing more chunk and reassemble", p2pmsg::MAX_USER_MSG_BYTES)},
            {"stem", RPCArg::Type::BOOL, RPCArg::Default{true}, "Send via the Dandelion stem variant (hides the entry point, except on a leaf)"},
            {"cluekey", RPCArg::Type::STR_HEX, RPCArg::Optional::OMITTED, "The recipient's fmd_clue_key (from their getp2pmsginfo, verified against their identity via fmd_sig). Attaches a detection flag so the recipient can retrieve this message from an archiving node if they were offline. The flag carries NO recipient identifier: only someone holding the matching detection key can test it"},
        },
        RPCResult{RPCResult::Type::BOOL, "", "Whether the message was queued for broadcast"},
        RPCExamples{HelpExampleCli("sendp2pmsg", "\"<inboxhex>\" \"chat\" \"<payloadhex>\"") +
                    HelpExampleCli("sendp2pmsg", "\"broadcast\" \"my-app-announce\" \"<payloadhex>\"")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            p2pmsg::Transport* t = p2pmsg::GetActiveTransport();
            if (t == nullptr) throw JSONRPCError(RPC_MISC_ERROR, "p2pmsg disabled");

            const std::string recipient_str = request.params[0].get_str();
            blsct::PublicKey recipient;
            if (recipient_str == "broadcast") {
                recipient = p2pmsg::BroadcastPubKey();
            } else if (!recipient.SetVch(ParseHex(recipient_str))) {
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "invalid recipient (pubkey hex or \"broadcast\")");
            }

            p2pmsg::UserMsgFrame frame;
            frame.topic = request.params[1].get_str();
            if (frame.topic.empty() || frame.topic.size() > p2pmsg::MAX_USER_MSG_TOPIC_BYTES) {
                throw JSONRPCError(RPC_INVALID_PARAMETER,
                                   strprintf("topic must be 1-%d bytes", p2pmsg::MAX_USER_MSG_TOPIC_BYTES));
            }
            if (!p2pmsg::IsValidTopic(frame.topic)) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "topic must be printable ASCII");
            }
            const auto body_hex = TryParseHex<uint8_t>(request.params[2].get_str());
            if (!body_hex) throw JSONRPCError(RPC_INVALID_PARAMETER, "payload is not valid hex");
            frame.body = *body_hex;
            if (frame.body.empty()) throw JSONRPCError(RPC_INVALID_PARAMETER, "payload must not be empty");

            DataStream ss;
            ss << frame;
            if (ss.size() > p2pmsg::MAX_USER_MSG_BYTES) {
                throw JSONRPCError(RPC_INVALID_PARAMETER,
                                   strprintf("topic + payload serialize to %d bytes, max %d", ss.size(), p2pmsg::MAX_USER_MSG_BYTES));
            }
            const bool stem = request.params[3].isNull() ? true : request.params[3].get_bool();

            std::vector<uint8_t> flag;
            if (!request.params[4].isNull()) {
                const auto ck_hex = TryParseHex<uint8_t>(request.params[4].get_str());
                if (!ck_hex) throw JSONRPCError(RPC_INVALID_PARAMETER, "cluekey is not valid hex");
                const auto ck = p2pmsg::FmdClueKey::FromBytes(std::span<const uint8_t>{ck_hex->data(), ck_hex->size()});
                if (!ck) {
                    throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY,
                                       strprintf("cluekey must be %d bytes of valid G1 points", p2pmsg::FMD_CLUE_KEY_SIZE));
                }
                flag = p2pmsg::FmdFlag(*ck);
            }

            auto bytes = MakeUCharSpan(ss);
            return t->Send(recipient, p2pmsg::PayloadKind::USER_DATA,
                           std::vector<uint8_t>(bytes.begin(), bytes.end()), stem, std::move(flag));
        },
    };
}

static RPCHelpMan mintp2pmsgreplykey()
{
    return RPCHelpMan{
        "mintp2pmsgreplykey",
        "\nMint a fresh one-shot session keypair and register it with the transport so USER_DATA\n"
        "messages encrypted to it are decrypted and stored (scope \"session\"). Hand the returned\n"
        "pubkey to a counterparty (e.g. framed inside a broadcast) to receive 1:1 replies without\n"
        "exposing this node's inbox prekey — the RFQ reply pattern, for applications.\n"
        "The key expires after `ttl` seconds and is then pruned; messages already stored remain.\n",
        {
            {"ttl", RPCArg::Type::NUM, RPCArg::Default{3600}, "Seconds the key stays registered (1-86400)"},
        },
        RPCResult{RPCResult::Type::OBJ, "", "", {
            {RPCResult::Type::STR_HEX, "reply_pubkey", "The minted session pubkey counterparties encrypt to"},
            {RPCResult::Type::NUM_TIME, "expiry", "Unix time the key is pruned"},
        }},
        RPCExamples{HelpExampleCli("mintp2pmsgreplykey", "600")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            p2pmsg::Transport* t = p2pmsg::GetActiveTransport();
            if (t == nullptr) throw JSONRPCError(RPC_MISC_ERROR, "p2pmsg disabled");

            const int64_t ttl = request.params[0].isNull() ? 3600 : request.params[0].getInt<int64_t>();
            if (ttl < 1 || ttl > 86400) throw JSONRPCError(RPC_INVALID_PARAMETER, "ttl must be 1-86400 seconds");

            const blsct::PrivateKey priv(BlstScalar::Rand(/*exclude_zero=*/true));
            const blsct::PublicKey pub = priv.GetPublicKey();
            const int64_t expiry = GetTime<std::chrono::seconds>().count() + ttl;
            if (!t->AddSessionKey(pub, priv, expiry, p2pmsg::Transport::SessionPurpose::USER_REPLY)) {
                throw JSONRPCError(RPC_MISC_ERROR,
                                   strprintf("too many live reply keys (max %d); wait for one to expire or mint with a shorter ttl", p2pmsg::Transport::MAX_USER_REPLY_KEYS));
            }

            UniValue o(UniValue::VOBJ);
            o.pushKV("reply_pubkey", HexStr(pub.GetVch()));
            o.pushKV("expiry", expiry);
            return o;
        },
    };
}

static RPCHelpMan subscribep2pmsgtopic()
{
    return RPCHelpMan{
        "subscribep2pmsgtopic",
        "\nSubscribe to a broadcast topic: broadcast USER_DATA messages carrying this topic are\n"
        "stored in the inbox (they are relayed either way, except by a leaf). 1:1 inbox and session-keyed messages\n"
        "are always stored regardless of subscriptions. Persisted across restarts; seed at startup\n"
        "with -p2pmsgtopic=<topic>.\n",
        {
            {"topic", RPCArg::Type::STR, RPCArg::Optional::NO, strprintf("Topic string, 1-%d bytes", p2pmsg::MAX_USER_MSG_TOPIC_BYTES)},
        },
        RPCResult{RPCResult::Type::BOOL, "", "True if newly subscribed, false if already subscribed"},
        RPCExamples{HelpExampleCli("subscribep2pmsgtopic", "\"my-app-announce\"")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            p2pmsg::UserInbox& inbox = EnsureUserInbox(request);
            const std::string topic = request.params[0].get_str();
            if (topic.empty() || topic.size() > p2pmsg::MAX_USER_MSG_TOPIC_BYTES) {
                throw JSONRPCError(RPC_INVALID_PARAMETER,
                                   strprintf("topic must be 1-%d bytes", p2pmsg::MAX_USER_MSG_TOPIC_BYTES));
            }
            if (!p2pmsg::IsValidTopic(topic)) {
                // Match ingest: a non-ASCII subscription can never be matched
                // (ingest rejects such topics) and would taint listp2pmsgtopics.
                throw JSONRPCError(RPC_INVALID_PARAMETER, "topic must be printable ASCII");
            }
            return inbox.Subscribe(topic);
        },
    };
}

static RPCHelpMan unsubscribep2pmsgtopic()
{
    return RPCHelpMan{
        "unsubscribep2pmsgtopic",
        "\nUnsubscribe from a broadcast topic. Messages already stored remain until cleared or pruned.\n",
        {
            {"topic", RPCArg::Type::STR, RPCArg::Optional::NO, "Topic string"},
        },
        RPCResult{RPCResult::Type::BOOL, "", "True if removed, false if it was not subscribed"},
        RPCExamples{HelpExampleCli("unsubscribep2pmsgtopic", "\"my-app-announce\"")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            p2pmsg::UserInbox& inbox = EnsureUserInbox(request);
            return inbox.Unsubscribe(request.params[0].get_str());
        },
    };
}

static RPCHelpMan listp2pmsgtopics()
{
    return RPCHelpMan{
        "listp2pmsgtopics",
        "\nList the broadcast topics this node is subscribed to.\n",
        {},
        RPCResult{RPCResult::Type::ARR, "", "", {{RPCResult::Type::STR, "topic", "A subscribed topic"}}},
        RPCExamples{HelpExampleCli("listp2pmsgtopics", "")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            p2pmsg::UserInbox& inbox = EnsureUserInbox(request);
            UniValue ret(UniValue::VARR);
            for (const auto& t : inbox.Topics()) ret.push_back(t);
            return ret;
        },
    };
}

static RPCHelpMan listp2pmsgs()
{
    return RPCHelpMan{
        "listp2pmsgs",
        "\nList stored USER_DATA messages, oldest first.\n"
        "Ids increase monotonically and never repeat, so a client can poll with the last id it has\n"
        "seen. The store is on disk and survives restarts; it is bounded by -p2pmsgstoresize (one\n"
        "budget per scope, each pruned oldest first) and -p2pmsgstoreexpiry. Multiple applications\n"
        "can read concurrently with their own cursors; clearp2pmsgs is optional early compaction,\n"
        "not an ack.\n",
        {
            {"since_id", RPCArg::Type::NUM, RPCArg::Default{0}, "Only return messages with id greater than this"},
            {"max_count", RPCArg::Type::NUM, RPCArg::Default{100}, "Maximum messages to return (0 = all)"},
            {"topic", RPCArg::Type::STR, RPCArg::Default{""}, "Only return messages with this topic (\"\" = all topics)"},
        },
        RPCResult{RPCResult::Type::ARR, "", "", {
            {RPCResult::Type::OBJ, "", "", {
                {RPCResult::Type::NUM, "id", "Monotonic message id (poll cursor)"},
                {RPCResult::Type::NUM_TIME, "received_at", "Local unix time the message was decrypted"},
                {RPCResult::Type::STR, "scope", "How the message reached us: \"inbox\" (1:1 to our prekey), \"broadcast\" (subscribed topic), or \"session\" (a key THIS wallet minted with mintp2pmsgreplykey; injected traffic to internal session keys is never stored)"},
                {RPCResult::Type::STR_HEX, "reply_pubkey", /*optional=*/true, "session scope only: the minted reply pubkey this message was encrypted to (routes it to the right conversation)"},
                {RPCResult::Type::STR, "topic", "The frame's topic"},
                {RPCResult::Type::STR_HEX, "sender_session", "The envelope's per-message ephemeral pubkey. Fresh every message by design; NOT a reply address — a reply key must be framed inside the payload"},
                {RPCResult::Type::STR_HEX, "payload", "The opaque payload body"},
            }},
        }},
        RPCExamples{HelpExampleCli("listp2pmsgs", "0 50") + HelpExampleCli("listp2pmsgs", "0 50 \"chat\"")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            p2pmsg::UserInbox& inbox = EnsureUserInbox(request);
            const int64_t since_raw = request.params[0].isNull() ? 0 : request.params[0].getInt<int64_t>();
            if (since_raw < 0) throw JSONRPCError(RPC_INVALID_PARAMETER, "since_id must be >= 0");
            const uint64_t since_id = static_cast<uint64_t>(since_raw);
            const int64_t max_raw = request.params[1].isNull() ? 100 : request.params[1].getInt<int64_t>();
            if (max_raw < 0) throw JSONRPCError(RPC_INVALID_PARAMETER, "max_count must be >= 0");
            const std::string topic = request.params[2].isNull() ? "" : request.params[2].get_str();

            UniValue ret(UniValue::VARR);
            for (const auto& e : inbox.List(since_id, static_cast<size_t>(max_raw), topic)) {
                UniValue o(UniValue::VOBJ);
                o.pushKV("id", e.id);
                o.pushKV("received_at", e.received_at);
                switch (static_cast<p2pmsg::MsgScope>(e.scope)) {
                case p2pmsg::MsgScope::BROADCAST: o.pushKV("scope", "broadcast"); break;
                case p2pmsg::MsgScope::SESSION: o.pushKV("scope", "session"); break;
                default: o.pushKV("scope", "inbox"); break;
                }
                o.pushKV("topic", e.topic);
                o.pushKV("sender_session", HexStr(e.sender_session));
                if (!e.reply_pubkey.empty()) o.pushKV("reply_pubkey", HexStr(e.reply_pubkey));
                o.pushKV("payload", HexStr(e.payload));
                ret.push_back(o);
            }
            return ret;
        },
    };
}

static RPCHelpMan clearp2pmsgs()
{
    return RPCHelpMan{
        "clearp2pmsgs",
        "\nDrop stored USER_DATA messages up to a cursor. Optional early compaction — the store\n"
        "also prunes itself by -p2pmsgstoresize/-p2pmsgstoreexpiry.\n"
        "To drop only what you have read, pass the highest id listp2pmsgs returned, and skip the\n"
        "call when it returned nothing: 0 also drops messages that arrived after your last read.\n",
        {
            {"up_to_id", RPCArg::Type::NUM, RPCArg::Default{0}, "Drop messages with id up to and including this (0 = drop all, including any stored since you last listed)"},
        },
        RPCResult{RPCResult::Type::NUM, "removed", "How many messages were dropped, including any undecodable ones in the range (see getp2pmsginfo's store.undecodable), so it can exceed what listp2pmsgs showed"},
        RPCExamples{HelpExampleCli("clearp2pmsgs", "42")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            p2pmsg::UserInbox& inbox = EnsureUserInbox(request);
            const int64_t up_raw = request.params[0].isNull() ? 0 : request.params[0].getInt<int64_t>();
            if (up_raw < 0) throw JSONRPCError(RPC_INVALID_PARAMETER, "up_to_id must be >= 0");
            return static_cast<uint64_t>(inbox.Clear(static_cast<uint64_t>(up_raw)));
        },
    };
}

static rfq::IntentStore& EnsureIntentStore(const JSONRPCRequest& request)
{
    node::NodeContext& node = EnsureAnyNodeContext(request.context);
    if (!node.rfq_intents) throw JSONRPCError(RPC_MISC_ERROR, "p2pmsg disabled");
    return *node.rfq_intents;
}

static RPCHelpMan setswapintent()
{
    return RPCHelpMan{
        "setswapintent",
        "\nConfigure a local swap intent: offer to pay out `token_in` for `token_out`.\n"
        "Never gossiped; used to answer matching RFQ requests.\n",
        {
            {"token_in", RPCArg::Type::STR, RPCArg::Optional::NO, "Token the maker pays out: the 64-hex token id, followed by \"#<subid>\" for an NFT; empty for NAV"},
            {"token_out", RPCArg::Type::STR, RPCArg::Optional::NO, "Token the maker wants to receive: the 64-hex token id, followed by \"#<subid>\" for an NFT; empty for NAV"},
            {"min_size", RPCArg::Type::NUM, RPCArg::Optional::NO, "Minimum fill size"},
            {"max_size", RPCArg::Type::NUM, RPCArg::Optional::NO, "Maximum fill size"},
            {"price_min", RPCArg::Type::NUM, RPCArg::Optional::NO, "Minimum price, sell-units per buy-unit scaled by 1e8"},
            {"expiry", RPCArg::Type::NUM, RPCArg::Optional::NO, "Unix time the intent expires"},
        },
        RPCResult{RPCResult::Type::NUM, "intent_id", "The new intent's id"},
        RPCExamples{HelpExampleCli("setswapintent", "\"\" \"abcd...\" 100 1000 100000000 1893456000")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            rfq::IntentStore& store = EnsureIntentStore(request);
            TokenId in = ParseTokenIdV(request.params[0], "token_in");
            TokenId out = ParseTokenIdV(request.params[1], "token_out");
            const CAmount min_size = request.params[2].getInt<int64_t>();
            const CAmount max_size = request.params[3].getInt<int64_t>();
            const CAmount price_min = request.params[4].getInt<int64_t>();
            const int64_t expiry = request.params[5].getInt<int64_t>();
            if (min_size < 0 || max_size < min_size) throw JSONRPCError(RPC_INVALID_PARAMETER, "bad size band");
            if (price_min < 0) throw JSONRPCError(RPC_INVALID_PARAMETER, "price_min must be non-negative");
            return (uint64_t)store.Add(in, out, min_size, max_size, price_min, expiry);
        },
    };
}

static RPCHelpMan clearswapintent()
{
    return RPCHelpMan{
        "clearswapintent",
        "\nRemove a local swap intent by id.\n",
        {{"intent_id", RPCArg::Type::NUM, RPCArg::Optional::NO, "The intent id"}},
        RPCResult{RPCResult::Type::BOOL, "", "Whether an intent was removed"},
        RPCExamples{HelpExampleCli("clearswapintent", "1")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            rfq::IntentStore& store = EnsureIntentStore(request);
            return store.Clear(request.params[0].getInt<int64_t>());
        },
    };
}

static RPCHelpMan listswapintents()
{
    return RPCHelpMan{
        "listswapintents",
        "\nList all local swap intents.\n",
        {},
        RPCResult{RPCResult::Type::ARR, "", "", {{RPCResult::Type::OBJ, "", "", {
            {RPCResult::Type::NUM, "id", "Intent id"},
            {RPCResult::Type::STR, "token_in", "Token paid out: the 64-hex token id, followed by \"#<subid>\" when the id carries a subid (an NFT). NAV is all-zero hex with no suffix"},
            {RPCResult::Type::STR, "token_out", "Token received: the 64-hex token id, followed by \"#<subid>\" when the id carries a subid (an NFT). NAV is all-zero hex with no suffix"},
            {RPCResult::Type::NUM, "min_size", "Minimum fill"},
            {RPCResult::Type::NUM, "max_size", "Maximum fill"},
            {RPCResult::Type::NUM, "price_min", "Minimum price (scaled 1e8)"},
            {RPCResult::Type::NUM, "expiry", "Expiry unix time"},
        }}}},
        RPCExamples{HelpExampleCli("listswapintents", "")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            rfq::IntentStore& store = EnsureIntentStore(request);
            UniValue arr(UniValue::VARR);
            for (const auto& it : store.List()) {
                UniValue o(UniValue::VOBJ);
                o.pushKV("id", (uint64_t)it.id);
                o.pushKV("token_in", it.token_in.ToString());
                o.pushKV("token_out", it.token_out.ToString());
                o.pushKV("min_size", it.min_size);
                o.pushKV("max_size", it.max_size);
                o.pushKV("price_min", it.price_min);
                o.pushKV("expiry", it.expiry);
                arr.push_back(o);
            }
            return arr;
        },
    };
}

static RPCHelpMan listorders()
{
    return RPCHelpMan{
        "listorders",
        "\nReport the standing-order cache state, optionally listing the cached orders.\n"
        "Most fields are exactly what the maker broadcast to all peers in its\n"
        "ORDER_ANN, but received and effective_expiry are THIS NODE's local\n"
        "bookkeeping: the cache is memory-only with no backfill, so the set of\n"
        "receive times maps this node's uptime since its last restart, and\n"
        "effective_expiry reveals the receive time whenever the 14-day cap binds.\n"
        "Strip both before republishing this output on a public endpoint.\n"
        "Orders are sorted by declared order_expiry ascending (quote_id tie-break) --\n"
        "a wire-public key, so the array order itself reveals nothing node-local.\n",
        {
            {"verbose", RPCArg::Type::BOOL, RPCArg::Default{false}, "Also list the cached orders"},
            {"count", RPCArg::Type::NUM, RPCArg::DefaultHint{"all"}, "The number of orders to list (verbose only)"},
            {"skip", RPCArg::Type::NUM, RPCArg::Default{0}, "The number of orders to skip (verbose only)"},
        },
        RPCResult{RPCResult::Type::OBJ, "", "", {
            {RPCResult::Type::BOOL, "enabled", "Whether the cache exists"},
            {RPCResult::Type::NUM, "count", /*optional=*/true, "Cached standing orders (raw cache size; may include expired entries awaiting prune). Read together with orders, so never less than its length"},
            {RPCResult::Type::NUM, "bytes", /*optional=*/true, "Approximate cache footprint"},
            {RPCResult::Type::ARR, "orders", /*optional=*/true, "Live cached orders (verbose only), sorted by declared order_expiry ascending (quote_id tie-break), from position skip and at most count of them", {{RPCResult::Type::OBJ, "", "", {
                {RPCResult::Type::STR_HEX, "quote_id", "Standing-order identifier"},
                {RPCResult::Type::STR, "buy", "Token the maker delivers to the taker: the 64-hex token id, followed by \"#<subid>\" when the id carries a subid (an NFT). NAV is all-zero hex with no suffix"},
                {RPCResult::Type::STR, "sell", "Token the maker charges the taker: the 64-hex token id, followed by \"#<subid>\" when the id carries a subid (an NFT). NAV is all-zero hex with no suffix"},
                {RPCResult::Type::NUM, "fill", "Units of buy token offered (base units, scaled 1e8)"},
                {RPCResult::Type::NUM, "sell_cost", "Units of sell token charged (base units, scaled 1e8)"},
                {RPCResult::Type::NUM, "price", "sell_cost / fill (sell units per buy unit)"},
                {RPCResult::Type::NUM_TIME, "order_expiry", "Expiry declared by the maker (unix time)"},
                {RPCResult::Type::NUM_TIME, "effective_expiry", "When this node drops the order: min(order_expiry, received + 14 days) (unix time)"},
                {RPCResult::Type::NUM_TIME, "received", "When this node cached the order (unix time)"},
                {RPCResult::Type::STR_HEX, "maker_pubkey", "Maker's single-use session pubkey that signed the order"},
                {RPCResult::Type::STR_HEX, "half_txid", "Hash of the maker's pre-signed half-transaction"},
                {RPCResult::Type::ARR, "inputs", "Outpoints the half-transaction spends (order is evicted once any is spent)", {
                    {RPCResult::Type::STR_HEX, "", "Full outpoint of the spent output. In Navio an outpoint IS the spent output's hash (COutPoint has no index component; every output is hash-addressed), so this is directly checkable against the UTXO set"},
                }},
            }}}},
        }},
        RPCExamples{HelpExampleCli("listorders", "") + HelpExampleCli("listorders", "true") +
                    "\nList the second page of 100 orders\n" + HelpExampleCli("listorders", "true 100 100") +
                    HelpExampleRpc("listorders", "true, 100, 100")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            node::NodeContext& node = EnsureAnyNodeContext(request.context);
            const bool verbose = request.params[0].isNull() ? false : request.params[0].get_bool();
            const int64_t count = request.params[1].isNull() ? std::numeric_limits<int64_t>::max() : request.params[1].getInt<int64_t>();
            const int64_t skip = request.params[2].isNull() ? 0 : request.params[2].getInt<int64_t>();
            if (count < 0) throw JSONRPCError(RPC_INVALID_PARAMETER, "Negative count");
            if (skip < 0) throw JSONRPCError(RPC_INVALID_PARAMETER, "Negative skip");
            UniValue o(UniValue::VOBJ);
            if (!node.rfq_orders) { o.pushKV("enabled", false); return o; }
            o.pushKV("enabled", true);
            const auto push_stats = [&o](const rfq::OrderCache::Stats& stats) {
                o.pushKV("count", (uint64_t)stats.count);
                o.pushKV("bytes", (uint64_t)stats.bytes);
            };
            if (!verbose) {
                push_stats(node.rfq_orders->GetStats());
                return o;
            }

            // Totals and orders come from one locked read, so a concurrent
            // store cannot make the list longer than the count beside it.
            const rfq::OrderCache::OrderSnapshot snap = node.rfq_orders->Snapshot(GetTime<std::chrono::seconds>().count());
            push_stats(snap.stats);
            const size_t first = std::min<uint64_t>(skip, snap.orders.size());
            const size_t last = first + std::min<uint64_t>(count, snap.orders.size() - first);
            UniValue arr(UniValue::VARR);
            for (size_t i = first; i < last; ++i) {
                const rfq::OrderCache::OrderView& v = snap.orders[i];
                const rfq::RfqQuote& q = v.quote;
                UniValue e(UniValue::VOBJ);
                e.pushKV("quote_id", q.quote_id.GetHex());
                e.pushKV("buy", q.buy.ToString());
                e.pushKV("sell", q.sell.ToString());
                e.pushKV("fill", q.fill);
                e.pushKV("sell_cost", q.sell_cost);
                e.pushKV("price", q.Price());
                e.pushKV("order_expiry", q.order_expiry);
                e.pushKV("effective_expiry", v.effective_expiry);
                e.pushKV("received", v.received);
                e.pushKV("maker_pubkey", HexStr(q.session_eph.GetVch()));
                // StoreOrder refuses an order without a half-tx, so every
                // cached order has one.
                const CTransaction& half_tx = *CHECK_NONFATAL(q.half_tx);
                e.pushKV("half_txid", half_tx.GetHash().GetHex());
                UniValue inputs(UniValue::VARR);
                for (const CTxIn& in : half_tx.vin) inputs.push_back(in.prevout.hash.GetHex());
                e.pushKV("inputs", std::move(inputs));
                arr.push_back(std::move(e));
            }
            o.pushKV("orders", std::move(arr));
            return o;
        },
    };
}

static RPCHelpMan addaggregationcandidate()
{
    return RPCHelpMan{
        "addaggregationcandidate",
        "\nInject a fee-0 cover candidate half-transaction into the local pool (debug).\n"
        "Normally candidates arrive encrypted over the network; this is for testing.\n",
        {
            {"hexstring", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The candidate half-transaction"},
            {"reward_input", RPCArg::Type::BOOL, RPCArg::Default{false}, "Classify the candidate as spending a coinbase (block-reward) output, as the network ingest path would after a chainstate lookup. Without it a test can never populate the reward class"},
        },
        RPCResult{RPCResult::Type::BOOL, "", "Whether the candidate was accepted"},
        RPCExamples{HelpExampleCli("addaggregationcandidate", "\"<hex>\"")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            node::NodeContext& node = EnsureAnyNodeContext(request.context);
            if (!node.agg_pool) throw JSONRPCError(RPC_MISC_ERROR, "p2pmsg disabled");
            CMutableTransaction mtx;
            if (!DecodeHexTx(mtx, request.params[0].get_str())) {
                throw JSONRPCError(RPC_DESERIALIZATION_ERROR, "TX decode failed");
            }
            const bool reward_input = request.params[1].isNull() ? false : request.params[1].get_bool();
            return node.agg_pool->AddCandidate(MakeTransactionRef(std::move(mtx)), reward_input);
        },
    };
}

static RPCHelpMan listpendingcandidaterequests()
{
    return RPCHelpMan{
        "listpendingcandidaterequests",
        "\nFetch and REMOVE (one-shot) queued candidate pull requests received via\n"
        "AGG_ANN. Each entry is a requester's fresh reply session pubkey; answer\n"
        "it with the wallet RPC replycandidate, which sends a CANDIDATE_TX\n"
        "encrypted 1:1 to that key. Stale requests (older than the requester's\n"
        "reply-key TTL) are pruned, not returned.\n",
        {
            {"max", RPCArg::Type::NUM, RPCArg::Default{16}, "Maximum requests to claim"},
        },
        RPCResult{RPCResult::Type::ARR, "", "", {
            {RPCResult::Type::STR_HEX, "reply_pubkey", "A requester's reply session pubkey"},
        }},
        RPCExamples{HelpExampleCli("listpendingcandidaterequests", "")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            node::NodeContext& node = EnsureAnyNodeContext(request.context);
            if (!node.agg_requests) throw JSONRPCError(RPC_MISC_ERROR, "p2pmsg disabled");
            size_t max_n = request.params[0].isNull() ? 16 : request.params[0].getInt<int64_t>();
            if (max_n > aggregation::REQUEST_QUEUE_CAP) max_n = aggregation::REQUEST_QUEUE_CAP;
            const int64_t now = GetTime<std::chrono::seconds>().count();
            UniValue arr(UniValue::VARR);
            for (const auto& key : node.agg_requests->Claim(max_n, now)) {
                arr.push_back(HexStr(key.GetVch()));
            }
            return arr;
        },
    };
}

static RPCHelpMan sendcandidate()
{
    return RPCHelpMan{
        "sendcandidate",
        "\nEncrypt a cover candidate half-transaction to `reply_pubkey` and send it\n"
        "as a CANDIDATE_TX over p2pmsg (debug). The requester decrypts it under\n"
        "its registered pull session key and adds it to its candidate pool;\n"
        "recipients reject candidates not encrypted to one of their pull keys.\n",
        {
            {"reply_pubkey", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Requester's reply session pubkey (from its AGG_ANN pull request)"},
            {"tx_hex", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The candidate half-transaction"},
            {"stem", RPCArg::Type::BOOL, RPCArg::Default{true}, "Send via the Dandelion stem variant"},
        },
        RPCResult{RPCResult::Type::BOOL, "", "Whether the message was queued for broadcast"},
        RPCExamples{HelpExampleCli("sendcandidate", "\"<inboxhex>\" \"<txhex>\"")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            p2pmsg::Transport* t = p2pmsg::GetActiveTransport();
            if (t == nullptr) throw JSONRPCError(RPC_MISC_ERROR, "p2pmsg disabled");

            blsct::PublicKey recipient;
            if (!recipient.SetVch(ParseHex(request.params[0].get_str()))) {
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "invalid reply_pubkey");
            }
            CMutableTransaction mtx;
            if (!DecodeHexTx(mtx, request.params[1].get_str())) {
                throw JSONRPCError(RPC_DESERIALIZATION_ERROR, "TX decode failed");
            }
            const bool stem = request.params[2].isNull() ? true : request.params[2].get_bool();

            // Serialize the tx with witness params into the encrypted body.
            DataStream ss;
            ParamsStream ps{TX_WITH_WITNESS, ss};
            CTransactionRef tx = MakeTransactionRef(std::move(mtx));
            ps << tx;
            auto bytes = MakeUCharSpan(ss);
            std::vector<uint8_t> body(bytes.begin(), bytes.end());

            return t->Send(recipient, p2pmsg::PayloadKind::CANDIDATE_TX, std::move(body), stem);
        },
    };
}

static RPCHelpMan getaggregationhint()
{
    return RPCHelpMan{
        "getaggregationhint",
        "\nReturn the parameters a wallet needs to size an aggregated send: how\n"
        "many cover candidates are available and the per-candidate fee to add.\n"
        "\nA half-transaction for getp2pmsgaggregate must carry a fee of at least\n"
        "blsct_default_fee for each byte of its own size (the `size` field of\n"
        "decoderawtransaction; its `weight` is four times that), plus\n"
        "extra_fee_per_candidate for each candidate that may be merged. Nothing\n"
        "more is owed at 253 or more inputs or outputs. A candidate larger than\n"
        "candidate_weight can still get the combined transaction refused.\n",
        {},
        RPCResult{RPCResult::Type::OBJ, "", "", {
            {RPCResult::Type::BOOL, "enabled", "Whether the candidate pool exists"},
            {RPCResult::Type::NUM, "available", /*optional=*/true, "Candidates currently in the pool"},
            {RPCResult::Type::NUM, "candidate_weight", /*optional=*/true, "Assumed size of one candidate in bytes"},
            {RPCResult::Type::NUM, "blsct_default_fee", /*optional=*/true, "Fee per byte, in navoshis"},
            {RPCResult::Type::NUM, "extra_fee_per_candidate", /*optional=*/true, "candidate_weight * blsct_default_fee, in navoshis"},
        }},
        RPCExamples{HelpExampleCli("getaggregationhint", "")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            node::NodeContext& node = EnsureAnyNodeContext(request.context);
            UniValue o(UniValue::VOBJ);
            if (!node.agg_pool) { o.pushKV("enabled", false); return o; }
            const CAmount rate = Params().GetConsensus().nBLSCTDefaultFee;
            o.pushKV("enabled", true);
            o.pushKV("available", (uint64_t)node.agg_pool->Size());
            o.pushKV("candidate_weight", (int64_t)aggregation::CANDIDATE_WEIGHT_ESTIMATE);
            o.pushKV("blsct_default_fee", rate);
            o.pushKV("extra_fee_per_candidate", (CAmount)(aggregation::CANDIDATE_WEIGHT_ESTIMATE * rate));
            return o;
        },
    };
}

static RPCHelpMan getp2pmsgaggregate()
{
    return RPCHelpMan{
        "getp2pmsgaggregate",
        "\nAggregate a wallet-built BLSCT half-transaction with up to `max_candidates`\n"
        "fee-0 cover candidates from the node's pool, then broadcast it.\n"
        "The submitted half must already over-fund the fee to cover the combined\n"
        "size: on top of the fee for its own size, extra_fee_per_candidate for\n"
        "each of up to `max_candidates` candidates (see getaggregationhint). That\n"
        "also covers the input and output counts growing at 253 or more entries.\n"
        "A candidate larger than candidate_weight can still get the combined\n"
        "transaction refused. The picked candidates are dropped from the pool\n"
        "whether the call succeeds or fails, so a retry uses others, if any are\n"
        "left. `candidates_merged` tells how many were merged.\n",
        {
            {"hexstring", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The wallet's signed own half-transaction"},
            {"max_candidates", RPCArg::Type::NUM, RPCArg::Default{16}, "Maximum cover candidates to merge"},
        },
        RPCResult{RPCResult::Type::OBJ, "", "", {
            {RPCResult::Type::STR_HEX, "txid", "The broadcast aggregate transaction id"},
            {RPCResult::Type::NUM, "candidates_merged", "How many cover candidates were merged"},
        }},
        RPCExamples{HelpExampleCli("getp2pmsgaggregate", "\"<signedhalfhex>\" 16")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            node::NodeContext& node = EnsureAnyNodeContext(request.context);
            if (!node.agg_pool) throw JSONRPCError(RPC_MISC_ERROR, "p2pmsg disabled");

            CMutableTransaction own;
            if (!DecodeHexTx(own, request.params[0].get_str())) {
                throw JSONRPCError(RPC_DESERIALIZATION_ERROR, "TX decode failed");
            }
            size_t max_k = request.params[1].isNull() ? aggregation::POOL_MAX_COMBINED
                                                      : request.params[1].getInt<int64_t>();
            if (max_k > aggregation::POOL_MAX_COMBINED) max_k = aggregation::POOL_MAX_COMBINED;

            // Classify the caller's own inputs against the chainstate so the
            // typed pick can mirror them -- an external wallet cannot reach
            // the typed overload any other way, and an untyped pick here
            // reopens the cover-partition leak the wallet paths close.
            // Reward-ness of a prev-out is public chain data.
            size_t reward_in{0};
            if (!own.vin.empty()) {
                LOCK(cs_main);
                const auto& coins = node.chainman->ActiveChainstate().CoinsTip();
                for (const CTxIn& in : own.vin) {
                    const Coin& coin = coins.AccessCoin(in.prevout);
                    if (!coin.IsSpent() && coin.IsCoinBase()) ++reward_in;
                }
            }
            const size_t prefer_reward = aggregation::PreferRewardCount(max_k, reward_in, own.vin.size());

            std::vector<CTransactionRef> halves;
            halves.push_back(MakeTransactionRef(own));
            for (const auto& c : node.agg_pool->PickForAggregate(max_k, prefer_reward)) halves.push_back(c);

            // Evict picked candidates whether the aggregate succeeds or not, so
            // a malformed/stale candidate cannot be re-picked on every call
            // (permanent DoS) and a used one cannot be double-spent.
            const size_t merged = halves.size() - 1;
            const auto evict_candidates = [&]() {
                for (size_t i = 1; i < halves.size(); ++i)
                    for (const CTxIn& in : halves[i]->vin) node.agg_pool->EvictByInput(in.prevout);
            };

            auto combined = aggregation::CombineHalves(halves);
            if (!combined) {
                evict_candidates();
                throw JSONRPCError(RPC_VERIFY_ERROR, "combine failed (duplicate input?)");
            }

            CTransactionRef tx = MakeTransactionRef(std::move(*combined));
            std::string err_string;
            const TransactionError err = node::BroadcastTransaction(
                node, tx, err_string, /*max_tx_fee=*/0, /*relay=*/true, /*wait_callback=*/true);
            if (TransactionError::OK != err) {
                evict_candidates();
                throw JSONRPCTransactionError(err, err_string);
            }

            evict_candidates();

            UniValue o(UniValue::VOBJ);
            o.pushKV("txid", tx->GetHash().GetHex());
            o.pushKV("candidates_merged", (uint64_t)merged);
            return o;
        },
    };
}

static rfq::MatcherRegistry& EnsureMatcher(const JSONRPCRequest& request)
{
    node::NodeContext& node = EnsureAnyNodeContext(request.context);
    if (!node.rfq_matcher) throw JSONRPCError(RPC_MISC_ERROR, "p2pmsg disabled");
    return *node.rfq_matcher;
}

static rfq::RfqRequest ParseRequestArgs(const JSONRPCRequest& request, const uint256& uuid,
                                        const blsct::PublicKey& reply_key)
{
    rfq::RfqRequest r;
    r.uuid = uuid;
    r.buy = ParseTokenIdV(request.params[0], "buy_token");
    r.sell = ParseTokenIdV(request.params[1], "sell_token");
    r.size = request.params[2].getInt<int64_t>();
    r.expiry = request.params[3].getInt<int64_t>();
    r.reply_key = reply_key;
    if (r.size <= 0 || !MoneyRange(r.size)) throw JSONRPCError(RPC_INVALID_PARAMETER, "size out of range");
    return r;
}

static RPCHelpMan requestquote()
{
    return RPCHelpMan{
        "requestquote",
        "\nOpen a request-for-quote: collect maker quotes to buy `size` of `buy_token`\n"
        "paying with `sell_token`. Returns a uuid + the session pubkey makers encrypt\n"
        "their quotes to. (Broadcast over the wire is handled by the orchestrator.)\n",
        {
            {"buy_token", RPCArg::Type::STR, RPCArg::Optional::NO, "Token to receive: the 64-hex token id, followed by \"#<subid>\" for an NFT; empty for NAV"},
            {"sell_token", RPCArg::Type::STR, RPCArg::Optional::NO, "Token to pay with: the 64-hex token id, followed by \"#<subid>\" for an NFT; empty for NAV"},
            {"size", RPCArg::Type::NUM, RPCArg::Optional::NO, "Amount of buy_token wanted"},
            {"expiry", RPCArg::Type::NUM, RPCArg::Optional::NO, "Unix time the collection window closes"},
        },
        RPCResult{RPCResult::Type::OBJ, "", "", {
            {RPCResult::Type::STR_HEX, "uuid", "Identifier for this request"},
            {RPCResult::Type::STR_HEX, "reply_key", "Session pubkey makers encrypt quotes to"},
        }},
        RPCExamples{HelpExampleCli("requestquote", "\"\" \"01...\" 100 1893456000")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            node::NodeContext& node = EnsureAnyNodeContext(request.context);
            if (!node.rfq_matcher || !node.p2pmsg_transport) throw JSONRPCError(RPC_MISC_ERROR, "p2pmsg disabled");

            const uint256 uuid = GetRandHash();
            // Mint a fresh per-request session keypair so makers' quotes are
            // encrypted to a key unlinkable to this node's inbox. Register the
            // private half with the transport so inbound RFQ_QUOTE messages
            // addressed to it are decrypted; it is auto-pruned at the request
            // expiry.
            const blsct::PrivateKey reply_priv(BlstScalar::Rand(/*exclude_zero=*/true));
            const blsct::PublicKey reply_key = reply_priv.GetPublicKey();
            rfq::RfqRequest r = ParseRequestArgs(request, uuid, reply_key);
            if (!node.rfq_matcher->OpenRequest(r)) throw JSONRPCError(RPC_MISC_ERROR, "uuid collision");
            node.p2pmsg_transport->AddSessionKey(reply_key, reply_priv, r.expiry);

            // Broadcast the request publicly over the bus (encrypted to the
            // well-known broadcast key so every node can read it). Makers that
            // hold a matching intent reply (encrypted to reply_key).
            DataStream ss;
            ss << r;
            auto bytes = MakeUCharSpan(ss);
            std::vector<uint8_t> body(bytes.begin(), bytes.end());
            if (!node.p2pmsg_transport->Send(p2pmsg::BroadcastPubKey(),
                                             p2pmsg::PayloadKind::RFQ_REQ, std::move(body), /*stem=*/false)) {
                throw JSONRPCError(RPC_MISC_ERROR, "p2pmsg send failed (shutting down)");
            }

            UniValue o(UniValue::VOBJ);
            o.pushKV("uuid", uuid.GetHex());
            o.pushKV("reply_key", HexStr(reply_key.GetVch()));
            return o;
        },
    };
}

static UniValue QuoteToUni(const rfq::RfqQuote& q)
{
    UniValue o(UniValue::VOBJ);
    o.pushKV("quote_id", q.quote_id.GetHex());
    // Surface the token pair: the taker must be able to see WHICH assets a quote
    // trades, not just the amounts. AddQuote rejects pair-mismatched quotes, but
    // showing buy/sell here lets a caller confirm the asset it will pay/receive.
    o.pushKV("buy", q.buy.ToString());
    o.pushKV("sell", q.sell.ToString());
    o.pushKV("fill", q.fill);
    o.pushKV("sell_cost", q.sell_cost);
    o.pushKV("price", q.Price());
    o.pushKV("order_expiry", q.order_expiry);
    return o;
}

static RPCHelpMan listquotes()
{
    return RPCHelpMan{
        "listquotes",
        "\nList quotes collected for an open RFQ, ranked cheapest-price first.\n",
        {
            {"uuid", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The request uuid"},
            {"min_fill_ratio", RPCArg::Type::NUM, RPCArg::Default{1}, "Drop quotes filling less than this fraction of size"},
        },
        RPCResult{RPCResult::Type::ARR, "", "", {{RPCResult::Type::OBJ, "", "", {
            {RPCResult::Type::STR_HEX, "quote_id", "Quote id"},
            {RPCResult::Type::STR, "buy", "Token delivered to the taker: the 64-hex token id, followed by \"#<subid>\" when the id carries a subid (an NFT). NAV is all-zero hex with no suffix"},
            {RPCResult::Type::STR, "sell", "Token charged to the taker: the 64-hex token id, followed by \"#<subid>\" when the id carries a subid (an NFT). NAV is all-zero hex with no suffix"},
            {RPCResult::Type::NUM, "fill", "Units of buy token offered"},
            {RPCResult::Type::NUM, "sell_cost", "Units of sell token charged"},
            {RPCResult::Type::NUM, "price", "sell_cost / fill"},
            {RPCResult::Type::NUM, "order_expiry", "Quote expiry"},
        }}}},
        RPCExamples{HelpExampleCli("listquotes", "\"<uuid>\"")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            rfq::MatcherRegistry& reg = EnsureMatcher(request);
            const uint256 uuid(ParseHashV(request.params[0], "uuid"));
            auto req = reg.GetRequest(uuid);
            if (!req) throw JSONRPCError(RPC_INVALID_PARAMETER, "unknown uuid");
            const double min_fill_ratio = request.params[1].isNull() ? 1.0 : request.params[1].get_real();

            auto quotes = reg.GetQuotes(uuid);
            // Rank: best (cheapest) first by repeatedly picking and removing.
            UniValue arr(UniValue::VARR);
            std::vector<rfq::RfqQuote> remaining = quotes;
            while (true) {
                auto best = rfq::PickBest(remaining, req->size, min_fill_ratio, rfq::RankBy::Price);
                if (!best) break;
                arr.push_back(QuoteToUni(*best));
                remaining.erase(std::remove_if(remaining.begin(), remaining.end(),
                    [&](const rfq::RfqQuote& q) { return q.quote_id == best->quote_id; }), remaining.end());
            }
            return arr;
        },
    };
}

static RPCHelpMan acceptquote()
{
    return RPCHelpMan{
        "acceptquote",
        "\nCombine the taker's signed half-transaction with a collected maker quote's\n"
        "half and broadcast the resulting swap. The taker half must already balance\n"
        "the multi-TokenId sums.\n"
        "\nA quote made by a node's replyquote or broadcastorder pays the fee for\n"
        "the whole swap, with room for a taker half of up to candidate_weight bytes\n"
        "(see getaggregationhint). For such a quote the taker half must have no fee\n"
        "output above zero, or it is refused (more-than-one-fee-output). A taker\n"
        "half no larger than candidate_weight always fits, and a larger one can be\n"
        "refused (blsct-fee-below-min). For example, a half that pays NAV, with one\n"
        "received output and change, fits with about 5 inputs.\n"
        "\nA quote from sendquote or sendorder carries a half built elsewhere. It may\n"
        "pay less of the fee or none of it. listquotes shows neither how a quote\n"
        "was made nor what fee it pays. If a half that should fit is refused with\n"
        "blsct-fee-below-min, the quote underpays: choose another.\n",
        {
            {"uuid", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The request uuid"},
            {"quote_id", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The chosen quote id"},
            {"taker_half_hex", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The taker's signed half"},
        },
        RPCResult{RPCResult::Type::STR_HEX, "txid", "The broadcast swap transaction id"},
        RPCExamples{HelpExampleCli("acceptquote", "\"<uuid>\" \"<quote_id>\" \"<takerhalfhex>\"")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            node::NodeContext& node = EnsureAnyNodeContext(request.context);
            if (!node.rfq_matcher) throw JSONRPCError(RPC_MISC_ERROR, "p2pmsg disabled");
            const uint256 uuid(ParseHashV(request.params[0], "uuid"));
            const uint256 quote_id(ParseHashV(request.params[1], "quote_id"));

            // Claim the request for the whole accept, as acceptquotewallet
            // does, so neither path can broadcast a second swap against the
            // same order while this one is in flight. A failure releases the
            // claim so the request can be retried.
            auto claimed = node.rfq_matcher->ClaimQuote(uuid, quote_id);
            if (!claimed) throw JSONRPCError(RPC_INVALID_PARAMETER, "unknown quote");
            rfq::ClaimGuard claim{*node.rfq_matcher, uuid, claimed->token};
            const auto& quote = claimed->quote;
            if (!quote.half_tx) throw JSONRPCError(RPC_INVALID_PARAMETER, "unknown quote");

            CMutableTransaction taker;
            if (!DecodeHexTx(taker, request.params[2].get_str())) {
                throw JSONRPCError(RPC_DESERIALIZATION_ERROR, "taker half decode failed");
            }

            std::vector<CTransactionRef> halves{MakeTransactionRef(taker), quote.half_tx};
            auto combined = aggregation::CombineHalves(halves);
            if (!combined) throw JSONRPCError(RPC_VERIFY_ERROR, "combine failed");

            CTransactionRef tx = MakeTransactionRef(std::move(*combined));
            std::string err_string;
            const TransactionError err = node::BroadcastTransaction(
                node, tx, err_string, /*max_tx_fee=*/0, /*relay=*/true, /*wait_callback=*/true);
            if (TransactionError::OK != err) throw JSONRPCTransactionError(err, err_string);

            claim.Finish(); // one-shot per request
            return tx->GetHash().GetHex();
        },
    };
}

static RPCHelpMan listrfqs()
{
    return RPCHelpMan{
        "listrfqs", "\nList open RFQ request uuids.\n", {},
        RPCResult{RPCResult::Type::ARR, "", "", {{RPCResult::Type::STR_HEX, "uuid", "Open request uuid"}}},
        RPCExamples{HelpExampleCli("listrfqs", "")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            rfq::MatcherRegistry& reg = EnsureMatcher(request);
            UniValue arr(UniValue::VARR);
            for (const auto& uuid : reg.ListRequests()) arr.push_back(uuid.GetHex());
            return arr;
        },
    };
}

static RPCHelpMan cancelrfq()
{
    return RPCHelpMan{
        "cancelrfq", "\nCancel an open RFQ, discarding its collected quotes.\n"
        "Fails while a quote of the RFQ is being accepted.\n",
        {{"uuid", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The request uuid"}},
        RPCResult{RPCResult::Type::BOOL, "", "Whether a request was cancelled"},
        RPCExamples{HelpExampleCli("cancelrfq", "\"<uuid>\"")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            rfq::MatcherRegistry& reg = EnsureMatcher(request);
            switch (reg.Cancel(uint256(ParseHashV(request.params[0], "uuid")))) {
            case rfq::MatcherRegistry::CancelResult::Cancelled:
                return true;
            case rfq::MatcherRegistry::CancelResult::NotFound:
                return false;
            case rfq::MatcherRegistry::CancelResult::Claimed:
                throw JSONRPCError(RPC_MISC_ERROR, "RFQ has a quote being accepted; the swap may still broadcast, so it cannot be cancelled now");
            } // no default case, so the compiler can warn about missing cases
            NONFATAL_UNREACHABLE();
        },
    };
}

static RPCHelpMan addrfqquote()
{
    return RPCHelpMan{
        "addrfqquote",
        "\nInject a maker quote for an open RFQ (debug). Normally quotes arrive\n"
        "encrypted over the network.\n",
        {
            {"uuid", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The request uuid"},
            {"quote_id", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Unique quote id"},
            {"fill", RPCArg::Type::NUM, RPCArg::Optional::NO, "Units of buy token offered"},
            {"sell_cost", RPCArg::Type::NUM, RPCArg::Optional::NO, "Units of sell token charged"},
            {"half_tx_hex", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Maker's half-transaction"},
            {"order_expiry", RPCArg::Type::NUM, RPCArg::Default{0}, "Quote expiry"},
        },
        RPCResult{RPCResult::Type::BOOL, "", "Whether the quote was accepted"},
        RPCExamples{HelpExampleCli("addrfqquote", "\"<uuid>\" \"<qid>\" 1000 100 \"<halfhex>\"")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            rfq::MatcherRegistry& reg = EnsureMatcher(request);
            rfq::RfqQuote q;
            q.uuid = uint256(ParseHashV(request.params[0], "uuid"));
            q.quote_id = uint256(ParseHashV(request.params[1], "quote_id"));
            q.fill = request.params[2].getInt<int64_t>();
            q.sell_cost = request.params[3].getInt<int64_t>();
            if (q.fill < 0 || !MoneyRange(q.fill) || q.sell_cost < 0 || !MoneyRange(q.sell_cost)) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "fill/sell_cost out of range");
            }
            // Echo the open request's token pair so OrderCache matching and the
            // taker's re-validation see a self-describing quote.
            if (auto req = reg.GetRequest(q.uuid)) {
                q.buy = req->buy;
                q.sell = req->sell;
            }
            CMutableTransaction mtx;
            if (!DecodeHexTx(mtx, request.params[4].get_str())) {
                throw JSONRPCError(RPC_DESERIALIZATION_ERROR, "half decode failed");
            }
            q.half_tx = MakeTransactionRef(std::move(mtx));
            q.order_expiry = request.params[5].isNull() ? 0 : request.params[5].getInt<int64_t>();
            return reg.AddQuote(q);
        },
    };
}

static RPCHelpMan listpendingquoterequests()
{
    return RPCHelpMan{
        "listpendingquoterequests",
        "\nList inbound RFQ requests that matched one of this node's local swap\n"
        "intents and are awaiting a wallet reply (see replyquote). Expired requests\n"
        "and those being answered are left out.\n",
        {},
        RPCResult{RPCResult::Type::ARR, "", "", {{RPCResult::Type::OBJ, "", "", {
            {RPCResult::Type::STR_HEX, "uuid", "The request uuid"},
            {RPCResult::Type::STR, "buy_token", "Token the taker wants (we deliver): the 64-hex token id, followed by \"#<subid>\" when the id carries a subid (an NFT). NAV is all-zero hex with no suffix"},
            {RPCResult::Type::STR, "sell_token", "Token the taker pays (we receive): the 64-hex token id, followed by \"#<subid>\" when the id carries a subid (an NFT). NAV is all-zero hex with no suffix"},
            {RPCResult::Type::NUM, "fill", "Amount of buy_token to deliver"},
            {RPCResult::Type::NUM, "sell_cost", "Amount of sell_token to charge"},
            {RPCResult::Type::STR_HEX, "reply_key", "Encrypt the quote to this key"},
        }}}},
        RPCExamples{HelpExampleCli("listpendingquoterequests", "")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            node::NodeContext& node = EnsureAnyNodeContext(request.context);
            if (!node.rfq_matcher) throw JSONRPCError(RPC_MISC_ERROR, "p2pmsg disabled");
            UniValue arr(UniValue::VARR);
            for (const auto& pm : node.rfq_matcher->ListPendingMatches()) {
                UniValue o(UniValue::VOBJ);
                o.pushKV("uuid", pm.req.uuid.GetHex());
                o.pushKV("buy_token", pm.req.buy.ToString());
                o.pushKV("sell_token", pm.req.sell.ToString());
                o.pushKV("fill", pm.fill);
                o.pushKV("sell_cost", pm.sell_cost);
                o.pushKV("reply_key", HexStr(pm.req.reply_key.GetVch()));
                arr.push_back(o);
            }
            return arr;
        },
    };
}

static RPCHelpMan sendquote()
{
    return RPCHelpMan{
        "sendquote",
        "\nSend an externally built maker quote for an RFQ request over the p2pmsg\n"
        "bus. The caller (e.g. a light wallet that built and signed its own\n"
        "unbalanced half-transaction) supplies the half and the economic terms;\n"
        "this node wraps them in a quote, authenticates it under its session\n"
        "identity, encrypts it to the requester's reply key and broadcasts it.\n"
        "If the uuid matches a pending matched request on this node (see\n"
        "listpendingquoterequests) the pending entry is claimed while sending and\n"
        "consumed on success. If another replyquote or sendquote is already\n"
        "answering that pending request, the call is refused. If sending fails,\n"
        "the pending request is kept for a retry.\n"
        "\nThe taker is expected to pay no fee, so the half must carry the fee for\n"
        "the whole swap: blsct_default_fee for each byte of its own size plus\n"
        "candidate_weight bytes for the taker half (see getaggregationhint).\n",
        {
            {"uuid", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The RFQ request uuid being answered"},
            {"reply_key", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The requester's reply session pubkey (from the RFQ request)"},
            {"half_tx_hex", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The maker's signed unbalanced half-transaction"},
            {"buy_token", RPCArg::Type::STR, RPCArg::Optional::NO, "Token delivered to the taker: the 64-hex token id, followed by \"#<subid>\" for an NFT; empty for NAV"},
            {"sell_token", RPCArg::Type::STR, RPCArg::Optional::NO, "Token charged to the taker: the 64-hex token id, followed by \"#<subid>\" for an NFT; empty for NAV"},
            {"fill", RPCArg::Type::NUM, RPCArg::Optional::NO, "Units of buy_token delivered"},
            {"sell_cost", RPCArg::Type::NUM, RPCArg::Optional::NO, "Units of sell_token charged"},
            {"order_expiry", RPCArg::Type::NUM, RPCArg::Optional::NO, "Unix time the quote expires"},
        },
        RPCResult{RPCResult::Type::STR_HEX, "quote_id", "Identifier of the sent quote"},
        RPCExamples{HelpExampleCli("sendquote", "\"<uuid>\" \"<replykeyhex>\" \"<halfhex>\" \"\" \"01...\" 100000000 10000000 1893456000")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            node::NodeContext& node = EnsureAnyNodeContext(request.context);
            p2pmsg::Transport* transport = p2pmsg::GetActiveTransport();
            if (!transport) throw JSONRPCError(RPC_MISC_ERROR, "p2pmsg disabled");

            const uint256 uuid(ParseHashV(request.params[0], "uuid"));
            blsct::PublicKey reply_key;
            if (!reply_key.SetVch(ParseHex(request.params[1].get_str()))) {
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "invalid reply_key");
            }
            CMutableTransaction mtx;
            if (!DecodeHexTx(mtx, request.params[2].get_str())) {
                throw JSONRPCError(RPC_DESERIALIZATION_ERROR, "half decode failed");
            }
            rfq::RfqQuote q;
            q.uuid = uuid;
            q.quote_id = GetRandHash();
            q.half_tx = MakeTransactionRef(std::move(mtx));
            q.buy = ParseTokenIdV(request.params[3], "buy_token");
            q.sell = ParseTokenIdV(request.params[4], "sell_token");
            q.fill = request.params[5].getInt<int64_t>();
            q.sell_cost = request.params[6].getInt<int64_t>();
            q.order_expiry = request.params[7].getInt<int64_t>();
            if (q.fill <= 0 || !MoneyRange(q.fill) || q.sell_cost <= 0 || !MoneyRange(q.sell_cost)) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "fill/sell_cost out of range");
            }
            // Fresh single-use signing key: unlinkable from our other quotes.
            std::tie(q.session_eph, q.maker_sig) = transport->SignEphemeral(q.SigningHash());

            // If this node queued the request as a pending local match, claim
            // it while sending so concurrent replyquote/sendquote calls cannot
            // double-answer it, and hand it back if Send fails.
            std::optional<rfq::ClaimGuard> claim;
            if (node.rfq_matcher) {
                const auto outcome = node.rfq_matcher->ClaimPendingIfPresent(uuid);
                if (outcome.status == rfq::MatcherRegistry::PendingClaimStatus::AlreadyClaimed) {
                    throw JSONRPCError(RPC_MISC_ERROR, "pending request is already being answered");
                }
                if (outcome.status == rfq::MatcherRegistry::PendingClaimStatus::Claimed) {
                    claim.emplace(*node.rfq_matcher, uuid, outcome.token);
                }
            }

            DataStream ss;
            ParamsStream ps{TX_WITH_WITNESS, ss};
            ps << q;
            auto bytes = MakeUCharSpan(ss);
            std::vector<uint8_t> body(bytes.begin(), bytes.end());
            if (!transport->Send(reply_key, p2pmsg::PayloadKind::RFQ_QUOTE, std::move(body), /*stem=*/false)) {
                throw JSONRPCError(RPC_MISC_ERROR, "p2pmsg send failed (invalid reply_key, or shutting down)");
            }
            if (claim) {
                claim->Finish();
            } else if (node.rfq_matcher) {
                node.rfq_matcher->MarkPendingAnswered(uuid);
            }

            return q.quote_id.GetHex();
        },
    };
}

static RPCHelpMan sendorder()
{
    return RPCHelpMan{
        "sendorder",
        "\nPublish an externally built standing swap order over the p2pmsg bus.\n"
        "The caller (e.g. a light wallet) supplies its signed unbalanced\n"
        "half-transaction offering `offer_amount` of `offer_token` for\n"
        "`want_amount` of `want_token`; this node wraps it in a quote,\n"
        "authenticates it under its session identity, caches it locally and\n"
        "broadcasts it as an ORDER_ANN so peers can answer RFQs on the maker's\n"
        "behalf while the maker is offline.\n"
        "\nThe taker is expected to pay no fee, so the half must carry the fee for\n"
        "the whole swap: blsct_default_fee for each byte of its own size plus\n"
        "candidate_weight bytes for the taker half (see getaggregationhint).\n",
        {
            {"half_tx_hex", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The maker's signed unbalanced half-transaction"},
            {"offer_token", RPCArg::Type::STR, RPCArg::Optional::NO, "Token the maker offers: the 64-hex token id, followed by \"#<subid>\" for an NFT; empty for NAV"},
            {"offer_amount", RPCArg::Type::NUM, RPCArg::Optional::NO, "Units of offer_token delivered to the taker"},
            {"want_token", RPCArg::Type::STR, RPCArg::Optional::NO, "Token the maker wants: the 64-hex token id, followed by \"#<subid>\" for an NFT; empty for NAV"},
            {"want_amount", RPCArg::Type::NUM, RPCArg::Optional::NO, "Units of want_token charged to the taker"},
            {"expiry", RPCArg::Type::NUM, RPCArg::Optional::NO, "Unix time the order expires (capped to 14 days)"},
        },
        RPCResult{RPCResult::Type::STR_HEX, "quote_id", "Identifier of the broadcast standing order"},
        RPCExamples{HelpExampleCli("sendorder", "\"<halfhex>\" \"\" 100000000 \"01...\" 10000000 1893456000")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            p2pmsg::Transport* transport = p2pmsg::GetActiveTransport();
            rfq::OrderCache* orders = rfq::GetActiveOrderCache();
            if (!transport || !orders) throw JSONRPCError(RPC_MISC_ERROR, "p2pmsg disabled");

            CMutableTransaction mtx;
            if (!DecodeHexTx(mtx, request.params[0].get_str())) {
                throw JSONRPCError(RPC_DESERIALIZATION_ERROR, "half decode failed");
            }
            rfq::RfqQuote q;
            q.uuid = uint256(); // standing order: bound to an RFQ at match time
            q.quote_id = GetRandHash();
            q.half_tx = MakeTransactionRef(std::move(mtx));
            q.buy = ParseTokenIdV(request.params[1], "offer_token");
            q.sell = ParseTokenIdV(request.params[3], "want_token");
            q.fill = request.params[2].getInt<int64_t>();
            q.sell_cost = request.params[4].getInt<int64_t>();
            q.order_expiry = request.params[5].getInt<int64_t>();
            if (q.fill <= 0 || !MoneyRange(q.fill) || q.sell_cost <= 0 || !MoneyRange(q.sell_cost)) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "offer_amount/want_amount out of range");
            }
            // Fresh single-use signing key: unlinkable from our other quotes.
            std::tie(q.session_eph, q.maker_sig) = transport->SignEphemeral(q.SigningHash());

            const int64_t now = GetTime<std::chrono::seconds>().count();
            if (!orders->StoreOrder(q, now)) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "order rejected (expired, duplicate, or input conflict)");
            }

            DataStream ss;
            ParamsStream ps{TX_WITH_WITNESS, ss};
            ps << q;
            auto bytes = MakeUCharSpan(ss);
            std::vector<uint8_t> body(bytes.begin(), bytes.end());
            if (!transport->Send(p2pmsg::BroadcastPubKey(), p2pmsg::PayloadKind::ORDER_ANN,
                                 std::move(body), /*stem=*/false)) {
                throw JSONRPCError(RPC_MISC_ERROR, "p2pmsg send failed (shutting down)");
            }

            return q.quote_id.GetHex();
        },
    };
}

void RegisterP2PMsgRPCCommands(CRPCTable& t)
{
    static const CRPCCommand commands[]{
        {"hidden", &getp2pmsginfo},
        {"hidden", &rotatep2pmsginbox},
        {"p2pmsg", &getp2pmsgdetectionkey},
        {"p2pmsg", &listpendingquoterequests},
        {"hidden", &sendp2pping},
        {"p2pmsg", &sendp2pmsg},
        {"p2pmsg", &listp2pmsgs},
        {"p2pmsg", &clearp2pmsgs},
        {"p2pmsg", &mintp2pmsgreplykey},
        {"p2pmsg", &subscribep2pmsgtopic},
        {"p2pmsg", &unsubscribep2pmsgtopic},
        {"p2pmsg", &listp2pmsgtopics},
        {"p2pmsg", &setswapintent},
        {"p2pmsg", &clearswapintent},
        {"p2pmsg", &listswapintents},
        {"p2pmsg", &listorders},
        {"p2pmsg", &getaggregationhint},
        {"p2pmsg", &getp2pmsgaggregate},
        {"p2pmsg", &listpendingcandidaterequests},
        {"hidden", &addaggregationcandidate},
        {"hidden", &sendcandidate},
        {"p2pmsg", &requestquote},
        {"p2pmsg", &listquotes},
        {"p2pmsg", &acceptquote},
        {"p2pmsg", &listrfqs},
        {"p2pmsg", &cancelrfq},
        {"hidden", &addrfqquote},
        {"p2pmsg", &sendquote},
        {"p2pmsg", &sendorder},
    };
    for (const auto& c : commands) {
        t.appendCommand(c.name, &c);
    }
}
