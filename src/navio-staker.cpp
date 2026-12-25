// Copyright (c) 2024 The Navio Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#if defined(HAVE_CONFIG_H)
#include <config/bitcoin-config.h>
#endif

#include <blsct/arith/blst/blst_init.h>
#include <blsct/pos/helpers.h>
#include <blsct/pos/proof.h>
#include <blsct/range_proof/generators.h>
#include <blsct/set_mem_proof/set_mem_proof_limits.h>
#include <blsct/tokens/predicate_parser.h>
#include <blsct/wallet/delegation.h>
#include <chainparamsbase.h>
#include <clientversion.h>
#include <common/args.h>
#include <common/signet.h>
#include <common/system.h>
#include <compat/compat.h>
#include <compat/stdin.h>
#include <consensus/merkle.h>
#include <core_io.h>
#include <key.h>
#include <logging.h>
#include <policy/feerate.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <rpc/client.h>
#include <rpc/mining.h>
#include <rpc/protocol.h>
#include <rpc/request.h>
#include <script/script.h>
#include <script/signingprovider.h>
#include <tinyformat.h>
#include <univalue.h>
#include <util/chaintype.h>
#include <util/exception.h>
#include <util/fs.h>
#include <util/result.h>
#include <util/strencodings.h>
#include <util/string.h>
#include <util/time.h>
#include <util/translation.h>
#include <util/tui_dashboard.h>

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <fstream>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <system_error>

#ifndef WIN32
#include <unistd.h>
#endif

#include <event2/buffer.h>
#include <event2/keyvalq_struct.h>
#include <support/events.h>

const std::function<std::string(const char*)> G_TRANSLATION_FUN = nullptr;

static const char DEFAULT_RPCCONNECT[] = "127.0.0.1";
static const int DEFAULT_HTTP_CLIENT_TIMEOUT = 900;
static constexpr int DEFAULT_WAIT_CLIENT_TIMEOUT = 0;
static const int CONTINUE_EXECUTION = -1;
static const char* const DEFAULT_LOGFILE = "staker.log";

/** Default -color setting. */
static const std::string DEFAULT_COLOR_SETTING{"auto"};

static void SetupCliArgs(ArgsManager& argsman)
{
    SetupHelpOptions(argsman);

    const auto defaultBaseParams = CreateBaseChainParams(ChainType::MAIN);
    const auto testnetBaseParams = CreateBaseChainParams(ChainType::TESTNET);
    const auto signetBaseParams = CreateBaseChainParams(ChainType::SIGNET);
    const auto regtestBaseParams = CreateBaseChainParams(ChainType::REGTEST);
    const auto blsctRegtestBaseParams = CreateBaseChainParams(ChainType::BLSCTREGTEST);

    argsman.AddArg("-version", "Print version and exit", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-conf=<file>", strprintf("Specify configuration file. Relative paths will be prefixed by datadir location. (default: %s)", BITCOIN_CONF_FILENAME), ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-datadir=<dir>", "Specify data directory", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    SetupChainParamsBaseOptions(argsman);
    argsman.AddArg("-debug=<category>", "Output debugging information (default: 0).", ArgsManager::ALLOW_ANY, OptionsCategory::DEBUG_TEST);
    argsman.AddArg("-debuglogfile=<file|false>", strprintf("Specify log file. Set to false to disable logging to file (default: %s)", DEFAULT_LOGFILE), ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-color=<when>", strprintf("Color setting for CLI output (default: %s). Valid values: always, auto (add color codes when standard output is connected to a terminal and OS is not WIN32), never.", DEFAULT_COLOR_SETTING), ArgsManager::ALLOW_ANY | ArgsManager::DISALLOW_NEGATION, OptionsCategory::OPTIONS);
    argsman.AddArg("-printtoconsole", "Prints debug to stdout", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-rpcclienttimeout=<n>", strprintf("Timeout in seconds during HTTP requests, or 0 for no timeout. (default: %d)", DEFAULT_HTTP_CLIENT_TIMEOUT), ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-rpcconnect=<ip>", strprintf("Send commands to node running on <ip> (default: %s)", DEFAULT_RPCCONNECT), ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-rpccookiefile=<loc>", "Location of the auth cookie. Relative paths will be prefixed by a net-specific datadir location. (default: data dir)", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-rpcpassword=<pw>", "Password for JSON-RPC connections", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-rpcport=<port>", strprintf("Connect to JSON-RPC on <port> (default: %u, testnet: %u, signet: %u, regtest: %u, blsctregtest: %u)", defaultBaseParams->RPCPort(), testnetBaseParams->RPCPort(), signetBaseParams->RPCPort(), regtestBaseParams->RPCPort(), blsctRegtestBaseParams->RPCPort()), ArgsManager::ALLOW_ANY | ArgsManager::NETWORK_ONLY, OptionsCategory::OPTIONS);
    argsman.AddArg("-rpcuser=<user>", "Username for JSON-RPC connections", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-rpcwait", "Wait for RPC server to start", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-rpcwaittimeout=<n>", strprintf("Timeout in seconds to wait for the RPC server to start, or 0 for no timeout. (default: %d)", DEFAULT_WAIT_CLIENT_TIMEOUT), ArgsManager::ALLOW_ANY | ArgsManager::DISALLOW_NEGATION, OptionsCategory::OPTIONS);
    argsman.AddArg("-stdinrpcpass", "Read RPC password from standard input as a single line. When combined with -stdin, the first line from standard input is used for the RPC password. When combined with -stdinwalletpassphrase, -stdinrpcpass consumes the first line, and -stdinwalletpassphrase consumes the second.", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-stdinwalletpassphrase", "Read wallet passphrase from standard input as a single line. When combined with -stdin, the first line from standard input is used for the wallet passphrase.", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-wallet=<wallet-name>", "Specify wallet name", ArgsManager::ALLOW_ANY | ArgsManager::NETWORK_ONLY, OptionsCategory::OPTIONS);
    argsman.AddArg("-walletpassphrase=<password>", "Specify the password to unlock the wallet", ArgsManager::ALLOW_ANY | ArgsManager::NETWORK_ONLY, OptionsCategory::OPTIONS);
    argsman.AddArg("-coinbasedest=<address>", "Specify the address to collect the staking rewards", ArgsManager::ALLOW_ANY | ArgsManager::NETWORK_ONLY, OptionsCategory::OPTIONS);
    argsman.AddArg("-autoconsolidate", "Periodically merge the wallet's small outputs (e.g. accumulated staking rewards) into fewer larger ones, so they remain spendable in a single transaction (default: 0)", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-autoconsolidateinterval=<seconds>", "How often to run auto-consolidation when -autoconsolidate is enabled (default: 3600)", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-delegated", "Run in delegated (cold-staking operator) mode: stake third-party delegations discovered on-chain instead of a local wallet's outputs. No wallet is needed on this machine (default: 0)", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-delegationkey=<hex>", "The operator's delegation private key as a 32-byte hex scalar. Required with -delegated (alternatively use -delegationkeyfile). Generate one with -gendelegationkey", ArgsManager::ALLOW_ANY | ArgsManager::SENSITIVE, OptionsCategory::OPTIONS);
    argsman.AddArg("-delegationkeyfile=<path>", "Read the operator's delegation private key from the first line of <path> instead of passing it with -delegationkey, which is visible to other users in the process list", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-statsfile=<path>", "In -delegated mode, write per-delegation accounting (blocks produced per delegation, last block, reward address) as JSON to <path> after every accepted block and delegation refresh", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-signetblockkey=<hex>", "Signet only, and required there: the private key, as 32 bytes of hex, that signs each staked block to satisfy the node's -signetchallenge", ArgsManager::ALLOW_ANY | ArgsManager::SENSITIVE, OptionsCategory::OPTIONS);
    argsman.AddArg("-gendelegationkey", "Generate a new delegation key pair, print it and exit. Publish the public key so wallet owners can delegate to you with delegatestake", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-operatoraddress=<address>", "BLSCT address that receives the -operatorfee share of delegated block rewards", ArgsManager::ALLOW_ANY | ArgsManager::NETWORK_ONLY, OptionsCategory::OPTIONS);
    argsman.AddArg("-operatorfee=<bps>", "Operator fee taken from delegated block rewards, in basis points [0, 10000] (default: 0)", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-delegationrefresh=<seconds>", "How often to rescan the chain for stake delegations in -delegated mode. In wallet mode, the longest wait between retries of a failing listdelegations lookup (default: 300)", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
}

/** libevent event log callback */
static void libevent_log_cb(int severity, const char* msg)
{
    // Ignore everything other than errors
    if (severity >= EVENT_LOG_ERR) {
        throw std::runtime_error(strprintf("libevent error: %s", msg));
    }
}

//
// Exception thrown on connection error.  This error is used to determine
// when to wait if -rpcwait is given.
//
class CConnectionFailed : public std::runtime_error
{
public:
    explicit inline CConnectionFailed(const std::string& msg) : std::runtime_error(msg)
    {
    }
};

//
// This function returns either one of EXIT_ codes when it's expected to stop the process or
// CONTINUE_EXECUTION when it's expected to continue further.
//
static int AppInitRPC(int argc, char* argv[])
{
    SetupCliArgs(gArgs);
    std::string error;
    if (!gArgs.ParseParameters(argc, argv, error)) {
        tfm::format(std::cerr, "Error parsing command line arguments: %s\n", error);
        return EXIT_FAILURE;
    }
    if (argc < 2 || HelpRequested(gArgs) || gArgs.IsArgSet("-version")) {
        std::string strUsage = PACKAGE_NAME " RPC client version " + FormatFullVersion() + "\n";

        if (gArgs.IsArgSet("-version")) {
            strUsage += FormatParagraph(LicenseInfo());
        } else {
            strUsage += "\n"
                        "Usage:  navio-staker [options] Start the staker \n"
                        "or:     navio-staker [options] help        List commands\n";
            strUsage += "\n" + gArgs.GetHelpMessage();
        }

        tfm::format(std::cout, "%s", strUsage);
        if (argc < 2) {
            tfm::format(std::cerr, "Error: too few parameters\n");
            return EXIT_FAILURE;
        }
        return EXIT_SUCCESS;
    }
    if (!CheckDataDirOption(gArgs)) {
        tfm::format(std::cerr, "Error: Specified data directory \"%s\" does not exist.\n", gArgs.GetArg("-datadir", ""));
        return EXIT_FAILURE;
    }
    if (!gArgs.ReadConfigFiles(error, true)) {
        tfm::format(std::cerr, "Error reading configuration file: %s\n", error);
        return EXIT_FAILURE;
    }
    // Check for chain settings (BaseParams() calls are only valid after this clause)
    try {
        SelectBaseParams(gArgs.GetChainType());
    } catch (const std::exception& e) {
        tfm::format(std::cerr, "Error: %s\n", e.what());
        return EXIT_FAILURE;
    }
    return CONTINUE_EXECUTION;
}


/** Reply structure for request_done to fill in */
struct HTTPReply {
    HTTPReply() = default;

    int status{0};
    int error{-1};
    std::string body;
};

static std::string http_errorstring(int code)
{
    switch (code) {
    case EVREQ_HTTP_TIMEOUT:
        return "timeout reached";
    case EVREQ_HTTP_EOF:
        return "EOF reached";
    case EVREQ_HTTP_INVALID_HEADER:
        return "error while reading header, or invalid header";
    case EVREQ_HTTP_BUFFER_ERROR:
        return "error encountered while reading or writing";
    case EVREQ_HTTP_REQUEST_CANCEL:
        return "request was canceled";
    case EVREQ_HTTP_DATA_TOO_LONG:
        return "response body is larger than allowed";
    default:
        return "unknown";
    }
}

static void http_request_done(struct evhttp_request* req, void* ctx)
{
    HTTPReply* reply = static_cast<HTTPReply*>(ctx);

    if (req == nullptr) {
        /* If req is nullptr, it means an error occurred while connecting: the
         * error code will have been passed to http_error_cb.
         */
        reply->status = 0;
        return;
    }

    reply->status = evhttp_request_get_response_code(req);

    struct evbuffer* buf = evhttp_request_get_input_buffer(req);
    if (buf) {
        size_t size = evbuffer_get_length(buf);
        const char* data = (const char*)evbuffer_pullup(buf, size);
        if (data)
            reply->body = std::string(data, size);
        evbuffer_drain(buf, size);
    }
}

static void http_error_cb(enum evhttp_request_error err, void* ctx)
{
    HTTPReply* reply = static_cast<HTTPReply*>(ctx);
    reply->error = err;
}

/** Class that handles the conversion from a command-line to a JSON-RPC request,
 * as well as converting back to a JSON object that can be shown as result.
 */
class BaseRequestHandler
{
public:
    virtual ~BaseRequestHandler() = default;
    virtual UniValue PrepareRequest(const std::string& method, const std::vector<std::string>& args) = 0;
    virtual UniValue ProcessReply(const UniValue& batch_in) = 0;
};

/** Process default single requests */
class DefaultRequestHandler : public BaseRequestHandler
{
public:
    UniValue PrepareRequest(const std::string& method, const std::vector<std::string>& args) override
    {
        UniValue params;
        params = RPCConvertValues(method, args);
        return JSONRPCRequestObj(method, params, 1);
    }

    UniValue ProcessReply(const UniValue& reply) override
    {
        return reply.get_obj();
    }
};

// NOLINTNEXTLINE(misc-no-recursion)
static UniValue CallRPC(BaseRequestHandler* rh, const std::string& strMethod, const std::vector<std::string>& args, const std::optional<std::string>& rpcwallet = {})
{
    std::string host;
    // In preference order, we choose the following for the port:
    //     1. -rpcport
    //     2. port in -rpcconnect (ie following : in ipv4 or ]: in ipv6)
    //     3. default port for chain
    uint16_t port{BaseParams().RPCPort()};
    SplitHostPort(gArgs.GetArg("-rpcconnect", DEFAULT_RPCCONNECT), port, host);
    port = static_cast<uint16_t>(gArgs.GetIntArg("-rpcport", port));

    // Obtain event base
    raii_event_base base = obtain_event_base();

    // Synchronously look up hostname
    raii_evhttp_connection evcon = obtain_evhttp_connection_base(base.get(), host, port);

    // Set connection timeout
    {
        const int timeout = gArgs.GetIntArg("-rpcclienttimeout", DEFAULT_HTTP_CLIENT_TIMEOUT);
        if (timeout > 0) {
            evhttp_connection_set_timeout(evcon.get(), timeout);
        } else {
            // Indefinite request timeouts are not possible in libevent-http, so we
            // set the timeout to a very long time period instead.

            constexpr int YEAR_IN_SECONDS = 31556952; // Average length of year in Gregorian calendar
            evhttp_connection_set_timeout(evcon.get(), 5 * YEAR_IN_SECONDS);
        }
    }

    HTTPReply response;
    raii_evhttp_request req = obtain_evhttp_request(http_request_done, (void*)&response);
    if (req == nullptr) {
        throw std::runtime_error("create http request failed");
    }

    evhttp_request_set_error_cb(req.get(), http_error_cb);

    // Get credentials
    std::string strRPCUserColonPass;
    bool failedToGetAuthCookie = false;
    if (gArgs.GetArg("-rpcpassword", "") == "") {
        // Try fall back to cookie-based authentication if no password is provided
        if (!GetAuthCookie(&strRPCUserColonPass)) {
            failedToGetAuthCookie = true;
        }
    } else {
        strRPCUserColonPass = gArgs.GetArg("-rpcuser", "") + ":" + gArgs.GetArg("-rpcpassword", "");
    }

    struct evkeyvalq* output_headers = evhttp_request_get_output_headers(req.get());
    assert(output_headers);
    evhttp_add_header(output_headers, "Host", host.c_str());
    evhttp_add_header(output_headers, "Connection", "close");
    evhttp_add_header(output_headers, "Content-Type", "application/json");
    evhttp_add_header(output_headers, "Authorization", (std::string("Basic ") + EncodeBase64(strRPCUserColonPass)).c_str());

    // Attach request data
    std::string strRequest = rh->PrepareRequest(strMethod, args).write() + "\n";
    struct evbuffer* output_buffer = evhttp_request_get_output_buffer(req.get());
    assert(output_buffer);
    evbuffer_add(output_buffer, strRequest.data(), strRequest.size());

    // check if we should use a special wallet endpoint
    std::string endpoint = "/";
    if (rpcwallet) {
        char* encodedURI = evhttp_uriencode(rpcwallet->data(), rpcwallet->size(), false);
        if (encodedURI) {
            endpoint = "/wallet/" + std::string(encodedURI);
            free(encodedURI);
        } else {
            throw CConnectionFailed("uri-encode failed");
        }
    }
    int r = evhttp_make_request(evcon.get(), req.get(), EVHTTP_REQ_POST, endpoint.c_str());
    (void)req.release(); // ownership moved to evcon in above call
    if (r != 0) {
        throw CConnectionFailed("send http request failed");
    }

    event_base_dispatch(base.get());

    if (response.status == 0) {
        std::string responseErrorMessage;
        if (response.error != -1) {
            responseErrorMessage = strprintf(" (error code %d - \"%s\")", response.error, http_errorstring(response.error));
        }
        throw CConnectionFailed(strprintf("Could not connect to the server %s:%d%s\n\nMake sure the naviod server is running and that you are connecting to the correct RPC port.", host, port, responseErrorMessage));
    } else if (response.status == HTTP_UNAUTHORIZED) {
        if (failedToGetAuthCookie) {
            throw std::runtime_error(strprintf(
                "Could not locate RPC credentials. No authentication cookie could be found, and RPC password is not set.  See -rpcpassword and -stdinrpcpass.  Configuration file: (%s)",
                fs::PathToString(gArgs.GetConfigFilePath())));
        } else {
            throw std::runtime_error("Authorization failed: Incorrect rpcuser or rpcpassword");
        }
    } else if (response.status == HTTP_SERVICE_UNAVAILABLE) {
        throw std::runtime_error(strprintf("Server response: %s", response.body));
    } else if (response.status >= 400 && response.status != HTTP_BAD_REQUEST && response.status != HTTP_NOT_FOUND && response.status != HTTP_INTERNAL_SERVER_ERROR) {
        throw std::runtime_error(strprintf("server returned HTTP error %d", response.status));
    } else if (response.body.empty()) {
        throw std::runtime_error("no response from server");
    }

    UniValue valReply(UniValue::VSTR);
    if (!valReply.read(response.body)) {
        throw std::runtime_error("couldn't parse reply from server");
    }

    UniValue reply = rh->ProcessReply(valReply);
    if (reply.empty()) {
        throw std::runtime_error("expected reply to have result, error and id properties");
    }

    if (strMethod != "loadwallet") {
        const UniValue& error = reply.find_value("error");
        if (!error.isNull() && error["code"].getInt<int>() == RPC_WALLET_NOT_FOUND) {
            auto loadwallet_reply = CallRPC(rh, "loadwallet", /* args=*/{rpcwallet->data()}, rpcwallet);
            const UniValue& error = loadwallet_reply.find_value("error");

            if (!error.isNull() && error["code"].getInt<int>() != RPC_WALLET_ALREADY_LOADED) {
                return loadwallet_reply;
            }

            reply = CallRPC(rh, strMethod, args, rpcwallet);
        }
    }

    return reply;
}

/**
 * ConnectAndCallRPC wraps CallRPC with -rpcwait and an exception handler.
 *
 * @param[in] rh         Pointer to RequestHandler.
 * @param[in] strMethod  Reference to const string method to forward to CallRPC.
 * @param[in] rpcwallet  Reference to const optional string wallet name to forward to CallRPC.
 * @returns the RPC response as a UniValue object.
 * @throws a CConnectionFailed std::runtime_error if connection failed or RPC server still in warmup.
 */
static UniValue ConnectAndCallRPC(BaseRequestHandler* rh, const std::string& strMethod, const std::vector<std::string>& args, const std::optional<std::string>& rpcwallet = {})
{
    UniValue reply(UniValue::VOBJ);
    // Execute and handle connection failures with -rpcwait.
    const bool fWait = gArgs.GetBoolArg("-rpcwait", true);
    const int timeout = gArgs.GetIntArg("-rpcwaittimeout", DEFAULT_WAIT_CLIENT_TIMEOUT);
    const auto deadline{std::chrono::steady_clock::now() + 1s * timeout};

    do {
        try {
            reply = CallRPC(rh, strMethod, args, rpcwallet);
            if (fWait) {
                const UniValue& error = reply.find_value("error");
                if (!error.isNull() && error["code"].getInt<int>() == RPC_IN_WARMUP) {
                    throw CConnectionFailed("server in warmup");
                }
            }
            break; // Connection succeeded, no need to retry.
        } catch (const CConnectionFailed& e) {
            if (fWait && (timeout <= 0 || std::chrono::steady_clock::now() < deadline)) {
                UninterruptibleSleep(1s);
            } else {
                throw CConnectionFailed(strprintf("timeout on transient error: %s", e.what()));
            }
        }
    } while (fWait);
    return reply;
}

/** Parse UniValue error to update the message to print to std::cerr and the code to return. */
static void ParseError(const UniValue& error, std::string& strPrint, int& nRet)
{
    if (error.isObject()) {
        const UniValue& err_code = error.find_value("code");
        const UniValue& err_msg = error.find_value("message");
        if (!err_code.isNull()) {
            strPrint = "error code: " + err_code.getValStr() + " ";
        }
        if (err_msg.isStr()) {
            strPrint += ("error message: " + err_msg.get_str());
        }
        if (err_code.isNum() && (err_code.getInt<int>() == RPC_WALLET_NOT_SPECIFIED || err_code.getInt<int>() == RPC_WALLET_NOT_FOUND)) {
            strPrint += " Try adding \"-wallet=<filename>\" option to navio-staker command line.";
        }
        if (err_code.isNum() && err_code.getInt<int>() == RPC_WALLET_PASSPHRASE_INCORRECT) {
            strPrint += " The wallet passphrase is incorrect.";
        }
    } else {
        strPrint = "error: " + error.write();
    }
    nRet = error["code"].getInt<int>();
}

static std::string rpcPass;
static std::string walletName;
static std::string walletPassphrase;
static std::string coinbase_dest;
static bool mustUnlockWallet = false;
static arith_uint256 currentDifficulty;
static bool fDelegated = false;
static BlstScalar delegationPrivKey;
//! Signs staked blocks on signet; set by -signetblockkey.
static std::optional<FlatSigningProvider> signetBlockKeys;
static std::string operatorAddress;
static int64_t operatorFeeBps = 0;
// Whether the last getblocktemplate (for this process's single wallet) held too
// few staked commitments to prove over; GetBlockProposal runs on the one
// staking thread, so no lock is needed.
static bool g_too_few_staked_commitments = false;

util::Result<void> SetLoggingCategories(const ArgsManager& args)
{
    if (args.IsArgSet("-debug")) {
        // Special-case: if -debug=0/-nodebug is set, turn off debugging messages
        const std::vector<std::string> categories = args.GetArgs("-debug");

        if (std::none_of(categories.begin(), categories.end(),
                         [](std::string cat) { return cat == "0" || cat == "none"; })) {
            for (const auto& cat : categories) {
                if (!LogInstance().EnableCategory(cat)) {
                    return util::Error{strprintf(_("Unsupported logging category %s=%s."), "-debug", cat)};
                }
            }
        }
    }

    // Now remove the logging categories which were explicitly excluded
    for (const std::string& cat : args.GetArgs("-debugexclude")) {
        if (!LogInstance().DisableCategory(cat)) {
            return util::Error{strprintf(_("Unsupported logging category %s=%s."), "-debugexclude", cat)};
        }
    }
    return {};
}

void Setup()
{
    LogInstance().m_print_to_file = !gArgs.IsArgNegated("-debuglogfile");
    LogInstance().m_file_path = AbsPathForConfigVal(gArgs, gArgs.GetPathArg("-debuglogfile", DEFAULT_LOGFILE));
    LogInstance().m_print_to_console = gArgs.GetBoolArg("-printtoconsole", true);
    (void)SetLoggingCategories(gArgs);

    if (gArgs.GetBoolArg("-stdinrpcpass", false)) {
        NO_STDIN_ECHO();
        if (!StdinReady()) {
            fputs("RPC password> ", stderr);
            fflush(stderr);
        }
        if (!std::getline(std::cin, rpcPass)) {
            throw std::runtime_error("-stdinrpcpass specified but failed to read from standard input");
        }
        if (StdinTerminal()) {
            fputc('\n', stdout);
        }
        gArgs.ForceSetArg("-rpcpassword", rpcPass);
    } else if (gArgs.IsArgSet("-rpcpassword"))
        rpcPass = gArgs.GetArg("-rpcpassword", {});


    if (gArgs.GetBoolArg("-stdinwalletpassphrase", false)) {
        NO_STDIN_ECHO();
        if (!StdinReady()) {
            fputs("Wallet password> ", stderr);
            fflush(stderr);
        }
        if (!std::getline(std::cin, walletPassphrase)) {
            throw std::runtime_error("-stdinwalletpassphrase specified but failed to read from standard input");
        }
        if (StdinTerminal()) {
            fputc('\n', stdout);
        }
        gArgs.ForceSetArg("-walletpassphrase", walletPassphrase);
    } else if (gArgs.IsArgSet("-walletpassphrase"))
        walletPassphrase = gArgs.GetArg("-walletpassphrase", {});

    if (gArgs.IsArgSet("-coinbasedest"))
        coinbase_dest = gArgs.GetArg("-coinbasedest", {});

    if (gArgs.IsArgSet("-wallet")) walletName = gArgs.GetArg("-wallet", {});

    if (gArgs.IsArgSet("-signetblockkey")) {
        signetBlockKeys = SignetKeyProvider(gArgs.GetArg("-signetblockkey", ""));
        if (!signetBlockKeys) {
            throw std::runtime_error("-signetblockkey must be a valid private key as 32 bytes of hex");
        }
    } else if (gArgs.GetChainType() == ChainType::SIGNET) {
        throw std::runtime_error("signet only accepts signed blocks: set -signetblockkey");
    }

    fDelegated = gArgs.GetBoolArg("-delegated", false);

    if (fDelegated) {
        std::string keyHex = gArgs.GetArg("-delegationkey", "");
        const std::string keyFile = gArgs.GetArg("-delegationkeyfile", "");
        if (!keyHex.empty() && !keyFile.empty()) {
            throw std::runtime_error("-delegationkey and -delegationkeyfile are mutually exclusive");
        }
        if (!keyFile.empty()) {
            std::ifstream file{fs::PathFromString(keyFile)};
            if (!file) {
                throw std::runtime_error(strprintf("Could not open -delegationkeyfile %s", keyFile));
            }
            std::getline(file, keyHex);
            keyHex = TrimString(keyHex);
        }
        if (!IsHex(keyHex) || keyHex.size() != 64) {
            throw std::runtime_error("-delegated requires -delegationkey=<32-byte hex scalar> or -delegationkeyfile=<path> (generate a key with -gendelegationkey)");
        }
        delegationPrivKey.SetVch(ParseHex(keyHex));
        if (delegationPrivKey.IsZero()) {
            throw std::runtime_error("-delegationkey must be a non-zero scalar");
        }

        operatorFeeBps = gArgs.GetIntArg("-operatorfee", 0);
        if (operatorFeeBps < 0 || operatorFeeBps > 10000) {
            throw std::runtime_error("-operatorfee must be in [0, 10000] basis points");
        }
        operatorAddress = gArgs.GetArg("-operatoraddress", "");
        if (operatorFeeBps > 0 && operatorAddress.empty()) {
            throw std::runtime_error("-operatorfee requires -operatoraddress");
        }
    } else if (walletName == "") {
        throw std::runtime_error(strprintf("Please specify a wallet name with -wallet=<name>"));
    }

    if (!LogInstance().StartLogging()) {
        throw std::runtime_error(strprintf("Could not open debug log file %s",
                                           fs::PathToString(LogInstance().m_file_path)));
    }
}

bool TestSetup()
{
    std::unique_ptr<BaseRequestHandler> rh;

    rh.reset(new DefaultRequestHandler());

    try {
        UniValue reply = ConnectAndCallRPC(rh.get(), "listwallets", /* args=*/{});
        UniValue error = reply.find_value("error");

        std::string strError;
        int nRet;

        if (!error.isNull()) {
            ParseError(error, strError, nRet);
            LogPrintf("%s: [%s] Could not connect to RPC node: (%s)\n", __func__, walletName, strError);
            return false;
        }

        LogPrintf("%s: [%s] Test connection to RPC: OK\n", __func__, walletName);

        if (fDelegated) {
            // Operator mode: no wallet needed. The delegation key was already
            // validated in Setup(); the reward destinations come from the
            // delegations themselves.
            const auto delegationPubKey = BlstG1Point::GetBasePoint() * delegationPrivKey;
            LogPrintf("%s: Delegated staking mode. Delegation public key: %s%s\n", __func__, HexStr(delegationPubKey.GetVch()),
                      operatorFeeBps > 0 ? strprintf(" (operator fee: %d bps to %s)", operatorFeeBps, operatorAddress) : "");
            return true;
        }

        reply = ConnectAndCallRPC(rh.get(), "loadwallet", /* args=*/{walletName});
        error = reply.find_value("error");

        strError.clear();
        nRet = 0;

        if (!error.isNull()) {
            ParseError(error, strError, nRet);
        }

        if (nRet != RPC_WALLET_ALREADY_LOADED) {
            LogPrintf("%s: [%s] Could not load wallet (%s)\n", __func__, walletName, strError);
            return false;
        }

        LogPrintf("%s: [%s] Test load wallet: OK\n", __func__, walletName);

        reply = ConnectAndCallRPC(rh.get(), "getwalletinfo", /* args=*/{}, walletName);
        UniValue result = reply.find_value("result");
        error = reply.find_value("error");

        strError.clear();
        nRet = 0;

        if (!error.isNull()) {
            ParseError(error, strError, nRet);
            LogPrintf("%s: [%s] Could not get wallet info (%s)\n", __func__, walletName, strError);
            return false;
        }

        if (!result["blsct"].get_bool()) {
            LogPrintf("%s: [%s] Wallet is not of type blsct\n", __func__, walletName);
            return false;
        }

        if (!result["unlocked_until"].isNull() && result["unlocked_until"].get_real() == 0) {
            LogPrintf("%s: [%s] Wallet is locked. Testing password.\n", __func__, walletName);

            mustUnlockWallet = true;

            reply = ConnectAndCallRPC(rh.get(), "walletpassphrase", /* args=*/{walletPassphrase, "1"}, walletName);

            const UniValue& error = reply.find_value("error");

            strError.clear();
            nRet = 0;

            if (error.isNull()) {
                LogPrintf("%s: [%s] Wallet passphrase test: OK\n", __func__, walletName);
            } else {
                ParseError(error, strError, nRet);
                LogPrintf("%s: [%s] Could not unlock wallet (%s)\n", __func__, walletName, strError);

                return false;
            }
        }

        if (coinbase_dest == "") {
            reply = ConnectAndCallRPC(rh.get(), "getaddressesbylabel", /* args=*/{"Staking"}, walletName);

            const UniValue& result = reply.find_value("result");
            const UniValue& error = reply.find_value("error");

            if (error.isNull() && result.isObject()) {
                const UniValue& array = result.get_obj();

                for (auto& it : array.getKeys()) {
                    const UniValue& obj = array.find_value(it);

                    if (obj.isObject()) {
                        if (obj.get_obj().find_value("purpose").get_str() == "receive") {
                            coinbase_dest = it;
                            break;
                        }
                    }
                }
            }

            if (coinbase_dest == "") {
                reply = ConnectAndCallRPC(rh.get(), "getnewaddress", /* args=*/{"Staking", "blsct"}, walletName);

                const UniValue& result = reply.find_value("result");
                const UniValue& error = reply.find_value("error");

                strError.clear();
                nRet = 0;

                if (error.isNull() || !result.isStr()) {
                    coinbase_dest = result.get_str();
                } else {
                    ParseError(error, strError, nRet);
                    LogPrintf("%s: [%s] Could not get an address for rewards from wallet (%s)\n", __func__, walletName, strError);

                    return false;
                }
            }
        }

        LogPrintf("%s: [%s] Rewards address: (%s)\n", __func__, walletName, coinbase_dest);

        return true;
    } catch (const std::exception& e) {
        LogPrintf("%s: [%s] error: (%s)\n", __func__, walletName, e.what());
        return false;
    }

    return true;
}

struct StakedCommitment {
    BlstG1Point point;
    BlstScalar value;
    BlstScalar gamma;
};

std::vector<StakedCommitment>
UniValueArrayToStakedCommitmentsMine(const UniValue& array)
{
    std::vector<StakedCommitment> ret;

    for (const UniValue& elementobject : array.getValues()) {
        const UniValue& obj = elementobject.get_obj();
        BlstG1Point point;
        BlstScalar value;
        BlstScalar gamma;
        point.SetVch(ParseHex(obj.find_value("commitment").get_str()));
        value.SetVch(ParseHex(obj.find_value("value").get_str()));
        gamma.SetVch(ParseHex(obj.find_value("gamma").get_str()));
        ret.push_back({point, value, gamma});
    }
    return ret;
}

std::vector<BlstG1Point>
UniValueArrayToStakedCommitments(const UniValue& array)
{
    std::vector<BlstG1Point> ret;

    for (const UniValue& elementobject : array.getValues()) {
        BlstG1Point point;
        point.SetVch(ParseHex(elementobject.get_str()));
        ret.push_back(point);
    }

    return ret;
}

std::vector<std::shared_ptr<const CTransaction>>
UniValueArrayToTransactions(const UniValue& array)
{
    std::vector<std::shared_ptr<const CTransaction>> ret;

    for (const UniValue& object : array.getValues()) {
        CMutableTransaction tx;
        if (DecodeHexTx(tx, object.find_value("data").get_str()))
            ret.push_back(MakeTransactionRef(CTransaction(tx)));
    }

    return ret;
}

std::string EncodeHexBlock(const CBlock& block)
{
    DataStream ssBlock;
    ssBlock << TX_WITH_WITNESS(block);
    return HexStr(ssBlock);
}

std::vector<StakedCommitment> GetStakedCommitments(const std::unique_ptr<BaseRequestHandler>& rh)
{
    const UniValue& response = ConnectAndCallRPC(rh.get(), "liststakedcommitments", /* args=*/{}, walletName);
    const UniValue& error = response.find_value("error");
    const UniValue& result = response.find_value("result");

    std::string strError;
    auto nRet = 0;

    if (!error.isNull()) {
        ParseError(error, strError, nRet);
        LogPrintf("%s: [%s] Could not load stake commitments (%s)\n", __func__, walletName, strError);
        return std::vector<StakedCommitment> {};
    }

    // liststakedcommitments follows the wallet's output map, whose order is
    // arbitrary and may change between calls. Sort by commitment so the
    // rotation in Loop() walks the same order every cycle.
    auto ret = UniValueArrayToStakedCommitmentsMine(result.get_array());
    std::sort(ret.begin(), ret.end(), [](const StakedCommitment& a, const StakedCommitment& b) {
        return a.point.GetVch() < b.point.GetVch();
    });
    return ret;
}

//! Reward address of each of the wallet's own delegated staked commitments,
//! keyed by the commitment's hex encoding (as liststakedcommitments reports
//! it). A wallet-mode staker may stake a commitment its wallet delegated; the
//! block reward then belongs at the delegation's reward address rather than
//! at -coinbasedest, so listdelegations can account for it. Empty when the
//! wallet has no delegations or the node lacks listdelegations or its
//! "commitment" field; an error carrying the RPC error otherwise, so the
//! caller can retry instead of caching an empty answer, and decide whether to
//! log it.
util::Result<std::map<std::string, std::string>> GetOwnDelegationRewardAddresses(const std::unique_ptr<BaseRequestHandler>& rh)
{
    std::map<std::string, std::string> ret;
    const UniValue& response = ConnectAndCallRPC(rh.get(), "listdelegations", /* args=*/{}, walletName);
    const UniValue& error = response.find_value("error");
    const UniValue& result = response.find_value("result");
    if (!error.isNull()) {
        const UniValue& code = error.isObject() ? error.find_value("code") : NullUniValue;
        if (code.isNum() && code.getInt<int>() == RPC_METHOD_NOT_FOUND) {
            LogPrintf("%s: [%s] Could not list delegations (%s); delegated stakes not yet mapped pay -coinbasedest\n", __func__, walletName, error.write());
            return ret;
        }
        return util::Error{Untranslated(error.write())};
    }
    if (!result.isArray()) return ret;
    for (const UniValue& entry : result.getValues()) {
        if (!entry.isObject()) continue;
        const UniValue& commitment = entry.find_value("commitment");
        const UniValue& reward_address = entry.find_value("reward_address");
        if (!commitment.isStr() || !reward_address.isStr() || reward_address.get_str().empty()) continue;
        ret.emplace(commitment.get_str(), reward_address.get_str());
    }
    return ret;
}

//! Wait before the first retry of a failed GetOwnDelegationRewardAddresses
//! lookup. Each further consecutive failure doubles it, up to
//! -delegationrefresh.
static constexpr std::chrono::seconds OWN_DELEGATION_RETRY_INITIAL{2};

//! Upper bound on -delegationrefresh. Longer values are clamped to it, which
//! keeps the time points computed from the interval (now plus or minus it)
//! far from SteadyClock's range limits.
static constexpr std::chrono::seconds MAX_DELEGATION_REFRESH{std::chrono::days{1}};

//! Wait before the first reconnect attempt once a staking cycle cannot reach
//! the node. Each further consecutive failure doubles it, up to
//! MAX_RECONNECT_WAIT.
static constexpr std::chrono::seconds RECONNECT_WAIT_INITIAL{2};

//! Upper bound on the reconnect wait. A staker that finds no node misses every
//! slot anyway, so the cap only decides how soon staking resumes once the node
//! is back: it bounds both the slots lost after the node returns and how often
//! a node that stays down is tried.
static constexpr std::chrono::seconds MAX_RECONNECT_WAIT{60};

struct DelegatedCommitment {
    StakedCommitment staked;
    std::string rewardAddress;
    std::string outhash;
    int confirmations{0};
};

//! Per-delegation block accounting, keyed by the staked output hash. Survives
//! delegation refreshes (a delegation that disappears from the chain keeps its
//! historical stats for the session) and is dumped to -statsfile as JSON so an
//! operator can account which delegations produced which blocks.
struct DelegationStats {
    std::string commitment;
    std::string rewardAddress;
    CAmount value{0};
    int64_t blocksAccepted{0};
    int64_t blocksRejected{0};
    std::string lastBlockHash;
    int64_t lastBlockTime{0};
};
static std::map<std::string, DelegationStats> delegationStats;

//! Attempts, and the wait between them, at moving a new -statsfile into
//! place. On Windows the rename can be refused while another process has the
//! old file open, as a monitor reading it does: MSVC and MinGW report that as
//! permission denied, and MinGW reports a sharing violation as busy. Those
//! are the only failures worth retrying.
static constexpr int STATS_RENAME_ATTEMPTS{10};
static constexpr std::chrono::milliseconds STATS_RENAME_RETRY_WAIT{10};

//! Atomically (write + rename) dump the per-delegation stats to -statsfile.
static void WriteDelegationStats()
{
    const std::string path = gArgs.GetArg("-statsfile", "");
    if (path.empty()) return;

    UniValue root(UniValue::VOBJ);
    root.pushKV("operator_fee_bps", operatorFeeBps);
    if (!operatorAddress.empty()) root.pushKV("operator_address", operatorAddress);
    UniValue arr(UniValue::VARR);
    for (const auto& [outhash, s] : delegationStats) {
        UniValue entry(UniValue::VOBJ);
        entry.pushKV("outhash", outhash);
        entry.pushKV("commitment", s.commitment);
        entry.pushKV("reward_address", s.rewardAddress);
        entry.pushKV("value", ValueFromAmount(s.value));
        entry.pushKV("blocks_accepted", s.blocksAccepted);
        entry.pushKV("blocks_rejected", s.blocksRejected);
        if (!s.lastBlockHash.empty()) {
            entry.pushKV("last_block_hash", s.lastBlockHash);
            entry.pushKV("last_block_time", s.lastBlockTime);
        }
        arr.push_back(entry);
    }
    root.pushKV("delegations", arr);

    const fs::path target = fs::PathFromString(path);
    const fs::path tmp = fs::PathFromString(path + ".tmp");
    std::ofstream file{tmp, std::ios::trunc};
    if (!file) {
        LogPrintf("%s: Could not open -statsfile %s for writing\n", __func__, path);
        return;
    }
    file << root.write(2) << "\n";
    file.close();
    std::error_code ec;
    // The stream state is sticky, so this catches a failed write as well as
    // a failed close(), which flushes the rest: a short write (a full disk)
    // renamed into place would replace the last complete stats.
    if (file.fail()) {
        LogPrintf("%s: Could not write %s\n", __func__, fs::PathToString(tmp));
    } else {
        int attempts{0};
        while (attempts < STATS_RENAME_ATTEMPTS) {
            if (attempts > 0) UninterruptibleSleep(STATS_RENAME_RETRY_WAIT);
            ++attempts;
            fs::rename(tmp, target, ec);
            if (ec != std::errc::permission_denied && ec != std::errc::device_or_resource_busy) break;
            // MSVC also reports a directory in the way as permission denied,
            // which no amount of waiting clears.
            std::error_code dir_ec;
            if (fs::is_directory(target, dir_ec)) break;
        }
        if (!ec) return;
        LogPrintf("%s: Could not rename %s into place: %s (attempts: %d)\n", __func__, fs::PathToString(tmp), ec.message(), attempts);
    }
    // Don't leave the unused copy next to -statsfile; the next write
    // creates it afresh.
    fs::remove(tmp, ec);
    if (ec) LogPrintf("%s: Could not remove %s: %s\n", __func__, fs::PathToString(tmp), ec.message());
}

//! Wallet endpoint to route RPCs through: none in delegated mode, where no
//! wallet exists on this machine (node-level RPCs work on the base endpoint).
static std::optional<std::string> RpcWallet()
{
    if (fDelegated) return std::nullopt;
    return walletName;
}

//! Scan the chain's staked outputs for delegations addressed to our
//! delegation key, decrypt their openings and sanity-check each opening
//! against the on-chain commitment (so a bogus or mismatched blob cannot
//! make us burn slots on unprovable stakes). std::nullopt when the node
//! answers with an RPC error (e.g. still warming up), so the caller can keep
//! the delegations it already tracks instead of dropping them all.
std::optional<std::vector<DelegatedCommitment>> GetDelegatedCommitments(const std::unique_ptr<BaseRequestHandler>& rh)
{
    std::vector<DelegatedCommitment> ret;

    const UniValue& response = ConnectAndCallRPC(rh.get(), "liststakedcommitmentsdata", /* args=*/{});
    const UniValue& error = response.find_value("error");
    const UniValue& result = response.find_value("result");

    std::string strError;
    auto nRet = 0;

    if (!error.isNull()) {
        ParseError(error, strError, nRet);
        LogPrintf("%s: Could not load staked commitments data (%s); keeping the tracked delegations\n", __func__, strError);
        return std::nullopt;
    }

    range_proof::GeneratorsFactory<Blst> gf;
    range_proof::Generators<Blst> gen = gf.GetInstance(TokenId());

    for (const UniValue& elementobject : result.get_array().getValues()) {
        try {
            const UniValue& obj = elementobject.get_obj();
            const auto predicateVch = ParseHex(obj.find_value("predicate").get_str());
            if (predicateVch.empty()) continue;

            // The DataPredicate wrapper is <op><serialized vector>; reuse the
            // parser so framing changes cannot silently diverge.
            const auto predicateBytes = MakeByteSpan(predicateVch);
            const auto parsed = blsct::ParsePredicate(blsct::VectorPredicate(predicateBytes.begin(), predicateBytes.end()));
            if (!parsed.IsDataPredicate()) continue;

            const auto info = blsct::delegation::TryDecrypt(parsed.GetData(), delegationPrivKey);
            if (!info.has_value()) continue;

            BlstG1Point point;
            if (!point.SetVch(ParseHex(obj.find_value("commitment").get_str()))) continue;

            if (info->value < 0) continue;
            const BlstScalar value{info->value};
            const BlstScalar gamma = info->gamma;
            if (!((gen.G * value + gen.H * gamma) == point)) {
                LogPrintf("%s: Delegation for commitment %s has an opening that does not match; skipping.\n", __func__, obj.find_value("commitment").get_str());
                continue;
            }

            // height/confirmations were added to liststakedcommitmentsdata
            // later; tolerate their absence so the staker still works against
            // an older node.
            const UniValue& conf_val = obj.find_value("confirmations");
            const int confirmations = conf_val.isNum() ? conf_val.getInt<int>() : 0;
            const std::string outhash = obj.find_value("outhash").get_str();

            ret.push_back({StakedCommitment{point, value, gamma}, info->rewardAddress, outhash, confirmations});

            auto& stats = delegationStats[outhash];
            stats.commitment = obj.find_value("commitment").get_str();
            stats.rewardAddress = info->rewardAddress;
            stats.value = info->value;
        } catch (const std::exception& e) {
            LogPrintf("%s: Skipping malformed staked commitment entry: %s\n", __func__, e.what());
        }
    }

    // Oldest (most confirmed) first, ties by output hash, so the order Loop()
    // rotates through is stable across refreshes and new delegations join at
    // the end of it.
    std::sort(ret.begin(), ret.end(), [](const DelegatedCommitment& a, const DelegatedCommitment& b) {
        if (a.confirmations != b.confirmations) return a.confirmations > b.confirmations;
        return a.outhash < b.outhash;
    });

    return ret;
}

std::optional<CBlock> GetBlockProposal(const std::unique_ptr<BaseRequestHandler>& rh, const StakedCommitment& staked_commitment, const std::string& coinbaseDest)
{
    // Wrap the whole proposal flow so that any failure (malformed RPC reply,
    // G1 point deserialisation throwing, range-proof construction asserting
    // on a degenerate input, ...) is logged and treated as "no candidate
    // this slot" instead of terminating the staker. The 147190-testnet
    // crash:
    //   terminate called after throwing an instance of 'std::runtime_error'
    //     what():  index 4294967295 is out of range [0..18446744073709551615]
    // came from `Elements<T>::ConfirmIndexInsideRange` deep inside proof
    // construction with a degenerate input set; the staker's outer Loop()
    // had no catch and the whole process died, killing the entire
    // session's stake rate. Treat each slot as best-effort.
    try {
        CBlock proposal;

        // getblocktemplate refuses a signet node's template unless the
        // request says it understands the signet rule, and refuses any
        // template whose block must commit to the proof's phi unless it says
        // it understands phicommit (see pops_phi_commitment below). A rule the
        // node does not require is ignored.
        std::string template_request = "{\"rules\": [\"signet\", \"phicommit\"], \"coinbasedest\": \"" + coinbaseDest + "\"";
        if (fDelegated && operatorFeeBps > 0) {
            template_request += ", \"coinbasefeedest\": \"" + operatorAddress + "\", \"coinbasefeebps\": " + ToString(operatorFeeBps);
        }
        template_request += '}';

        auto reply = ConnectAndCallRPC(rh.get(), "getblocktemplate", /* args=*/{template_request}, RpcWallet());
        const UniValue& result = reply.find_value("result");
        const UniValue& error = reply.find_value("error");

        std::string strError;
        auto nRet = 0;

        if (!error.isNull()) {
            ParseError(error, strError, nRet);
            LogPrintf("%s: [%s] Could not get block template (%s)\n", __func__, walletName, strError);

            std::this_thread::sleep_for(std::chrono::milliseconds(10000));

            return std::nullopt;
        }

        const UniValue& staked_commitments_val = result.find_value("staked_commitments");
        if (!staked_commitments_val.isArray()) {
            LogPrintf("%s: [%s] getblocktemplate did not return a staked_commitments array; is fBLSCT enabled?\n", __func__, walletName);
            return std::nullopt;
        }
        auto staked_elements = UniValueArrayToStakedCommitments(staked_commitments_val.get_array());

        bool fFound = false;

        for (auto& sc : staked_elements)
            fFound |= sc == staked_commitment.point;

        if (!fFound)
            return std::nullopt;

        // The consensus-side verifier rejects fewer than
        // SET_MEM_PROOF_MIN_SET_SIZE commitments (an empty set has already
        // returned above). Bailing here keeps a degenerate `Points` away from
        // `blsct::ProofOfStake`, which refuses to prove over it, rather than
        // building a proof that cannot verify. This is retried every cycle, so
        // log only when the state changes.
        const bool too_few_commitments = staked_elements.size() < SET_MEM_PROOF_MIN_SET_SIZE;
        if (too_few_commitments != g_too_few_staked_commitments) {
            g_too_few_staked_commitments = too_few_commitments;
            if (too_few_commitments) {
                LogPrintf("%s: [%s] getblocktemplate returned fewer than %d staked commitments; cannot construct a PoS proof.\n", __func__, walletName, SET_MEM_PROOF_MIN_SET_SIZE);
            } else {
                LogPrintf("%s: [%s] getblocktemplate returned at least %d staked commitments again; can construct a PoS proof.\n", __func__, walletName, SET_MEM_PROOF_MIN_SET_SIZE);
            }
        }
        if (too_few_commitments) return std::nullopt;

        auto eta_fiat_shamir = ParseHex(result.find_value("eta_fiat_shamir").get_str());
        auto eta_phi = ParseHex(result.find_value("eta_phi").get_str());

        BlstScalar m = staked_commitment.value;
        BlstScalar f = staked_commitment.gamma;

        uint32_t prev_time = result.find_value("prev_time").get_real();
        uint64_t modifier = result.find_value("modifier").get_uint64();
        uint64_t next_target = stoi(result.find_value("bits").get_str(), nullptr, 16);
        currentDifficulty.SetCompact(next_target);

        // Source the kernel-hash inputs that depend on consensus state from
        // the node, NOT from local guesses about the chain type. Previously
        // the staker hard-coded `hardened = (chain_type != TESTNET)` and
        // ignored accumulated chain work entirely, so any change in either
        // input on the node side (e.g. testnet flipping `fPoPSHardened` to
        // true) caused every produced block to be rejected with
        // `bad-blsct-pos-proof`. `prev_chainwork` and `pops_hardened` were
        // added to `getblocktemplate` for exactly this purpose.
        const UniValue& prev_chainwork_val = result.find_value("prev_chainwork");
        const UniValue& pops_hardened_val = result.find_value("pops_hardened");
        const UniValue& pops_bind_phi_val = result.find_value("pops_bind_phi");
        const UniValue& pops_transcript_v2_val = result.find_value("pops_transcript_v2");
        if (!prev_chainwork_val.isStr() || !pops_hardened_val.isBool() || !pops_bind_phi_val.isBool() || !pops_transcript_v2_val.isBool()) {
            LogPrintf("%s: [%s] getblocktemplate is missing prev_chainwork / pops_hardened / pops_bind_phi / pops_transcript_v2. Upgrade naviod to a version that exposes them; otherwise produced blocks will be rejected.\n", __func__, walletName);
            return std::nullopt;
        }
        const arith_uint256 prev_chainwork = UintToArith256(uint256S(prev_chainwork_val.get_str()));
        const bool hardened = pops_hardened_val.get_bool();
        const bool bind_phi = pops_bind_phi_val.get_bool();
        const bool transcript_v2 = pops_transcript_v2_val.get_bool();

        // The transcript-v2 gate (nBLSCTProofV2Height) is deployed at or after
        // the V2-kernel gate (nPoPSKernelV2Height), so transcript_v2 => bind_phi.
        // If the node ever reports the opposite, the two gates are misconfigured
        // relative to each other; refuse to stake rather than build a proof that
        // would be rejected, since the non-bind_phi kernel path has no v2 wiring.
        if (transcript_v2 && !bind_phi) {
            LogPrintf("%s: [%s] node reports pops_transcript_v2 without pops_bind_phi; gate misconfiguration (nBLSCTProofV2Height < nPoPSKernelV2Height). Refusing to stake.\n", __func__, walletName);
            return std::nullopt;
        }

        proposal.nVersion = result.find_value("version").get_real();
        // Stamp the BLSCT proof-v2 flag to match the transcript the PoS proof
        // and reward output below are built under, so the block passes the
        // consensus flag-enforcement check at/above the activation height.
        if (transcript_v2)
            proposal.nVersion |= CBlockHeader::VERSION_BIT_BLSCT_PROOF_V2;
        proposal.nTime = result.find_value("curtime").get_real();
        proposal.nBits = next_target;
        proposal.hashPrevBlock = uint256S(result.find_value("previousblockhash").get_str());
        proposal.vtx = UniValueArrayToTransactions(result.find_value("transactions").get_array());

        // From nPoSPhiCommitmentHeight the coinbase must commit to the phi of
        // the proof built below. phi depends only on the commitment opening
        // (m, f) and eta_phi, which (V2) comes from the previous block alone,
        // so it is known before the proof; the proof's Fiat-Shamir randomness
        // covers the transactions, so recompute it over the changed coinbase.
        // A node that predates the rule does not report it and does not
        // enforce it.
        const UniValue& pops_phi_commitment_val = result.find_value("pops_phi_commitment");
        const bool phi_commitment = pops_phi_commitment_val.isBool() && pops_phi_commitment_val.get_bool();
        std::optional<BlstG1Point> committed_phi;
        if (phi_commitment) {
            if (!bind_phi) {
                LogPrintf("%s: [%s] node reports pops_phi_commitment without pops_bind_phi; gate misconfiguration. Refusing to stake.\n", __func__, walletName);
                return std::nullopt;
            }
            if (proposal.vtx.empty() || !proposal.vtx[0]->IsCoinBase()) {
                LogPrintf("%s: [%s] getblocktemplate returned no coinbase; cannot commit to phi. Not staking.\n", __func__, walletName);
                return std::nullopt;
            }
            if (std::any_of(proposal.vtx[0]->vout.begin(), proposal.vtx[0]->vout.end(),
                            [](const CTxOut& out) { return blsct::IsPosPhiCommitmentScript(out.scriptPubKey); })) {
                LogPrintf("%s: [%s] getblocktemplate coinbase already carries a phi commitment. Not staking.\n", __func__, walletName);
                return std::nullopt;
            }
            committed_phi = blsct::ProofOfStake::CalculatePhi(m, f, eta_phi);
            CMutableTransaction coinbase{*proposal.vtx[0]};
            blsct::AddPosPhiCommitment(coinbase, *committed_phi);
            proposal.vtx[0] = MakeTransactionRef(std::move(coinbase));
            eta_fiat_shamir = blsct::CalculateSetMemProofRandomnessV2(proposal.hashPrevBlock, modifier, proposal.vtx);
        }

        const UniValue& signet_challenge = result.find_value("signet_challenge");
        if (signet_challenge.isNull()) {
            proposal.hashMerkleRoot = BlockMerkleRoot(proposal);
        } else {
            // A signet block must also carry a signature satisfying the
            // challenge. It commits to nVersion, nTime and the transactions,
            // all final by now, but not to the proof of stake. The proof
            // commits to the transactions instead (eta_fiat_shamir), so sign
            // first, then build the proof over the signed coinbase.
            if (!signetBlockKeys) {
                LogPrintf("%s: [%s] the node is on signet, which only accepts signed blocks; set -signetblockkey. Not staking.\n", __func__, walletName);
                return std::nullopt;
            }
            if (!bind_phi) {
                LogPrintf("%s: [%s] signet staking needs the V2 kernel (pops_bind_phi). Not staking.\n", __func__, walletName);
                return std::nullopt;
            }
            const std::vector<uint8_t> challenge{ParseHex(signet_challenge.get_str())};
            std::string error;
            if (!SignSignetBlock(proposal, CScript(challenge.begin(), challenge.end()), *signetBlockKeys, error)) {
                LogPrintf("%s: [%s] cannot sign the signet block: %s. Not staking.\n", __func__, walletName, error);
                return std::nullopt;
            }
            eta_fiat_shamir = blsct::CalculateSetMemProofRandomnessV2(proposal.hashPrevBlock, modifier, proposal.vtx);
        }

        if (bind_phi) {
            // V2: the V2 ctor builds the set-membership proof first, then the
            // phi-bound kernel hash, then the range proof.
            proposal.posProof = blsct::ProofOfStake(staked_elements, eta_fiat_shamir, eta_phi, m, f, prev_time, modifier, prev_chainwork, proposal.nTime, next_target, hardened, /*bind_phi=*/true, transcript_v2);
        } else {
            proposal.posProof = blsct::ProofOfStake(staked_elements, eta_fiat_shamir, eta_phi, m, f, prev_time, modifier, prev_chainwork, proposal.nTime, next_target, hardened);
        }
        // Re-verify locally using the SAME kernel consensus will compute. For
        // V2, bind the just-built proof's phi (NOT a re-derived phi: that would
        // use a different generator factory and diverge from setMemProof.phi).
        uint256 kernel_hash;
        if (bind_phi) {
            kernel_hash = blsct::CalculateKernelHashWithChainWork(prev_time, modifier, prev_chainwork, proposal.nTime, proposal.posProof.setMemProof.phi, hardened);
        } else {
            kernel_hash = blsct::CalculateKernelHashWithChainWork(prev_time, modifier, prev_chainwork, proposal.nTime, hardened);
        }
        if (committed_phi && !(proposal.posProof.setMemProof.phi == *committed_phi)) {
            LogPrintf("%s: [%s] proof phi does not match the coinbase commitment. Not staking.\n", __func__, walletName);
            return std::nullopt;
        }
        auto valid = blsct::ProofOfStake(proposal.posProof).Verify(staked_elements, eta_fiat_shamir, eta_phi, kernel_hash, next_target, /*stats=*/nullptr, transcript_v2);

        if (valid == blsct::ProofOfStake::VALID) return proposal;

        return std::nullopt;
    } catch (const CConnectionFailed&) {
        // The node is unreachable rather than this slot being bad: Loop()
        // backs off before it tries again.
        throw;
    } catch (const std::exception& e) {
        // Surface the exception type+message so the next bug-report does
        // not require gdb. Any throw from RPC parsing / point deserialisation
        // / proof construction lands here. Skip this slot, sleep briefly so
        // we do not hot-loop on a sticky failure (e.g. node restarting),
        // then let Loop() try the next iteration.
        LogPrintf("%s: [%s] Exception while building block proposal: %s. Skipping this slot.\n", __func__, walletName, e.what());
        std::this_thread::sleep_for(std::chrono::milliseconds(2000));
        return std::nullopt;
    } catch (...) {
        LogPrintf("%s: [%s] Unknown exception while building block proposal. Skipping this slot.\n", __func__, walletName);
        std::this_thread::sleep_for(std::chrono::milliseconds(2000));
        return std::nullopt;
    }
}


//! Try the candidates in turn, starting at index `first` and wrapping
//! around, until try_one accepts one; return its index. Loop() starts the
//! next cycle after the candidate that produced the last block, so every
//! commitment that can stake gets its turn instead of the first one in the
//! list producing every block.
template <typename T, typename F>
static std::optional<size_t> TryInTurn(const std::vector<T>& candidates, size_t first, F try_one)
{
    for (size_t k = 0; k < candidates.size(); ++k) {
        const size_t i = (first + k) % candidates.size();
        if (try_one(candidates[i])) return i;
    }
    return std::nullopt;
}

//! Format a duration in compact h/m/s.
static std::string FmtUptime(std::chrono::seconds s)
{
    auto total = s.count();
    long h = total / 3600, m = (total % 3600) / 60, sec = total % 60;
    if (h > 0) return strprintf("%dh %dm %ds", h, m, sec);
    if (m > 0) return strprintf("%dm %ds", m, sec);
    return strprintf("%ds", sec);
}

void Loop()
{
    std::unique_ptr<BaseRequestHandler> rh;
    rh.reset(new DefaultRequestHandler());
    tui::Dashboard dash(strprintf("navio-staker  [%s]", walletName.empty() ? "default wallet" : walletName));
    tui::RawMode raw;

    const auto start = SteadyClock::now();
    auto last_block = SteadyClock::now();
    double found = 0;
    uint64_t cycles = 0, rpc_errors = 0;
    CAmount last_balance = 0;
    std::string last_event = "starting up";

    // Optional: periodically merge the wallet's small outputs (staking rewards
    // accumulate one small output per block) so they stay spendable in a single
    // transaction. Disabled by default; not applicable in delegated mode.
    const bool auto_consolidate = !fDelegated && gArgs.GetBoolArg("-autoconsolidate", false);
    const int64_t consolidate_interval = gArgs.GetIntArg("-autoconsolidateinterval", 3600);
    auto last_consolidate{SteadyClock::now()};

    // Delegated mode: the set of delegations addressed to us, refreshed from
    // the chain on an interval (and immediately on the first cycle).
    std::vector<DelegatedCommitment> delegations;
    const int64_t delegation_refresh_interval = std::clamp<int64_t>(gArgs.GetIntArg("-delegationrefresh", 300), 1, MAX_DELEGATION_REFRESH.count());
    auto last_delegation_refresh{SteadyClock::now() - std::chrono::seconds(delegation_refresh_interval)};

    // Wallet mode: reward address of each of the wallet's own delegated
    // stakes, and the staked-commitment set it was fetched for. listdelegations
    // is expensive on the node, so it is only called again when that set
    // changes: a new delegation always shows up as a new staked commitment,
    // and a revoked or spent one disappears from it. Unset until the first
    // successful fetch, so a (re)started staker fetches on its first cycle.
    std::map<std::string, std::string> own_delegation_rewards;
    std::optional<std::set<std::string>> own_delegation_rewards_for;
    // Backoff for a failing lookup: consecutive failures, the earliest time
    // the next attempt may run, how long the next failure will wait, and the
    // staked-commitment set of the last failed attempt.
    const auto own_delegation_retry_max{std::chrono::seconds{delegation_refresh_interval}};
    const auto own_delegation_retry_first{std::min(OWN_DELEGATION_RETRY_INITIAL, own_delegation_retry_max)};
    int own_delegation_failures{0};
    SteadyClock::time_point own_delegation_retry_at{};
    std::chrono::seconds own_delegation_retry_wait{own_delegation_retry_first};
    std::optional<std::set<std::string>> own_delegation_failed_for;

    // Index of the staked commitment (or delegation) to try first next cycle:
    // the one after the commitment that produced the last proposal.
    size_t next_first{0};

    // Backoff while the node cannot be reached: consecutive cycles that failed
    // to connect, the earliest time the next cycle may run, and how long the
    // next failure will wait.
    int reconnect_failures{0};
    SteadyClock::time_point reconnect_at{};
    std::chrono::seconds reconnect_wait{RECONNECT_WAIT_INITIAL};

    dash.Log(strprintf("staking started (wallet=%s)%s%s", walletName, auto_consolidate ? " (auto-consolidate enabled)" : "", fDelegated ? " (delegated mode)" : ""));

    while (dash.State() != tui::RunState::Quitting) {
        // Drain keypresses (q/p/r) before each cycle.
        for (char k = raw.PollKey(); k != 0; k = raw.PollKey()) {
            if (k == 'q') dash.SetState(tui::RunState::Quitting);
            else if (k == 'p') { dash.SetState(tui::RunState::Paused); dash.Log("paused by operator"); }
            else if (k == 'r') { dash.SetState(tui::RunState::Running); dash.Log("resumed by operator"); }
        }
        if (dash.State() == tui::RunState::Quitting) break;

        const bool paused = dash.State() == tui::RunState::Paused;
        // While backing off, skip the cycle's RPC work but keep the dashboard
        // and the key polling going.
        const bool reconnecting = reconnect_failures > 0 && SteadyClock::now() < reconnect_at;
        if (!paused && !reconnecting) {
            ++cycles;
            bool connection_failed{false};
            // Best-effort cycle: a transient RPC/crypto hiccup must not kill the
            // session. Errors are surfaced on the dashboard, not fatal.
            try {
                CBlock proposal;
                CAmount nTotalMoney = 0;
                bool got = false;
                // Which delegation produced the accepted proposal (delegated mode
                // only); points into `delegations`, which is stable for the rest
                // of this loop iteration.
                const DelegatedCommitment* producing = nullptr;
                // Wallet mode only: the commitment the proposal was staked
                // with and where it pays the reward.
                std::string staked_with, reward_dest;

                if (fDelegated) {
                    if (Ticks<std::chrono::seconds>(SteadyClock::now() - last_delegation_refresh) >= delegation_refresh_interval) {
                        // Advanced even when the scan fails, so a persistent
                        // RPC error is retried on the refresh interval rather
                        // than every cycle.
                        last_delegation_refresh = SteadyClock::now();
                        // On an RPC error keep tracking the previous set:
                        // taking the error as an empty set would stop staking
                        // every delegation and prune their stats.
                        if (auto fresh = GetDelegatedCommitments(rh)) {
                            delegations = std::move(*fresh);
                            dash.Log(strprintf("tracking %d delegated commitment(s)", (int)delegations.size()));
                            // Also emit to the log/console (-printtoconsole): operators
                            // and the functional test scrape this exact line from stdout.
                            LogPrintf("%s: Tracking %d delegated commitment(s).\n", __func__, (int)delegations.size());
                            // Drop stats entries whose delegation is gone from the
                            // chain and that never produced a block: compounding
                            // owners re-create their delegated output on every run,
                            // so without pruning the map (and the stats file) grows
                            // by one dead entry per compounding round.
                            std::set<std::string> tracked;
                            for (const auto& d : delegations)
                                tracked.insert(d.outhash);
                            std::erase_if(delegationStats, [&](const auto& item) {
                                return !tracked.contains(item.first) && item.second.blocksAccepted == 0 && item.second.blocksRejected == 0;
                            });
                            WriteDelegationStats();
                        }
                    }

                    for (const auto& it : delegations)
                        nTotalMoney += it.staked.value.GetUint64();

                    const auto produced = TryInTurn(delegations, next_first, [&](const DelegatedCommitment& it) {
                        auto candidate = GetBlockProposal(rh, it.staked, it.rewardAddress);
                        if (!candidate) return false;
                        proposal = std::move(*candidate);
                        producing = &it;
                        return true;
                    });
                    got = produced.has_value();
                    if (got) next_first = *produced + 1;
                } else {
                    auto staked_commitments = GetStakedCommitments(rh);

                    std::set<std::string> commitment_set;
                    for (const auto& it : staked_commitments)
                        commitment_set.insert(HexStr(it.point.GetVch()));
                    if (commitment_set.empty()) {
                        // Nothing to stake, so nothing to look up.
                        own_delegation_rewards.clear();
                        own_delegation_rewards_for = std::move(commitment_set);
                    } else if (own_delegation_rewards_for != commitment_set &&
                               (SteadyClock::now() >= own_delegation_retry_at || own_delegation_failed_for != commitment_set)) {
                        // On an RPC error keep the previous map: it may lack
                        // delegations added since it was fetched, and may
                        // still hold commitments no longer staked, which are
                        // harmless as nothing looks them up. Then back off:
                        // the first failure is logged and retried after
                        // OWN_DELEGATION_RETRY_INITIAL (or -delegationrefresh
                        // if shorter), and each further consecutive failure,
                        // unlogged, doubles the wait up to
                        // -delegationrefresh. A staked set that differs from
                        // the one of the last failed attempt (a stake added
                        // or removed meanwhile) is tried on the cycle that
                        // sees it, without waiting; that attempt counts as a
                        // failure like any other, so an unchanging set is
                        // still tried at most once per wait. The first
                        // success logs the recovery and resets the backoff.
                        auto fresh = GetOwnDelegationRewardAddresses(rh);
                        if (!fresh) {
                            if (own_delegation_failures == 0) {
                                LogPrintf("%s: [%s] Could not list delegations (%s); delegated stakes not yet mapped pay -coinbasedest. Retrying with backoff; further failures are not logged\n",
                                          __func__, walletName, util::ErrorString(fresh).original);
                            }
                            ++own_delegation_failures;
                            own_delegation_failed_for = commitment_set;
                            own_delegation_retry_at = SteadyClock::now() + own_delegation_retry_wait;
                            own_delegation_retry_wait = std::min(own_delegation_retry_wait * 2, own_delegation_retry_max);
                        } else {
                            if (own_delegation_failures > 0) {
                                LogPrintf("%s: [%s] Listed delegations again after %d failed attempt(s)\n", __func__, walletName, own_delegation_failures);
                                own_delegation_failures = 0;
                                own_delegation_retry_wait = own_delegation_retry_first;
                                own_delegation_failed_for.reset();
                            }
                            own_delegation_rewards = std::move(*fresh);
                            // Operators and the functional test scrape this line.
                            LogPrintf("%s: [%s] Refreshed own delegations: %d of %d staked commitment(s) delegated.\n", __func__, walletName,
                                      (int)std::count_if(commitment_set.begin(), commitment_set.end(), [&](const auto& c) { return own_delegation_rewards.contains(c); }),
                                      (int)commitment_set.size());
                            own_delegation_rewards_for = std::move(commitment_set);
                        }
                    }

                    for (const auto& it : staked_commitments)
                        nTotalMoney += it.value.GetUint64();

                    const auto produced = TryInTurn(staked_commitments, next_first, [&](const StakedCommitment& it) {
                        const auto delegated = own_delegation_rewards.find(HexStr(it.point.GetVch()));
                        const std::string& dest = delegated != own_delegation_rewards.end() ? delegated->second : coinbase_dest;
                        auto candidate = GetBlockProposal(rh, it, dest);
                        if (!candidate) return false;
                        proposal = std::move(*candidate);
                        staked_with = HexStr(it.point.GetVch());
                        reward_dest = dest;
                        return true;
                    });
                    got = produced.has_value();
                    if (got) next_first = *produced + 1;
                }
                last_balance = nTotalMoney;

                if (got) {
                    const UniValue& reply_submit = ConnectAndCallRPC(rh.get(), "submitblock", /* args=*/{EncodeHexBlock(proposal)}, RpcWallet());

                    const UniValue& result_submit = reply_submit.find_value("result");
                    const UniValue& error_submit = reply_submit.find_value("error");

                    if (error_submit.isNull()) {
                        const bool accepted = result_submit.isNull();
                        if (accepted) { ++found; last_block = SteadyClock::now(); }
                        last_event = strprintf("%s block %s", accepted ? "ACCEPTED" : "REJECTED",
                                               proposal.GetHash().ToString().substr(0, 16));
                        dash.Log(last_event);
                        LogPrintf("%s: [%s] Found block %s (%s%s). Current difficulty: %s\n", __func__, walletName, proposal.GetHash().ToString(), accepted ? "ACCEPTED" : "REJECTED: ", accepted ? "" : reply_submit.write(0, 0), currentDifficulty.ToString());
                        if (!staked_with.empty()) {
                            LogPrintf("%s: [%s] Block %s staked with commitment %s, reward to %s\n", __func__, walletName, proposal.GetHash().ToString(), staked_with, reward_dest);
                        }

                        if (producing != nullptr) {
                            auto& stats = delegationStats[producing->outhash];
                            if (accepted) {
                                stats.blocksAccepted++;
                                stats.lastBlockHash = proposal.GetHash().ToString();
                                stats.lastBlockTime = GetTime();
                            } else {
                                stats.blocksRejected++;
                            }
                            dash.Log(strprintf("delegation %s (reward %s): %d accepted, %d rejected this session", producing->outhash.substr(0, 16), producing->rewardAddress, (int)stats.blocksAccepted, (int)stats.blocksRejected));
                            WriteDelegationStats();
                        }
                    } else {
                        ++rpc_errors;
                        last_event = "submitblock error: " + error_submit.write();
                        dash.Log(last_event);
                    }
                }

                if (auto_consolidate && Ticks<std::chrono::seconds>(SteadyClock::now() - last_consolidate) >= consolidate_interval) {
                    last_consolidate = SteadyClock::now();
                    const UniValue& reply = ConnectAndCallRPC(rh.get(), "consolidate", /*args=*/{}, walletName);
                    const UniValue& error = reply.find_value("error");
                    if (error.isNull()) {
                        const UniValue& result = reply.find_value("result");
                        if (result.isArray() && !result.empty())
                            dash.Log(strprintf("auto-consolidation created %d transaction(s)", (int)result.size()));
                    } else {
                        std::string strErr;
                        int nErr = 0;
                        ParseError(error, strErr, nErr);
                        ++rpc_errors;
                        last_event = "auto-consolidation failed: " + strErr;
                        dash.Log(last_event);
                    }
                }
            } catch (const CConnectionFailed& e) {
                // The node is down or unreachable. Retrying every cycle would
                // log the same error every cycle for as long as it stays
                // down, so log the first failure only and back off. Every
                // failed attempt still counts as an RPC error on the dashboard.
                connection_failed = true;
                ++rpc_errors;
                if (reconnect_failures == 0) {
                    // The message can carry a multi-line hint; keep its first line.
                    std::string what{e.what()};
                    what = what.substr(0, what.find('\n'));
                    last_event = strprintf("lost connection to the node (%s); retrying with backoff", what);
                    dash.Log(last_event);
                    LogPrintf("%s: [%s] Lost connection to the node (%s). Retrying with backoff; further failures are not logged\n", __func__, walletName, what);
                }
                ++reconnect_failures;
                reconnect_at = SteadyClock::now() + reconnect_wait;
                reconnect_wait = std::min(reconnect_wait * 2, MAX_RECONNECT_WAIT);
                // Delegated mode: rescan on the first cycle back. Delegations
                // may have changed meanwhile, and with none tracked that
                // rescan is the cycle's only call to the node, so without it
                // the cycle would count as reconnected without reaching it.
                last_delegation_refresh = SteadyClock::now() - std::chrono::seconds(delegation_refresh_interval);
            } catch (const std::exception& e) {
                ++rpc_errors;
                last_event = std::string("error: ") + e.what();
                dash.Log(last_event);
            } catch (...) {
                ++rpc_errors;
                last_event = "unknown error";
                dash.Log(last_event);
            }

            if (!connection_failed && reconnect_failures > 0) {
                last_event = strprintf("reconnected to the node after %d failed attempt(s)", reconnect_failures);
                dash.Log(last_event);
                LogPrintf("%s: [%s] Reconnected to the node after %d failed attempt(s)\n", __func__, walletName, reconnect_failures);
                reconnect_failures = 0;
                reconnect_wait = RECONNECT_WAIT_INITIAL;
            }
        }

        // Refresh stats.
        const auto uptime = std::chrono::duration_cast<std::chrono::seconds>(SteadyClock::now() - start);
        const double hours = std::max(1e-9, Ticks<std::chrono::duration<double>>(SteadyClock::now() - start) / 3600.0);
        dash.SetStat("State", paused ? "paused" : reconnect_failures > 0 ? "waiting for node" : (fDelegated ? "staking (delegated)" : "staking"));
        dash.SetStat("Uptime", FmtUptime(uptime));
        dash.SetStat("Blocks found", strprintf("%.0f", found));
        dash.SetStat("Rate", strprintf("%.4f blocks/hour", found / hours));
        dash.SetStat("Staking balance", FormatMoney(last_balance));
        dash.SetStat("Difficulty", currentDifficulty.ToString());
        dash.SetStat("Last block", FmtUptime(std::chrono::duration_cast<std::chrono::seconds>(SteadyClock::now() - last_block)) + " ago");
        dash.SetStat("Cycles", strprintf("%d", cycles));
        dash.SetStat("RPC errors", strprintf("%d", rpc_errors));
        dash.SetStat("Last event", last_event);
        dash.Render();

        std::this_thread::sleep_for(std::chrono::milliseconds(1000));
    }

    dash.Log("shutting down");
    dash.Render();
    LogPrintf("%s: [%s] staker stopped by operator\n", __func__, walletName);
}

MAIN_FUNCTION
{
#ifdef WIN32
    common::WinCmdLineArgs winArgs;
    std::tie(argc, argv) = winArgs.get();
#endif
    volatile BlstInit for_side_effect_only;

    SetupEnvironment();
    if (!SetupNetworking()) {
        tfm::format(std::cerr, "Error: Initializing networking failed\n");
        return EXIT_FAILURE;
    }
    event_set_log_callback(&libevent_log_cb);

    try {
        int ret = AppInitRPC(argc, argv);
        if (ret != CONTINUE_EXECUTION)
            return ret;
    } catch (const std::exception& e) {
        PrintExceptionContinue(&e, "AppInitRPC()");
        return EXIT_FAILURE;
    } catch (...) {
        PrintExceptionContinue(nullptr, "AppInitRPC()");
        return EXIT_FAILURE;
    }

    if (gArgs.GetBoolArg("-gendelegationkey", false)) {
        const BlstScalar priv = BlstScalar::Rand(/*exclude_zero=*/true);
        const BlstG1Point pub = BlstG1Point::GetBasePoint() * priv;
        tfm::format(std::cout, "delegation private key: %s\n", HexStr(priv.GetVch()));
        tfm::format(std::cout, "delegation public key:  %s\n", HexStr(pub.GetVch()));
        tfm::format(std::cout, "Keep the private key secret (pass it to navio-staker with -delegated -delegationkey=<hex>).\nPublish the public key so wallet owners can delegate to you with the delegatestake RPC.\n");
        return EXIT_SUCCESS;
    }

    // -signetblockkey is a secp256k1 key: parsing it and signing signet blocks
    // need the secp256k1 context.
    ECC_Start();
    const struct EccStop {
        ~EccStop() { ECC_Stop(); }
    } ecc_stop;

    // Setup() reports every argument error by throwing, so it needs a handler
    // here: an exception escaping main aborts the process, and only libstdc++
    // prints what() on the way out. The MSVC runtime prints nothing, which
    // turns a misspelled option into a bare crash on Windows.
    try {
        Setup();
        if (!TestSetup())
            return EXIT_FAILURE;

        Loop();
    } catch (const std::exception& e) {
        tfm::format(std::cerr, "Error: %s\n", e.what());
        return EXIT_FAILURE;
    } catch (...) {
        PrintExceptionContinue(nullptr, "navio-staker");
        return EXIT_FAILURE;
    }

    return EXIT_SUCCESS;
}
