// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#if defined(HAVE_CONFIG_H)
#include <config/bitcoin-config.h>
#endif

#include <init.h>

#include <kernel/checks.h>
#include <kernel/mempool_persist.h>
#include <kernel/validation_cache_sizes.h>

#include <addrman.h>
#include <banman.h>
#include <blockfilter.h>
#include <chain.h>
#include <chainparams.h>
#include <chainparamsbase.h>
#include <clientversion.h>
#include <common/args.h>
#include <common/system.h>
#include <consensus/amount.h>
#include <consensus/validation.h>
#include <deploymentstatus.h>
#include <hash.h>
#include <httprpc.h>
#include <httpserver.h>
#include <index/blockfilterindex.h>
#include <index/coinstatsindex.h>
#include <index/outindex.h>
#include <index/txindex.h>
#include <init/common.h>
#include <interfaces/chain.h>
#include <interfaces/init.h>
#include <logging.h>
#include <mapport.h>
#include <net.h>
#include <net_permissions.h>
#include <net_processing.h>
#include <netbase.h>
#include <netgroup.h>
#include <node/blockmanager_args.h>
#include <node/blockstorage.h>
#include <node/caches.h>
#include <node/chainstate.h>
#include <node/chainstatemanager_args.h>
#include <node/context.h>
#include <aggregation/pool.h>
#include <aggregation/pull.h>
#include <aggregation/session.h>
#include <blsct/building_block/fixed_base_window.h>
#include <blsct/range_proof/bulletproofs_plus/fixed_base_cache.h>
#include <netmessagemaker.h>
#include <p2pmsg/archive.h>
#include <p2pmsg/transport.h>
#include <p2pmsg/user_data.h>
#include <p2pmsg/user_inbox.h>
#include <p2pmsg/worker_pool.h>
#include <rfq/intent_store.h>
#include <rfq/matcher.h>
#include <rfq/order_cache.h>
#include <rfq/quote.h>
#include <node/interface_ui.h>
#include <node/kernel_notifications.h>
#include <node/mempool_args.h>
#include <node/mempool_persist_args.h>
#include <node/miner.h>
#include <node/peerman_args.h>
#include <node/validation_cache_args.h>
#include <policy/feerate.h>
#include <policy/fees.h>
#include <policy/fees_args.h>
#include <policy/policy.h>
#include <policy/settings.h>
#include <protocol.h>
#include <rpc/blockchain.h>
#include <rpc/register.h>
#include <rpc/server.h>
#include <rpc/util.h>
#include <scheduler.h>
#include <script/sigcache.h>
#include <sync.h>
#include <timedata.h>
#include <torcontrol.h>
#include <txdb.h>
#include <txmempool.h>
#include <util/asmap.h>
#include <util/chaintype.h>
#include <util/check.h>
#include <util/fs.h>
#include <util/fs_helpers.h>
#include <util/moneystr.h>
#include <util/result.h>
#include <util/strencodings.h>
#include <util/string.h>
#include <util/syserror.h>
#include <util/thread.h>
#include <util/threadnames.h>
#include <util/time.h>
#include <util/translation.h>
#include <validation.h>
#include <validationinterface.h>
#include <walletinitinterface.h>

#include <algorithm>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <fstream>
#include <functional>
#include <set>
#include <string>
#include <thread>
#include <vector>

#ifndef WIN32
#include <cerrno>
#include <csignal>
#include <sys/stat.h>
#endif

#include <btcsignals.h>

#if ENABLE_ZMQ
#include <zmq/zmqabstractnotifier.h>
#include <zmq/zmqnotificationinterface.h>
#include <zmq/zmqrpc.h>
#endif

using kernel::DumpMempool;
using kernel::LoadMempool;
using kernel::ValidationCacheSizes;

using node::ApplyArgsManOptions;
using node::BlockManager;
using node::CacheSizes;
using node::CalculateCacheSizes;
using node::DEFAULT_PERSIST_MEMPOOL;
using node::DEFAULT_PRINTPRIORITY;
using node::DEFAULT_STOPATHEIGHT;
using node::fReindex;
using node::KernelNotifications;
using node::LoadChainstate;
using node::MempoolPath;
using node::NodeContext;
using node::ShouldPersistMempool;
using node::ImportBlocks;
using node::VerifyLoadedChainstate;

static constexpr bool DEFAULT_PROXYRANDOMIZE{true};
static constexpr bool DEFAULT_REST_ENABLE{false};
static constexpr bool DEFAULT_I2P_ACCEPT_INCOMING{true};
static constexpr bool DEFAULT_STOPAFTERBLOCKIMPORT{false};

#ifdef WIN32
// Win32 LevelDB doesn't use filedescriptors, and the ones used for
// accessing block files don't count towards the fd_set size limit
// anyway.
#define MIN_CORE_FILEDESCRIPTORS 0
#else
#define MIN_CORE_FILEDESCRIPTORS 150
#endif

static const char* DEFAULT_ASMAP_FILENAME="ip_asn.map";

/**
 * The PID file facilities.
 */
static const char* BITCOIN_PID_FILENAME = "naviod.pid";
/**
 * True if this process has created a PID file.
 * Used to determine whether we should remove the PID file on shutdown.
 */
static bool g_generated_pid{false};

static fs::path GetPidFile(const ArgsManager& args)
{
    return AbsPathForConfigVal(args, args.GetPathArg("-pid", BITCOIN_PID_FILENAME));
}

[[nodiscard]] static bool CreatePidFile(const ArgsManager& args)
{
    std::ofstream file{GetPidFile(args)};
    if (file) {
#ifdef WIN32
        tfm::format(file, "%d\n", GetCurrentProcessId());
#else
        tfm::format(file, "%d\n", getpid());
#endif
        g_generated_pid = true;
        return true;
    } else {
        return InitError(strprintf(_("Unable to create the PID file '%s': %s"), fs::PathToString(GetPidFile(args)), SysErrorString(errno)));
    }
}

static void RemovePidFile(const ArgsManager& args)
{
    if (!g_generated_pid) return;
    const auto pid_path{GetPidFile(args)};
    if (std::error_code error; !fs::remove(pid_path, error)) {
        std::string msg{error ? error.message() : "File does not exist"};
        LogPrintf("Unable to remove PID file (%s): %s\n", fs::PathToString(pid_path), msg);
    }
}

static std::optional<util::SignalInterrupt> g_shutdown;

void InitContext(NodeContext& node)
{
    assert(!g_shutdown);
    g_shutdown.emplace();

    node.args = &gArgs;
    node.shutdown = &*g_shutdown;
}

//////////////////////////////////////////////////////////////////////////////
//
// Shutdown
//

//
// Thread management and startup/shutdown:
//
// The network-processing threads are all part of a thread group
// created by AppInit() or the Qt main() function.
//
// A clean exit happens when the SignalInterrupt object is triggered, which
// makes the main thread's SignalInterrupt::wait() call return, and join all
// other ongoing threads in the thread group to the main thread.
// Shutdown() is then called to clean up database connections, and stop other
// threads that should only be stopped after the main network-processing
// threads have exited.
//
// Shutdown for Qt is very similar, only it uses a QTimer to detect
// ShutdownRequested() getting set, and then does the normal Qt
// shutdown thing.
//

bool ShutdownRequested(node::NodeContext& node)
{
    return bool{*Assert(node.shutdown)};
}

#if HAVE_SYSTEM
static void ShutdownNotify(const ArgsManager& args)
{
    std::vector<std::thread> threads;
    for (const auto& cmd : args.GetArgs("-shutdownnotify")) {
        threads.emplace_back(runCommand, cmd);
    }
    for (auto& t : threads) {
        t.join();
    }
}
#endif

void Interrupt(NodeContext& node)
{
#if HAVE_SYSTEM
    ShutdownNotify(*node.args);
#endif
    InterruptHTTPServer();
    InterruptHTTPRPC();
    InterruptRPC();
    InterruptREST();
    if (node.tor_controller) {
        node.tor_controller->Interrupt();
    }
    InterruptMapPort();
    if (node.connman)
        node.connman->Interrupt();
    if (g_txindex) {
        g_txindex->Interrupt();
    }
    ForEachBlockFilterIndex([](BlockFilterIndex& index) { index.Interrupt(); });
    if (g_coin_stats_index) {
        g_coin_stats_index->Interrupt();
    }
}

void Shutdown(NodeContext& node)
{
    static Mutex g_shutdown_mutex;
    TRY_LOCK(g_shutdown_mutex, lock_shutdown);
    if (!lock_shutdown) return;
    LogPrintf("%s: In progress...\n", __func__);
    Assert(node.args);

    /// Note: Shutdown() must be able to handle cases in which initialization failed part of the way,
    /// for example if the data directory was found to be locked.
    /// Be sure that anything that writes files or flushes caches only does this if the respective
    /// module was initialized.
    util::ThreadRename("shutoff");
    if (node.mempool) node.mempool->AddTransactionsUpdated(1);

    StopHTTPRPC();
    StopREST();
    StopRPC();
    StopHTTPServer();
    for (const auto& client : node.chain_clients) {
        client->flush();
    }
    StopMapPort();

    // Because these depend on each-other, we make sure that neither can be
    // using the other before destroying them.
    if (node.peerman) UnregisterValidationInterface(node.peerman.get());
    if (node.connman) node.connman->Stop();

    if (node.tor_controller) {
        node.tor_controller->Join();
        node.tor_controller.reset();
    }

    if (node.chainman && node.chainman->m_thread_load.joinable()) node.chainman->m_thread_load.join();
    // After everything has been shut down, but before things get flushed, stop the
    // the scheduler. After this point, SyncWithValidationInterfaceQueue() should not be called anymore
    // as this would prevent the shutdown from completing.
    if (node.scheduler) node.scheduler->stop();

    // After the threads that potentially access these pointers have been stopped,
    // destruct and reset all to nullptr.
    // Tear down p2pmsg before connman: the transport's broadcast callbacks
    // capture the connman pointer. Clear the global hook first so no net path
    // can reach it, then stop workers, then drop the objects.
    p2pmsg::SetActiveTransport(nullptr);
    p2pmsg::SetActiveArchiveScanner(nullptr);
    p2pmsg::SetActiveArchive(nullptr);
    rfq::SetActiveMatcher(nullptr);
    rfq::SetActiveOrderCache(nullptr);
    aggregation::SetActivePool(nullptr);
    aggregation::SetActiveRequestQueue(nullptr);
    // Interrupt any in-flight PoW grind first: the puller and candidate-serving
    // threads (stopped just below) send through the transport, and a grind at
    // the production difficulty would otherwise block their join for the length
    // of the grind.
    if (node.p2pmsg_transport) node.p2pmsg_transport->Interrupt();
    // Join the puller thread before the transport it sends through goes away.
    node.agg_puller.reset();
    // Likewise the wallet's candidate-serving thread: it also sends through
    // the transport, and the wallet client's stop() runs only after the
    // teardown below (Stop is idempotent, so that later stop is a no-op).
    if (aggregation::CandidateServer* server = aggregation::GetActiveCandidateServer()) {
        server->Stop();
    }
    // Order matters: the worker pool's decrypt jobs dispatch to transport
    // handlers that hold RAW pointers to rfq_matcher / rfq_intents / rfq_orders
    // / agg_pool. Clearing the SetActive* globals does NOT reach those captured
    // pointers, and connman->Stop() (above) only stops NEW inbound work -- jobs
    // already in the ring keep draining until the pool is stopped. So STOP the
    // workers (join threads, drain the ring) BEFORE freeing any object a handler
    // references, or an in-flight job calls into freed memory.
    if (node.p2pmsg_pool) node.p2pmsg_pool->Stop();
    node.p2pmsg_transport.reset();
    node.p2pmsg_pool.reset();
    // Before connman: the scanner's send callback captures it.
    node.p2pmsg_archive_scanner.reset();
    node.p2pmsg_archive.reset();
    node.rfq_matcher.reset();
    node.rfq_intents.reset();
    if (node.rfq_orders) {
        UnregisterValidationInterface(node.rfq_orders.get());
        node.rfq_orders.reset();
    }
    if (node.agg_pool) {
        UnregisterValidationInterface(node.agg_pool.get());
        node.agg_pool.reset();
    }
    node.agg_requests.reset();
    node.peerman.reset();
    node.connman.reset();
    node.banman.reset();
    node.addrman.reset();
    node.netgroupman.reset();

    if (node.mempool && node.mempool->GetLoadTried() && ShouldPersistMempool(*node.args)) {
        DumpMempool(*node.mempool, MempoolPath(*node.args));
    }

    // Drop transactions we were still watching, record fee estimations and unregister
    // fee estimator from validation interface.
    if (node.fee_estimator) {
        node.fee_estimator->Flush();
        UnregisterValidationInterface(node.fee_estimator.get());
    }

    // FlushStateToDisk generates a ChainStateFlushed callback, which we should avoid missing
    if (node.chainman) {
        LOCK(cs_main);
        for (Chainstate* chainstate : node.chainman->GetAll()) {
            if (chainstate->CanFlushToDisk()) {
                chainstate->ForceFlushStateToDisk();
            }
        }
    }

    // After there are no more peers/RPC left to give us new data which may generate
    // CValidationInterface callbacks, flush them...
    GetMainSignals().FlushBackgroundCallbacks();

    // Stop and delete all indexes only after flushing background callbacks.
    if (g_txindex) {
        g_txindex->Stop();
        g_txindex.reset();
    }
    if (g_coin_stats_index) {
        g_coin_stats_index->Stop();
        g_coin_stats_index.reset();
    }
    if (g_outindex) {
        g_outindex->Stop();
        g_outindex.reset();
    }
    ForEachBlockFilterIndex([](BlockFilterIndex& index) { index.Stop(); });
    DestroyAllBlockFilterIndexes();

    // Any future callbacks will be dropped. This should absolutely be safe - if
    // missing a callback results in an unrecoverable situation, unclean shutdown
    // would too. The only reason to do the above flushes is to let the wallet catch
    // up with our current chain to avoid any strange pruning edge cases and make
    // next startup faster by avoiding rescan.

    if (node.chainman) {
        LOCK(cs_main);
        for (Chainstate* chainstate : node.chainman->GetAll()) {
            if (chainstate->CanFlushToDisk()) {
                chainstate->ForceFlushStateToDisk();
                chainstate->ResetCoinsViews();
            }
        }
    }
    for (const auto& client : node.chain_clients) {
        client->stop();
    }

#if ENABLE_ZMQ
    if (g_zmq_notification_interface) {
        UnregisterValidationInterface(g_zmq_notification_interface.get());
        g_zmq_notification_interface.reset();
    }
#endif

    node.chain_clients.clear();
    UnregisterAllValidationInterfaces();
    GetMainSignals().UnregisterBackgroundSignalScheduler();
    node.mempool.reset();
    node.fee_estimator.reset();
    node.chainman.reset();
    node.scheduler.reset();
    node.kernel.reset();

    RemovePidFile(*node.args);

    LogPrintf("%s: done\n", __func__);
}

/**
 * Signal handlers are very limited in what they are allowed to do.
 * The execution context the handler is invoked in is not guaranteed,
 * so we restrict handler operations to just touching variables:
 */
#ifndef WIN32
static void HandleSIGTERM(int)
{
    // Return value is intentionally ignored because there is not a better way
    // of handling this failure in a signal handler.
    (void)(*Assert(g_shutdown))();
}

static void HandleSIGHUP(int)
{
    LogInstance().m_reopen_file = true;
}
#else
static BOOL WINAPI consoleCtrlHandler(DWORD dwCtrlType)
{
    if (!(*Assert(g_shutdown))()) {
        LogPrintf("Error: failed to send shutdown signal on Ctrl-C\n");
        return false;
    }
    Sleep(INFINITE);
    return true;
}
#endif

#ifndef WIN32
static void registerSignalHandler(int signal, void(*handler)(int))
{
    struct sigaction sa;
    sa.sa_handler = handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    sigaction(signal, &sa, nullptr);
}
#endif

static btcsignals::connection rpc_notify_block_change_connection;
static void OnRPCStarted()
{
    rpc_notify_block_change_connection = uiInterface.NotifyBlockTip_connect([](SynchronizationState, const CBlockIndex* index) { RPCNotifyBlockChange(index); });
}

static void OnRPCStopped()
{
    rpc_notify_block_change_connection.disconnect();
    RPCNotifyBlockChange(nullptr);
    g_best_block_cv.notify_all();
    LogPrint(BCLog::RPC, "RPC stopped.\n");
}

void SetupServerArgs(ArgsManager& argsman)
{
    SetupHelpOptions(argsman);
    argsman.AddArg("-help-debug", "Print help message with debugging options and exit", ArgsManager::ALLOW_ANY, OptionsCategory::DEBUG_TEST); // server-only for now

    init::AddLoggingArgs(argsman);

    const auto defaultBaseParams = CreateBaseChainParams(ChainType::MAIN);
    const auto testnetBaseParams = CreateBaseChainParams(ChainType::TESTNET);
    const auto signetBaseParams = CreateBaseChainParams(ChainType::SIGNET);
    const auto regtestBaseParams = CreateBaseChainParams(ChainType::REGTEST);
    const auto blsctRegtestBaseParams = CreateBaseChainParams(ChainType::BLSCTREGTEST);
    const auto defaultChainParams = CreateChainParams(argsman, ChainType::MAIN);
    const auto testnetChainParams = CreateChainParams(argsman, ChainType::TESTNET);
    const auto signetChainParams = CreateChainParams(argsman, ChainType::SIGNET);
    const auto regtestChainParams = CreateChainParams(argsman, ChainType::REGTEST);
    const auto blsctRegtestChainParams = CreateChainParams(argsman, ChainType::BLSCTREGTEST);

    // Hidden Options
    std::vector<std::string> hidden_args = {
        "-dbcrashratio", "-forcecompactdb",
        // GUI args. These will be overwritten by SetupUIArgs for the GUI
        "-choosedatadir", "-lang=<lang>", "-min", "-resetguisettings", "-splash", "-uiplatform"};

    argsman.AddArg("-version", "Print version and exit", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
#if HAVE_SYSTEM
    argsman.AddArg("-alertnotify=<cmd>", "Execute command when an alert is raised (%s in cmd is replaced by message)", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
#endif
    argsman.AddArg("-assumevalid=<hex>", strprintf("If this block is in the chain assume that it and its ancestors are valid and potentially skip their script verification (0 to verify all, default: %s, testnet: %s, signet: %s)", defaultChainParams->GetConsensus().defaultAssumeValid.GetHex(), testnetChainParams->GetConsensus().defaultAssumeValid.GetHex(), signetChainParams->GetConsensus().defaultAssumeValid.GetHex()), ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-blocksdir=<dir>", "Specify directory to hold blocks subdirectory for *.dat files (default: <datadir>)", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-fastprune", "Use smaller block files and lower minimum prune height for testing purposes", ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::DEBUG_TEST);
    argsman.AddArg("-posphicommitheight=<n>", "Set the height from which a proof-of-stake block's coinbase must commit to its proof's phi (blsctregtest only; default: 0)", ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::DEBUG_TEST);
    argsman.AddArg("-blsctproofv2height=<n>", "Set the BLSCT proof transcript v2 activation height. testnet/blsctregtest take it directly; mainnet honors it defer-only (only a value greater than the buried height) and otherwise ignores it. CONSENSUS-FORKING where it takes effect: every node on the network must use the same effective value.", ArgsManager::ALLOW_ANY, OptionsCategory::DEBUG_TEST);
    argsman.AddArg("-blsctlastpowheight=<n>", "Set the last proof-of-work height (blsctregtest only)", ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::DEBUG_TEST);
#if HAVE_SYSTEM
    argsman.AddArg("-blocknotify=<cmd>", "Execute command when the best block changes (%s in cmd is replaced by block hash)", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
#endif
    argsman.AddArg("-blockreconstructionextratxn=<n>", strprintf("Extra transactions to keep in memory for compact block reconstructions (default: %u)", DEFAULT_BLOCK_RECONSTRUCTION_EXTRA_TXN), ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-blocksonly", strprintf("Whether to reject transactions from network peers. Automatic broadcast and rebroadcast of any transactions from inbound peers is disabled, unless the peer has the 'forcerelay' permission. RPC transactions are not affected. (default: %u)", DEFAULT_BLOCKSONLY), ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-coinstatsindex", strprintf("Maintain coinstats index used by the gettxoutsetinfo RPC (default: %u)", DEFAULT_COINSTATSINDEX), ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-conf=<file>", strprintf("Specify path to read-only configuration file. Relative paths will be prefixed by datadir location (only useable from command line, not configuration file) (default: %s)", BITCOIN_CONF_FILENAME), ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-datadir=<dir>", "Specify data directory", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-dbbatchsize", strprintf("Maximum database write batch size in bytes (default: %u)", nDefaultDbBatchSize), ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::OPTIONS);
    argsman.AddArg("-dbcache=<n>", strprintf("Maximum database cache size <n> MiB (%d to %d, default: %d). In addition, unused mempool memory is shared for this cache (see -maxmempool).", nMinDbCache, nMaxDbCache, nDefaultDbCache), ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-includeconf=<file>", "Specify additional configuration file, relative to the -datadir path (only useable from configuration file, not command line)", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-allowignoredconf", strprintf("For backwards compatibility, treat an unused %s file in the datadir as a warning, not an error.", BITCOIN_CONF_FILENAME), ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-loadblock=<file>", "Imports blocks from external file on startup", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-maxmempool=<n>", strprintf("Keep the transaction memory pool below <n> megabytes (default: %u)", DEFAULT_MAX_MEMPOOL_SIZE_MB), ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-maxorphantx=<n>", strprintf("Keep at most <n> unconnectable transactions in memory (default: %u)", DEFAULT_MAX_ORPHAN_TRANSACTIONS), ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-mempoolexpiry=<n>", strprintf("Do not keep transactions in the mempool longer than <n> hours (default: %u)", DEFAULT_MEMPOOL_EXPIRY_HOURS), ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-minimumchainwork=<hex>", strprintf("Minimum work assumed to exist on a valid chain in hex (default: %s, testnet: %s, signet: %s)", defaultChainParams->GetConsensus().nMinimumChainWork.GetHex(), testnetChainParams->GetConsensus().nMinimumChainWork.GetHex(), signetChainParams->GetConsensus().nMinimumChainWork.GetHex()), ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::OPTIONS);
    argsman.AddArg("-par=<n>", strprintf("Set the number of script verification threads, which also caps each BLSCT signature, range-proof and amount-recovery worker pool (0 = auto, up to %d, <0 = leave that many cores free, default: %d)",
        MAX_SCRIPTCHECK_THREADS, DEFAULT_SCRIPTCHECK_THREADS), ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-persistmempool", strprintf("Whether to save the mempool on shutdown and load on restart (default: %u)", DEFAULT_PERSIST_MEMPOOL), ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-persistmempoolv1",
                   strprintf("Whether a mempool.dat file created by -persistmempool or the savemempool RPC will be written in the legacy format "
                             "(version 1) or the current format (version 2). This temporary option will be removed in the future. (default: %u)",
                             DEFAULT_PERSIST_V1_DAT),
                   ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-pid=<file>", strprintf("Specify pid file. Relative paths will be prefixed by a net-specific datadir location. (default: %s)", BITCOIN_PID_FILENAME), ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-prune=<n>", strprintf("Reduce storage requirements by enabling pruning (deleting) of old blocks. This allows the pruneblockchain RPC to be called to delete specific blocks and enables automatic pruning of old blocks if a target size in MiB is provided. This mode is incompatible with -txindex. "
            "Warning: Reverting this setting requires re-downloading the entire blockchain. "
            "(default: 0 = disable pruning blocks, 1 = allow manual pruning via RPC, >=%u = automatically prune block files to stay under the specified target size in MiB)", MIN_DISK_SPACE_FOR_BLOCK_FILES / 1024 / 1024), ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-reindex", "If enabled, wipe chain state and block index, and rebuild them from blk*.dat files on disk. Also wipe and rebuild other optional indexes that are active. If an assumeutxo snapshot was loaded, its chainstate will be wiped as well. The snapshot can then be reloaded via RPC.", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-reindex-chainstate", "If enabled, wipe chain state, and rebuild it from blk*.dat files on disk. If an assumeutxo snapshot was loaded, its chainstate will be wiped as well. The snapshot can then be reloaded via RPC.", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-settings=<file>", strprintf("Specify path to dynamic settings data file. Can be disabled with -nosettings. File is written at runtime and not meant to be edited by users (use %s instead for custom settings). Relative paths will be prefixed by datadir location. (default: %s)", BITCOIN_CONF_FILENAME, BITCOIN_SETTINGS_FILENAME), ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
#if HAVE_SYSTEM
    argsman.AddArg("-startupnotify=<cmd>", "Execute command on startup.", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-shutdownnotify=<cmd>", "Execute command immediately before beginning shutdown. The need for shutdown may be urgent, so be careful not to delay it long (if the command doesn't require interaction with the server, consider having it fork into the background).", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
#endif
    argsman.AddArg("-txindex", strprintf("Maintain a full transaction index, used by the getrawtransaction rpc call (default: %u)", DEFAULT_TXINDEX), ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-outindex", strprintf("Maintain an index from output hash to the block position that created it and, once spent, the position that spent it. Used by the getoutputinfo and gettxfromoutputhash rpc calls (default: %u)", DEFAULT_OUTINDEX), ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-blockfilterindex=<type>",
                 strprintf("Maintain an index of compact filters by block (default: %s, values: %s).", DEFAULT_BLOCKFILTERINDEX, ListBlockFilterTypes()) +
                 " If <type> is not supplied or if <type> = 1, indexes for all known types are enabled.",
                 ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);

    argsman.AddArg("-addnode=<ip>", strprintf("Add a node to connect to and attempt to keep the connection open (see the addnode RPC help for more info). This option can be specified multiple times to add multiple nodes; connections are limited to %u at a time and are counted separately from the -maxconnections limit.", MAX_ADDNODE_CONNECTIONS), ArgsManager::ALLOW_ANY | ArgsManager::NETWORK_ONLY, OptionsCategory::CONNECTION);
    argsman.AddArg("-asmap=<file>", strprintf("Specify asn mapping used for bucketing of the peers (default: %s). Relative paths will be prefixed by the net-specific datadir location.", DEFAULT_ASMAP_FILENAME), ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-p2pmsg", strprintf("Enable the encrypted p2p messaging subsystem (default: %u)", p2pmsg::DEFAULT_P2PMSG_ENABLE), ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-p2pmsgleaf", strprintf("Take part in p2pmsg as a leaf: receive the overlay's traffic and send this node's own messages, but do not relay anyone else's. Advertises NODE_P2PMSG_LEAF besides NODE_P2PMSG_V2, so peers never use this node as a stem hop. This weakens sender privacy: the stem successor can tell that what the leaf sends originates there, and so can every p2pmsg peer for sends that skip the stem and while no relaying peer is connected (see doc/p2p-encrypted-messaging.md). Sets -servecandidates=0 unless it is given. Cannot be used with -p2pmsg=0 (default: %u)", p2pmsg::DEFAULT_LEAF_ENABLE), ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-aggregatesends", strprintf("Merge fee-0 cover candidates from the p2pmsg pool into every wallet BLSCT send, hiding the wallet's inputs and outputs among cover traffic at the cost of a higher fee. Sends fall back to plain transactions when no candidates are available. (default: %u)", aggregation::DEFAULT_AGGREGATE_SENDS), ArgsManager::ALLOW_ANY, OptionsCategory::WALLET);
    argsman.AddArg("-servecandidates", strprintf("Answer p2pmsg candidate pull requests with fee-0 cover candidates built from loaded BLSCT wallets' coins, each encrypted 1:1 to its requester. Each served candidate proves this node owns one specific on-chain output to that requester, so serving trades some wallet-clustering resistance for the network's aggregation supply and is rate-limited per peer and by a rolling per-window coin budget; disable with -servecandidates=0 (default: %u, or 0 with -p2pmsgleaf)", aggregation::DEFAULT_SERVE_CANDIDATES), ArgsManager::ALLOW_ANY, OptionsCategory::WALLET);
    argsman.AddArg("-servecandidateinterval=<n>", strprintf("Seconds between built-in candidate serving ticks (default: %d)", aggregation::SERVE_INTERVAL_SECONDS), ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::WALLET);
    argsman.AddArg("-p2pmsgpowbits=<n>", strprintf("Anti-spam proof-of-work difficulty (leading zero bits) for p2p messaging requests (default: %u)", p2pmsg::DEFAULT_POW_BITS), ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::CONNECTION);
    argsman.AddArg("-p2pmsgstoresize=<n>", strprintf("Maximum total size of the on-disk p2pmsg user-message store in MiB, split between inbox (%u%%), session (%u%%) and broadcast (%u%%) messages; each part prunes its own oldest messages when full, so a flood of one kind never evicts another. 0 disables the store entirely (no messages retained; listp2pmsgs unavailable) (default: %u)", p2pmsg::USER_STORE_INBOX_PERCENT, p2pmsg::USER_STORE_SESSION_PERCENT, p2pmsg::USER_STORE_BROADCAST_PERCENT, p2pmsg::DEFAULT_USER_STORE_MB), ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-p2pmsgstoreexpiry=<n>", strprintf("Days a stored p2pmsg user message is retained before being pruned; 0 = no age limit (default: %u)", p2pmsg::DEFAULT_USER_STORE_EXPIRY_DAYS), ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-p2pmsgarchive", strprintf("Retain the FLAGGED p2pmsg envelopes this node relays and serve them back to peers that ask, so a peer which was offline can pick up what it missed. Advertises NODE_P2PMSG_ARCHIVE. The node stores ciphertext it cannot read, and learns who an envelope is for only as precisely as a requester's detection key allows (see doc/p2p-encrypted-messaging.md). Costs disk and CPU: strictly opt-in (default: %u)", p2pmsg::DEFAULT_ARCHIVE_ENABLE), ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-p2pmsgarchivesize=<n>", strprintf("Maximum total size of the p2pmsg envelope archive in MiB, pruned oldest-first (default: %u)", p2pmsg::DEFAULT_ARCHIVE_MB), ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-p2pmsgarchiveexpiry=<n>", strprintf("Days an archived p2pmsg envelope is retained before being pruned; 0 = no age limit. This is the window in which an offline peer can still catch up (default: %u)", p2pmsg::DEFAULT_ARCHIVE_EXPIRY_DAYS), ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-p2pmsgarchivepowbits=<n>", "Base proof-of-work difficulty an archive QUERY must pay, before the term that scales with the size of the scan requested. Defaults to -p2pmsgpowbits, so asking for messages costs about what sending one costs", ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::CONNECTION);
    argsman.AddArg("-p2pmsgtopic=<topic>", "Subscribe to a p2pmsg broadcast topic at startup (can be set multiple times). Broadcast USER_DATA on subscribed topics is stored for listp2pmsgs; also manageable at runtime with subscribep2pmsgtopic", ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
#if HAVE_SYSTEM
    argsman.AddArg("-p2pmsgnotify=<cmd>", "Execute command when a p2pmsg user message is stored (%s in cmd is replaced by the message id; fetch it with listp2pmsgs)", ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
#endif
    argsman.AddArg("-candidatepullinterval=<n>", strprintf("Seconds between background candidate pull rounds (default: %d)", aggregation::PULL_INTERVAL_SECONDS), ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::CONNECTION);
    argsman.AddArg("-onionworkers=<n>", "Number of worker threads for p2p-messaging heavy crypto (0 = auto, default: 0)", ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::CONNECTION);
    argsman.AddArg("-p2pmsginboxrotation=<secs>", "Opt into periodic rotation of the p2p-messaging inbox prekey every <secs> seconds (bounds linkability and a key-extraction window). 0 = manual only, rotate on demand with the rotatep2pmsginbox RPC (default: 0)", ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::CONNECTION);
    argsman.AddArg("-p2pmsgpersistidentity", "Keep a stable p2p-messaging node identity across restarts by storing the identity key in <datadir>/p2pmsg_identity.dat. Default off: the identity is ephemeral per run (nothing at rest). Enabling it trades that for a durable, reachable address (default: 0)", ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::CONNECTION);
    argsman.AddArg("-bantime=<n>", strprintf("Default duration (in seconds) of manually configured bans (default: %u)", DEFAULT_MISBEHAVING_BANTIME), ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-bind=<addr>[:<port>][=onion]", strprintf("Bind to given address and always listen on it (default: 0.0.0.0). Use [host]:port notation for IPv6. Append =onion to tag any incoming connections to that address and port as incoming Tor connections (default: 127.0.0.1:%u=onion, testnet: 127.0.0.1:%u=onion, signet: 127.0.0.1:%u=onion, regtest: 127.0.0.1:%u=onion, blsctregtest: 127.0.0.1:%u=onion)", defaultBaseParams->OnionServiceTargetPort(), testnetBaseParams->OnionServiceTargetPort(), signetBaseParams->OnionServiceTargetPort(), regtestBaseParams->OnionServiceTargetPort(), blsctRegtestBaseParams->OnionServiceTargetPort()), ArgsManager::ALLOW_ANY | ArgsManager::NETWORK_ONLY, OptionsCategory::CONNECTION);
    argsman.AddArg("-cjdnsreachable", "If set, then this host is configured for CJDNS (connecting to fc00::/8 addresses would lead us to the CJDNS network, see doc/cjdns.md) (default: 0)", ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-connect=<ip>", "Connect only to the specified node; -noconnect disables automatic connections (the rules for this peer are the same as for -addnode). This option can be specified multiple times to connect to multiple nodes.", ArgsManager::ALLOW_ANY | ArgsManager::NETWORK_ONLY, OptionsCategory::CONNECTION);
    argsman.AddArg("-discover", "Discover own IP addresses (default: 1 when listening and no -externalip or -proxy)", ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-dns", strprintf("Allow DNS lookups for -addnode, -seednode and -connect (default: %u)", DEFAULT_NAME_LOOKUP), ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-dnsseed", strprintf("Query for peer addresses via DNS lookup, if low on addresses (default: %u unless -connect used or -maxconnections=0)", DEFAULT_DNSSEED), ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-externalip=<ip>", "Specify your own public address", ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-fixedseeds", strprintf("Allow fixed seeds if DNS seeds don't provide peers (default: %u)", DEFAULT_FIXEDSEEDS), ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-forcednsseed", strprintf("Always query for peer addresses via DNS lookup (default: %u)", DEFAULT_FORCEDNSSEED), ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-listen", strprintf("Accept connections from outside (default: %u if no -proxy, -connect or -maxconnections=0)", DEFAULT_LISTEN), ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-listenonion", strprintf("Automatically create Tor onion service (default: %d)", DEFAULT_LISTEN_ONION), ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-maxconnections=<n>", strprintf("Maintain at most <n> automatic connections to peers (default: %u). This limit does not apply to connections manually added via -addnode or the addnode RPC, which have a separate limit of %u.", DEFAULT_MAX_PEER_CONNECTIONS, MAX_ADDNODE_CONNECTIONS), ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-maxreceivebuffer=<n>", strprintf("Maximum per-connection receive buffer, <n>*1000 bytes (default: %u)", DEFAULT_MAXRECEIVEBUFFER), ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-maxsendbuffer=<n>", strprintf("Maximum per-connection memory usage for the send buffer, <n>*1000 bytes (default: %u)", DEFAULT_MAXSENDBUFFER), ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-maxtimeadjustment", strprintf("Maximum allowed median peer time offset adjustment. Local perspective of time may be influenced by outbound peers forward or backward by this amount (default: %u seconds).", DEFAULT_MAX_TIME_ADJUSTMENT), ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-maxuploadtarget=<n>", strprintf("Tries to keep outbound traffic under the given target per 24h. Limit does not apply to peers with 'download' permission or blocks created within past week. 0 = no limit (default: %s). Optional suffix units [k|K|m|M|g|G|t|T] (default: M). Lowercase is 1000 base while uppercase is 1024 base", DEFAULT_MAX_UPLOAD_TARGET), ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-onion=<ip:port>", "Use separate SOCKS5 proxy to reach peers via Tor onion services, set -noonion to disable (default: -proxy)", ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-i2psam=<ip:port>", "I2P SAM proxy to reach I2P peers and accept I2P connections (default: none)", ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-i2pacceptincoming", strprintf("Whether to accept inbound I2P connections (default: %i). Ignored if -i2psam is not set. Listening for inbound I2P connections is done through the SAM proxy, not by binding to a local address and port.", DEFAULT_I2P_ACCEPT_INCOMING), ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-onlynet=<net>", "Make automatic outbound connections only to network <net> (" + Join(GetNetworkNames(), ", ") + "). Inbound and manual connections are not affected by this option. It can be specified multiple times to allow multiple networks.", ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-v2transport", strprintf("Support v2 transport (default: %u)", DEFAULT_V2_TRANSPORT), ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-peerbloomfilters", strprintf("Support filtering of blocks and transaction with bloom filters (default: %u)", DEFAULT_PEERBLOOMFILTERS), ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-peerblockfilters", strprintf("Serve compact block filters to peers per BIP 157 (default: %u)", DEFAULT_PEERBLOCKFILTERS), ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-peeroutkeys", strprintf("Serve per-block BLSCT output keys and spent output hashes to peers for light wallet scanning (getoutkeys, NODE_OUTKEYS). Incompatible with -prune (default: %u)", DEFAULT_PEEROUTKEYS), ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-txreconciliation", strprintf("Enable transaction reconciliations per BIP 330 (default: %d)", DEFAULT_TXRECONCILIATION_ENABLE), ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::CONNECTION);
    // TODO: remove the sentence "Nodes not using ... incoming connections." once the changes from
    // https://github.com/bitcoin/bitcoin/pull/23542 have become widespread.
    argsman.AddArg("-port=<port>", strprintf("Listen for connections on <port>. Nodes not using the default ports (default: %u, testnet: %u, signet: %u, regtest: %u, blsctregtest: %u) are unlikely to get incoming connections. Not relevant for I2P (see doc/i2p.md).", defaultChainParams->GetDefaultPort(), testnetChainParams->GetDefaultPort(), signetChainParams->GetDefaultPort(), regtestChainParams->GetDefaultPort(), blsctRegtestChainParams->GetDefaultPort()), ArgsManager::ALLOW_ANY | ArgsManager::NETWORK_ONLY, OptionsCategory::CONNECTION);
    argsman.AddArg("-proxy=<ip:port>", "Connect through SOCKS5 proxy, set -noproxy to disable (default: disabled)", ArgsManager::ALLOW_ANY | ArgsManager::DISALLOW_ELISION, OptionsCategory::CONNECTION);
    argsman.AddArg("-proxyrandomize", strprintf("Randomize credentials for every proxy connection. This enables Tor stream isolation (default: %u)", DEFAULT_PROXYRANDOMIZE), ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-seednode=<ip>", "Connect to a node to retrieve peer addresses, and disconnect. This option can be specified multiple times to connect to multiple nodes.", ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-networkactive", "Enable all P2P network activity (default: 1). Can be changed by the setnetworkactive RPC command", ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-timeout=<n>", strprintf("Specify socket connection timeout in milliseconds. If an initial attempt to connect is unsuccessful after this amount of time, drop it (minimum: 1, default: %d)", DEFAULT_CONNECT_TIMEOUT), ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-peertimeout=<n>", strprintf("Specify a p2p connection timeout delay in seconds. After connecting to a peer, wait this amount of time before considering disconnection based on inactivity (minimum: 1, default: %d)", DEFAULT_PEER_CONNECT_TIMEOUT), ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::CONNECTION);
    argsman.AddArg("-torcontrol=<ip>:<port>", strprintf("Tor control host and port to use if onion listening enabled (default: %s). If no port is specified, the default port of %i will be used.", DEFAULT_TOR_CONTROL, DEFAULT_TOR_CONTROL_PORT), ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-torpassword=<pass>", "Tor control port password (default: empty)", ArgsManager::ALLOW_ANY | ArgsManager::SENSITIVE, OptionsCategory::CONNECTION);
    argsman.AddArg("-natpmp", strprintf("Use NAT-PMP to map the listening port (default: %s)", DEFAULT_NATPMP ? "1 when listening and no -proxy" : "0"), ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-p2pwsbind=<addr>[:<port>]", "Additionally listen on the given address for P2P connections carried over WebSocket (RFC 6455), so that browser-based clients can connect as ordinary inbound peers. Use [host]:port notation for IPv6. The listener speaks plain ws:// only; front it with a TLS-terminating reverse proxy for wss://. A non-loopback address (including a private LAN one) is advertised with NODE_P2P_WS, over clearnet connections that are not made through a proxy, and peers dial it at the address they see us on, which behind NAT needs the port forwarded. Can be specified multiple times (default: none)", ArgsManager::ALLOW_ANY | ArgsManager::NETWORK_ONLY, OptionsCategory::CONNECTION);
    argsman.AddArg("-p2pws", strprintf("Also accept P2P connections carried over WebSocket (RFC 6455) on the regular P2P listeners (onion ones included), told apart from ordinary peers by their first bytes, so browser-based clients can connect without a separate port. Plain ws://, no TLS, like -p2pwsbind. Advertised with NODE_P2P_WS when listening on a non-loopback address. Not offered on a -whitebind that grants permissions, nor to addresses that -whitelist grants permissions, since a WebSocket peer never gets any; use -p2pwsbind for those. Browsers (requests with an Origin header) are refused from loopback, private and CJDNS addresses and from this machine's own addresses (public ones included) unless -p2pwsallowlocalorigin is set (default: %u)", DEFAULT_P2P_WS), ArgsManager::ALLOW_ANY | ArgsManager::NETWORK_ONLY, OptionsCategory::CONNECTION);
    argsman.AddArg("-p2pwsallowlocalorigin", strprintf("Accept WebSocket upgrades that carry an Origin header, i.e. that a web page made, on the P2P port (-p2pws) from loopback, private and CJDNS addresses and from this machine's own addresses too. By default they are refused there, because any page the user visits could otherwise reach a node on this machine or its LAN. Needed for a reverse proxy on such an address that forwards browsers to the P2P port, for browsers on the LAN or reaching an onion bind, and for non-browser clients on such an address that send Origin. Does not affect -p2pwsbind (default: %u)", DEFAULT_P2P_WS_ALLOW_LOCAL_ORIGIN), ArgsManager::ALLOW_ANY | ArgsManager::NETWORK_ONLY, OptionsCategory::CONNECTION);
    argsman.AddArg("-p2pwsexternal=<url>", "Public ws:// or wss:// URL of the WebSocket listener (-p2pwsbind, or the P2P port with -p2pws) when it sits behind a reverse proxy (e.g. wss://node.example.com/p2p). Announced to peers together with its port, and required to advertise NODE_P2P_WS when every listener address is loopback. Set it when the listener is on a private address that is not port-forwarded. Only announced over clearnet connections, and not over outbound connections made through a proxy (default: none)", ArgsManager::ALLOW_ANY | ArgsManager::NETWORK_ONLY, OptionsCategory::CONNECTION);
    argsman.AddArg("-whitebind=<[permissions@]addr>", "Bind to the given address and add permission flags to the peers connecting to it. "
        "Use [host]:port notation for IPv6. Allowed permissions: " + Join(NET_PERMISSIONS_DOC, ", ") + ". "
        "Specify multiple permissions separated by commas (default: download,noban,mempool,relay). Can be specified multiple times.", ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);

    argsman.AddArg("-whitelist=<[permissions@]IP address or network>", "Add permission flags to the peers connecting from the given IP address (e.g. 1.2.3.4) or "
        "CIDR-notated network (e.g. 1.2.3.0/24). Uses the same permissions as "
        "-whitebind. Does not apply to peers connecting through -p2pwsbind. Can be specified multiple times." , ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);

    g_wallet_init_interface.AddWalletOptions(argsman);

#if ENABLE_ZMQ
    argsman.AddArg("-zmqpubhashblock=<address>", "Enable publish hash block in <address>", ArgsManager::ALLOW_ANY, OptionsCategory::ZMQ);
    argsman.AddArg("-zmqpubhashtx=<address>", "Enable publish hash transaction in <address>", ArgsManager::ALLOW_ANY, OptionsCategory::ZMQ);
    argsman.AddArg("-zmqpubrawblock=<address>", "Enable publish raw block in <address>", ArgsManager::ALLOW_ANY, OptionsCategory::ZMQ);
    argsman.AddArg("-zmqpubrawtx=<address>", "Enable publish raw transaction in <address>", ArgsManager::ALLOW_ANY, OptionsCategory::ZMQ);
    argsman.AddArg("-zmqpubsequence=<address>", "Enable publish hash block and tx sequence in <address>", ArgsManager::ALLOW_ANY, OptionsCategory::ZMQ);
    argsman.AddArg("-zmqpubp2pmsg=<address>", "Enable publish of stored p2pmsg user messages (serialized entry) in <address>", ArgsManager::ALLOW_ANY, OptionsCategory::ZMQ);
    argsman.AddArg("-zmqpubhashblockhwm=<n>", strprintf("Set publish hash block outbound message high water mark (default: %d)", CZMQAbstractNotifier::DEFAULT_ZMQ_SNDHWM), ArgsManager::ALLOW_ANY, OptionsCategory::ZMQ);
    argsman.AddArg("-zmqpubhashtxhwm=<n>", strprintf("Set publish hash transaction outbound message high water mark (default: %d)", CZMQAbstractNotifier::DEFAULT_ZMQ_SNDHWM), ArgsManager::ALLOW_ANY, OptionsCategory::ZMQ);
    argsman.AddArg("-zmqpubrawblockhwm=<n>", strprintf("Set publish raw block outbound message high water mark (default: %d)", CZMQAbstractNotifier::DEFAULT_ZMQ_SNDHWM), ArgsManager::ALLOW_ANY, OptionsCategory::ZMQ);
    argsman.AddArg("-zmqpubrawtxhwm=<n>", strprintf("Set publish raw transaction outbound message high water mark (default: %d)", CZMQAbstractNotifier::DEFAULT_ZMQ_SNDHWM), ArgsManager::ALLOW_ANY, OptionsCategory::ZMQ);
    argsman.AddArg("-zmqpubsequencehwm=<n>", strprintf("Set publish hash sequence message high water mark (default: %d)", CZMQAbstractNotifier::DEFAULT_ZMQ_SNDHWM), ArgsManager::ALLOW_ANY, OptionsCategory::ZMQ);
#else
    hidden_args.emplace_back("-zmqpubhashblock=<address>");
    hidden_args.emplace_back("-zmqpubhashtx=<address>");
    hidden_args.emplace_back("-zmqpubrawblock=<address>");
    hidden_args.emplace_back("-zmqpubrawtx=<address>");
    hidden_args.emplace_back("-zmqpubsequence=<n>");
    hidden_args.emplace_back("-zmqpubhashblockhwm=<n>");
    hidden_args.emplace_back("-zmqpubhashtxhwm=<n>");
    hidden_args.emplace_back("-zmqpubrawblockhwm=<n>");
    hidden_args.emplace_back("-zmqpubrawtxhwm=<n>");
    hidden_args.emplace_back("-zmqpubsequencehwm=<n>");
#endif

    argsman.AddArg("-checkblocks=<n>", strprintf("How many blocks to check at startup (default: %u, 0 = all)", DEFAULT_CHECKBLOCKS), ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::DEBUG_TEST);
    argsman.AddArg("-checklevel=<n>", strprintf("How thorough the block verification of -checkblocks is: %s (0-4, default: %u)", Join(CHECKLEVEL_DOC, ", "), DEFAULT_CHECKLEVEL), ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::DEBUG_TEST);
    argsman.AddArg("-checkblockindex", strprintf("Do a consistency check for the block tree, chainstate, and other validation data structures occasionally. (default: %u, regtest: %u, blsctregtest: %u)", defaultChainParams->DefaultConsistencyChecks(), regtestChainParams->DefaultConsistencyChecks(), blsctRegtestChainParams->DefaultConsistencyChecks()), ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::DEBUG_TEST);
    argsman.AddArg("-checkaddrman=<n>", strprintf("Run addrman consistency checks every <n> operations. Use 0 to disable. (default: %u)", DEFAULT_ADDRMAN_CONSISTENCY_CHECKS), ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::DEBUG_TEST);
    argsman.AddArg("-blsctfixedbase", "Use precomputed fixed-base tables for the Gi/Hi range-proof generators (a verify-time speed-up, bit-identical to the generic MSM). Set -blsctfixedbase=0 to verify every range proof with the generic MSM instead, e.g. if the tables misbehave or their memory is needed. (default: 1)", ArgsManager::ALLOW_ANY, OptionsCategory::DEBUG_TEST);
    argsman.AddArg("-blsctfixedbaseprefix=<n>", strprintf("Number of Gi/Hi generators to precompute when -blsctfixedbase is on (default: %u)", bulletproofs_plus::FixedBaseCache::DEFAULT_PREFIX), ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::DEBUG_TEST);
    argsman.AddArg("-blsctfixedbasewin=<n>", strprintf("Window width (%u..%u) for the fixed-base tables (default: %u)", FixedBaseWindow::MIN_WIN_SIZE, FixedBaseWindow::MAX_WIN_SIZE, bulletproofs_plus::FixedBaseCache::DEFAULT_WIN_SIZE), ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::DEBUG_TEST);
    argsman.AddArg("-checkmempool=<n>", strprintf("Run mempool consistency checks every <n> transactions. Use 0 to disable. (default: %u, regtest: %u, blsctregtest: %u)", defaultChainParams->DefaultConsistencyChecks(), regtestChainParams->DefaultConsistencyChecks(), blsctRegtestChainParams->DefaultConsistencyChecks()), ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::DEBUG_TEST);
    // Checkpoints were removed. We keep `-checkpoints` as a hidden arg to display a more user friendly warning when set.
    argsman.AddArg("-checkpoints", "", ArgsManager::ALLOW_ANY, OptionsCategory::HIDDEN);
    argsman.AddArg("-deprecatedrpc=<method>", "Allows deprecated RPC method(s) to be used", ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::DEBUG_TEST);
    argsman.AddArg("-stopafterblockimport", strprintf("Stop running after importing blocks from disk (default: %u)", DEFAULT_STOPAFTERBLOCKIMPORT), ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::DEBUG_TEST);
    argsman.AddArg("-stopatheight", strprintf("Stop running after reaching the given height in the main chain (default: %u)", DEFAULT_STOPATHEIGHT), ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::DEBUG_TEST);
    argsman.AddArg("-limitancestorcount=<n>", strprintf("Do not accept transactions if number of in-mempool ancestors is <n> or more (default: %u)", DEFAULT_ANCESTOR_LIMIT), ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::DEBUG_TEST);
    argsman.AddArg("-limitancestorsize=<n>", strprintf("Do not accept transactions whose size with all in-mempool ancestors exceeds <n> kilobytes (default: %u)", DEFAULT_ANCESTOR_SIZE_LIMIT_KVB), ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::DEBUG_TEST);
    argsman.AddArg("-limitdescendantcount=<n>", strprintf("Do not accept transactions if any ancestor would have <n> or more in-mempool descendants (default: %u)", DEFAULT_DESCENDANT_LIMIT), ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::DEBUG_TEST);
    argsman.AddArg("-limitdescendantsize=<n>", strprintf("Do not accept transactions if any ancestor would have more than <n> kilobytes of in-mempool descendants (default: %u).", DEFAULT_DESCENDANT_SIZE_LIMIT_KVB), ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::DEBUG_TEST);
    argsman.AddArg("-addrmantest", "Allows to test address relay on localhost", ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::DEBUG_TEST);
    argsman.AddArg("-outkeysmaxbytes=<n>", strprintf("Stop a getoutkeys reply before the block that would take its outkeys payload over <n> bytes; the first block is always sent (default: %u)", node::DEFAULT_OUTKEYS_MAX_REPLY_BYTES), ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::DEBUG_TEST);
    argsman.AddArg("-capturemessages", "Capture all P2P messages to disk", ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::DEBUG_TEST);
    argsman.AddArg("-mocktime=<n>", "Replace actual time with " + UNIX_EPOCH_TIME + " (default: 0)", ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::DEBUG_TEST);
    argsman.AddArg("-maxsigcachesize=<n>", strprintf("Limit sum of signature cache and script execution cache sizes to <n> MiB (default: %u)", DEFAULT_MAX_SIG_CACHE_BYTES >> 20), ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::DEBUG_TEST);
    argsman.AddArg("-maxtipage=<n>",
                   strprintf("Maximum tip age in seconds to consider node in initial block download (default: %u)",
                             Ticks<std::chrono::seconds>(DEFAULT_MAX_TIP_AGE)),
                   ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::DEBUG_TEST);
    argsman.AddArg("-printpriority", strprintf("Log transaction fee rate in " + CURRENCY_UNIT + "/kvB when mining blocks (default: %u)", DEFAULT_PRINTPRIORITY), ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::DEBUG_TEST);
    argsman.AddArg("-uacomment=<cmt>", "Append comment to the user agent string", ArgsManager::ALLOW_ANY, OptionsCategory::DEBUG_TEST);

    SetupChainParamsBaseOptions(argsman);

    argsman.AddArg("-acceptnonstdtxn", strprintf("Relay and mine \"non-standard\" transactions (testnet/regtest/blsctregtest only; default: %u)", DEFAULT_ACCEPT_NON_STD_TXN), ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::NODE_RELAY);
    argsman.AddArg("-incrementalrelayfee=<amt>", strprintf("Fee rate (in %s/kvB) used to define cost of relay, used for mempool limiting and replacement policy. (default: %s)", CURRENCY_UNIT, FormatMoney(DEFAULT_INCREMENTAL_RELAY_FEE)), ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::NODE_RELAY);
    argsman.AddArg("-dustrelayfee=<amt>", strprintf("Fee rate (in %s/kvB) used to define dust, the value of an output such that it will cost more than its value in fees at this fee rate to spend it. (default: %s)", CURRENCY_UNIT, FormatMoney(DUST_RELAY_TX_FEE)), ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::NODE_RELAY);
    argsman.AddArg("-acceptstalefeeestimates", strprintf("Read fee estimates even if they are stale (%sdefault: %u) fee estimates are considered stale if they are %s hours old", "regtest only; ", DEFAULT_ACCEPT_STALE_FEE_ESTIMATES, Ticks<std::chrono::hours>(MAX_FILE_AGE)), ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::DEBUG_TEST);
    argsman.AddArg("-bytespersigop", strprintf("Equivalent bytes per sigop in transactions for relay and mining (default: %u)", DEFAULT_BYTES_PER_SIGOP), ArgsManager::ALLOW_ANY, OptionsCategory::NODE_RELAY);
    argsman.AddArg("-datacarrier", strprintf("Relay and mine data carrier transactions (default: %u)", DEFAULT_ACCEPT_DATACARRIER), ArgsManager::ALLOW_ANY, OptionsCategory::NODE_RELAY);
    argsman.AddArg("-datacarriersize",
                   strprintf("Relay and mine transactions whose data-carrying raw scriptPubKey "
                             "is of this size or less (default: %u)",
                             MAX_OP_RETURN_RELAY),
                   ArgsManager::ALLOW_ANY, OptionsCategory::NODE_RELAY);
    argsman.AddArg("-mempoolfullrbf", strprintf("Accept transaction replace-by-fee without requiring replaceability signaling (default: %u)", DEFAULT_MEMPOOL_FULL_RBF), ArgsManager::ALLOW_ANY, OptionsCategory::NODE_RELAY);
    argsman.AddArg("-permitbaremultisig", strprintf("Relay non-P2SH multisig (default: %u)", DEFAULT_PERMIT_BAREMULTISIG), ArgsManager::ALLOW_ANY,
                   OptionsCategory::NODE_RELAY);
    argsman.AddArg("-minrelaytxfee=<amt>", strprintf("Fees (in %s/kvB) smaller than this are considered zero fee for relaying, mining and transaction creation (default: %s)",
        CURRENCY_UNIT, FormatMoney(DEFAULT_MIN_RELAY_TX_FEE)), ArgsManager::ALLOW_ANY, OptionsCategory::NODE_RELAY);
    argsman.AddArg("-whitelistforcerelay", strprintf("Add 'forcerelay' permission to whitelisted inbound peers with default permissions. This will relay transactions even if the transactions were already in the mempool. (default: %d)", DEFAULT_WHITELISTFORCERELAY), ArgsManager::ALLOW_ANY, OptionsCategory::NODE_RELAY);
    argsman.AddArg("-whitelistrelay", strprintf("Add 'relay' permission to whitelisted inbound peers with default permissions. This will accept relayed transactions even when not relaying transactions (default: %d)", DEFAULT_WHITELISTRELAY), ArgsManager::ALLOW_ANY, OptionsCategory::NODE_RELAY);


    argsman.AddArg("-blockmaxweight=<n>", strprintf("Set maximum BIP141 block weight (default: %d)", DEFAULT_BLOCK_MAX_WEIGHT), ArgsManager::ALLOW_ANY, OptionsCategory::BLOCK_CREATION);
    argsman.AddArg("-blockmintxfee=<amt>", strprintf("Set lowest fee rate (in %s/kvB) for transactions to be included in block creation. (default: %s)", CURRENCY_UNIT, FormatMoney(DEFAULT_BLOCK_MIN_TX_FEE)), ArgsManager::ALLOW_ANY, OptionsCategory::BLOCK_CREATION);
    argsman.AddArg("-blockversion=<n>", "Override block version to test forking scenarios", ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::BLOCK_CREATION);

    argsman.AddArg("-rest", strprintf("Accept public REST requests (default: %u)", DEFAULT_REST_ENABLE), ArgsManager::ALLOW_ANY, OptionsCategory::RPC);
    argsman.AddArg("-rpcallowip=<ip>", "Allow JSON-RPC connections from specified source. Valid values for <ip> are a single IP (e.g. 1.2.3.4), a network/netmask (e.g. 1.2.3.4/255.255.255.0), a network/CIDR (e.g. 1.2.3.4/24), all ipv4 (0.0.0.0/0), or all ipv6 (::/0). This option can be specified multiple times", ArgsManager::ALLOW_ANY, OptionsCategory::RPC);
    argsman.AddArg("-rpcauth=<userpw>", "Username and HMAC-SHA-256 hashed password for JSON-RPC connections. The field <userpw> comes in the format: <USERNAME>:<SALT>$<HASH>. A canonical python script is included in share/rpcauth. The client then connects normally using the rpcuser=<USERNAME>/rpcpassword=<PASSWORD> pair of arguments. This option can be specified multiple times", ArgsManager::ALLOW_ANY | ArgsManager::SENSITIVE, OptionsCategory::RPC);
    argsman.AddArg("-rpcbind=<addr>[:port]", "Bind to given address to listen for JSON-RPC connections. Do not expose the RPC server to untrusted networks such as the public internet! This option is ignored unless -rpcallowip is also passed. Port is optional and overrides -rpcport. Use [host]:port notation for IPv6. This option can be specified multiple times (default: 127.0.0.1 and ::1 i.e., localhost)", ArgsManager::ALLOW_ANY | ArgsManager::NETWORK_ONLY, OptionsCategory::RPC);
    argsman.AddArg("-rpcdoccheck", strprintf("Throw a non-fatal error at runtime if the documentation for an RPC is incorrect (default: %u)", DEFAULT_RPC_DOC_CHECK), ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::RPC);
    argsman.AddArg("-rpccookiefile=<loc>", "Location of the auth cookie. Relative paths will be prefixed by a net-specific datadir location. (default: data dir)", ArgsManager::ALLOW_ANY, OptionsCategory::RPC);
    argsman.AddArg("-rpcpassword=<pw>", "Password for JSON-RPC connections", ArgsManager::ALLOW_ANY | ArgsManager::SENSITIVE, OptionsCategory::RPC);
    argsman.AddArg("-rpcport=<port>", strprintf("Listen for JSON-RPC connections on <port> (default: %u, testnet: %u, signet: %u, regtest: %u, blsctregtest: %u)", defaultBaseParams->RPCPort(), testnetBaseParams->RPCPort(), signetBaseParams->RPCPort(), regtestBaseParams->RPCPort(), blsctRegtestBaseParams->RPCPort()), ArgsManager::ALLOW_ANY | ArgsManager::NETWORK_ONLY, OptionsCategory::RPC);
    argsman.AddArg("-rpcservertimeout=<n>", strprintf("Timeout during HTTP requests (default: %d)", DEFAULT_HTTP_SERVER_TIMEOUT), ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::RPC);
    argsman.AddArg("-rpcthreads=<n>", strprintf("Set the number of threads to service RPC calls (default: %d)", DEFAULT_HTTP_THREADS), ArgsManager::ALLOW_ANY, OptionsCategory::RPC);
    argsman.AddArg("-rpcuser=<user>", "Username for JSON-RPC connections", ArgsManager::ALLOW_ANY | ArgsManager::SENSITIVE, OptionsCategory::RPC);
    argsman.AddArg("-rpcwhitelist=<whitelist>", "Set a whitelist to filter incoming RPC calls for a specific user. The field <whitelist> comes in the format: <USERNAME>:<rpc 1>,<rpc 2>,...,<rpc n>. If multiple whitelists are set for a given user, they are set-intersected. See -rpcwhitelistdefault documentation for information on default whitelist behavior.", ArgsManager::ALLOW_ANY, OptionsCategory::RPC);
    argsman.AddArg("-rpcwhitelistdefault", "Sets default behavior for rpc whitelisting. Unless rpcwhitelistdefault is set to 0, if any -rpcwhitelist is set, the rpc server acts as if all rpc users are subject to empty-unless-otherwise-specified whitelists. If rpcwhitelistdefault is set to 1 and no -rpcwhitelist is set, rpc server acts as if all rpc users are subject to empty whitelists.", ArgsManager::ALLOW_ANY, OptionsCategory::RPC);
    argsman.AddArg("-rpcworkqueue=<n>", strprintf("Set the depth of the work queue to service RPC calls (default: %d)", DEFAULT_HTTP_WORKQUEUE), ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::RPC);
    argsman.AddArg("-server", "Accept command line and JSON-RPC commands", ArgsManager::ALLOW_ANY, OptionsCategory::RPC);

#if HAVE_DECL_FORK
    argsman.AddArg("-daemon", strprintf("Run in the background as a daemon and accept commands (default: %d)", DEFAULT_DAEMON), ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-daemonwait", strprintf("Wait for initialization to be finished before exiting. This implies -daemon (default: %d)", DEFAULT_DAEMONWAIT), ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
#else
    hidden_args.emplace_back("-daemon");
    hidden_args.emplace_back("-daemonwait");
#endif

    argsman.AddArg("-dandelion", strprintf("Use Dandelion++ for tx network propagation (default: %d)", DEFAULT_DANDELION_ENABLED), ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);

    // Add the hidden options
    argsman.AddHiddenArgs(hidden_args);
}

static bool fHaveGenesis = false;
static GlobalMutex g_genesis_wait_mutex;
static std::condition_variable g_genesis_wait_cv;

static void BlockNotifyGenesisWait(const CBlockIndex* pBlockIndex)
{
    if (pBlockIndex != nullptr) {
        {
            LOCK(g_genesis_wait_mutex);
            fHaveGenesis = true;
        }
        g_genesis_wait_cv.notify_all();
    }
}

#if HAVE_SYSTEM
static void StartupNotify(const ArgsManager& args)
{
    std::string cmd = args.GetArg("-startupnotify", "");
    if (!cmd.empty()) {
        std::thread t(runCommand, cmd);
        t.detach(); // thread runs free
    }
}
#endif

static bool AppInitServers(NodeContext& node)
{
    const ArgsManager& args = *Assert(node.args);
    RPCServer::OnStarted(&OnRPCStarted);
    RPCServer::OnStopped(&OnRPCStopped);
    if (!InitHTTPServer(*Assert(node.shutdown))) {
        return false;
    }
    StartRPC();
    node.rpc_interruption_point = RpcInterruptionPoint;
    if (!StartHTTPRPC(&node))
        return false;
    if (args.GetBoolArg("-rest", DEFAULT_REST_ENABLE)) StartREST(&node);
    StartHTTPServer();
    return true;
}

// Parameter interaction based on rules
void InitParameterInteraction(ArgsManager& args)
{
    // when specifying an explicit binding address, you want to listen on it
    // even when -connect or -proxy is specified
    if (args.IsArgSet("-bind")) {
        if (args.SoftSetBoolArg("-listen", true))
            LogPrintf("%s: parameter interaction: -bind set -> setting -listen=1\n", __func__);
    }
    if (args.IsArgSet("-whitebind")) {
        if (args.SoftSetBoolArg("-listen", true))
            LogPrintf("%s: parameter interaction: -whitebind set -> setting -listen=1\n", __func__);
    }
    if (args.IsArgSet("-p2pwsbind")) {
        if (args.SoftSetBoolArg("-listen", true))
            LogPrintf("%s: parameter interaction: -p2pwsbind set -> setting -listen=1\n", __func__);
    }

    if (args.IsArgSet("-connect") || args.GetIntArg("-maxconnections", DEFAULT_MAX_PEER_CONNECTIONS) <= 0) {
        // when only connecting to trusted nodes, do not seed via DNS, or listen by default
        if (args.SoftSetBoolArg("-dnsseed", false))
            LogPrintf("%s: parameter interaction: -connect or -maxconnections=0 set -> setting -dnsseed=0\n", __func__);
        if (args.SoftSetBoolArg("-listen", false))
            LogPrintf("%s: parameter interaction: -connect or -maxconnections=0 set -> setting -listen=0\n", __func__);
    }

    std::string proxy_arg = args.GetArg("-proxy", "");
    if (proxy_arg != "" && proxy_arg != "0") {
        // to protect privacy, do not listen by default if a default proxy server is specified
        if (args.SoftSetBoolArg("-listen", false))
            LogPrintf("%s: parameter interaction: -proxy set -> setting -listen=0\n", __func__);
        // to protect privacy, do not map ports when a proxy is set. The user may still specify -listen=1
        // to listen locally, so don't rely on this happening through -listen below.
        if (args.SoftSetBoolArg("-natpmp", false)) {
            LogPrintf("%s: parameter interaction: -proxy set -> setting -natpmp=0\n", __func__);
        }
        // to protect privacy, do not discover addresses by default
        if (args.SoftSetBoolArg("-discover", false))
            LogPrintf("%s: parameter interaction: -proxy set -> setting -discover=0\n", __func__);
    }

    if (!args.GetBoolArg("-listen", DEFAULT_LISTEN)) {
        // do not map ports or try to retrieve public IP when not listening (pointless)
        if (args.SoftSetBoolArg("-natpmp", false)) {
            LogPrintf("%s: parameter interaction: -listen=0 -> setting -natpmp=0\n", __func__);
        }
        if (args.SoftSetBoolArg("-discover", false))
            LogPrintf("%s: parameter interaction: -listen=0 -> setting -discover=0\n", __func__);
        if (args.SoftSetBoolArg("-listenonion", false))
            LogPrintf("%s: parameter interaction: -listen=0 -> setting -listenonion=0\n", __func__);
        if (args.SoftSetBoolArg("-i2pacceptincoming", false)) {
            LogPrintf("%s: parameter interaction: -listen=0 -> setting -i2pacceptincoming=0\n", __func__);
        }
    }

    if (args.IsArgSet("-externalip")) {
        // if an explicit public IP is specified, do not try to find others
        if (args.SoftSetBoolArg("-discover", false))
            LogPrintf("%s: parameter interaction: -externalip set -> setting -discover=0\n", __func__);
    }

    if (args.GetBoolArg("-blocksonly", DEFAULT_BLOCKSONLY)) {
        // disable whitelistrelay in blocksonly mode
        if (args.SoftSetBoolArg("-whitelistrelay", false))
            LogPrintf("%s: parameter interaction: -blocksonly=1 -> setting -whitelistrelay=0\n", __func__);
        // Reduce default mempool size in blocksonly mode to avoid unexpected resource usage
        if (args.SoftSetArg("-maxmempool", ToString(DEFAULT_BLOCKSONLY_MAX_MEMPOOL_SIZE_MB)))
            LogPrintf("%s: parameter interaction: -blocksonly=1 -> setting -maxmempool=%d\n", __func__, DEFAULT_BLOCKSONLY_MAX_MEMPOOL_SIZE_MB);
    }

    // A leaf's peers can tell that what it sends is its own, so each candidate
    // answer would show them a coin it owns.
    if (args.GetBoolArg("-p2pmsgleaf", p2pmsg::DEFAULT_LEAF_ENABLE)) {
        if (args.SoftSetBoolArg("-servecandidates", false))
            LogPrintf("%s: parameter interaction: -p2pmsgleaf=1 -> setting -servecandidates=0\n", __func__);
    }

    // Forcing relay from whitelisted hosts implies we will accept relays from them in the first place.
    if (args.GetBoolArg("-whitelistforcerelay", DEFAULT_WHITELISTFORCERELAY)) {
        if (args.SoftSetBoolArg("-whitelistrelay", true))
            LogPrintf("%s: parameter interaction: -whitelistforcerelay=1 -> setting -whitelistrelay=1\n", __func__);
    }
    if (args.IsArgSet("-onlynet")) {
        const auto onlynets = args.GetArgs("-onlynet");
        bool clearnet_reachable = std::any_of(onlynets.begin(), onlynets.end(), [](const auto& net) {
            const auto n = ParseNetwork(net);
            return n == NET_IPV4 || n == NET_IPV6;
        });
        if (!clearnet_reachable && args.SoftSetBoolArg("-dnsseed", false)) {
            LogPrintf("%s: parameter interaction: -onlynet excludes IPv4 and IPv6 -> setting -dnsseed=0\n", __func__);
        }
    }
}

/**
 * Initialize global loggers.
 *
 * Note that this is called very early in the process lifetime, so you should be
 * careful about what global state you rely on here.
 */
void InitLogging(const ArgsManager& args)
{
    init::SetLoggingOptions(args);
    init::LogPackageVersion();
}

namespace { // Variables internal to initialization process only

int nMaxConnections;
int nUserMaxConnections;
int nFD;
ServiceFlags nLocalServices = ServiceFlags(NODE_NETWORK_LIMITED | NODE_WITNESS);
int64_t peer_connect_timeout;
std::set<BlockFilterType> g_enabled_filter_types;

} // namespace

[[noreturn]] static void new_handler_terminate()
{
    // Rather than throwing std::bad-alloc if allocation fails, terminate
    // immediately to (try to) avoid chain corruption.
    // Since LogPrintf may itself allocate memory, set the handler directly
    // to terminate first.
    std::set_new_handler(std::terminate);
    LogPrintf("Error: Out of memory. Terminating.\n");

    // The log was successful, terminate now.
    std::terminate();
};

bool AppInitBasicSetup(const ArgsManager& args, std::atomic<int>& exit_status)
{
    // ********************************************************* Step 1: setup
#ifdef _MSC_VER
    // Turn off Microsoft heap dump noise
    _CrtSetReportMode(_CRT_WARN, _CRTDBG_MODE_FILE);
    _CrtSetReportFile(_CRT_WARN, CreateFileA("NUL", GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, 0));
    // Disable confusing "helpful" text message on abort, Ctrl-C
    _set_abort_behavior(0, _WRITE_ABORT_MSG | _CALL_REPORTFAULT);
#endif
#ifdef WIN32
    // Enable heap terminate-on-corruption
    HeapSetInformation(nullptr, HeapEnableTerminationOnCorruption, nullptr, 0);
#endif
    if (!SetupNetworking()) {
        return InitError(Untranslated("Initializing networking failed."));
    }

#ifndef WIN32
    // Clean shutdown on SIGTERM
    registerSignalHandler(SIGTERM, HandleSIGTERM);
    registerSignalHandler(SIGINT, HandleSIGTERM);

    // Reopen debug.log on SIGHUP
    registerSignalHandler(SIGHUP, HandleSIGHUP);

    // Ignore SIGPIPE, otherwise it will bring the daemon down if the client closes unexpectedly
    signal(SIGPIPE, SIG_IGN);
#else
    SetConsoleCtrlHandler(consoleCtrlHandler, true);
#endif

    std::set_new_handler(new_handler_terminate);

    return true;
}

bool AppInitParameterInteraction(const ArgsManager& args)
{
    const CChainParams& chainparams = Params();
    // ********************************************************* Step 2: parameter interactions

    // also see: InitParameterInteraction()

    // We removed checkpoints but keep the option to warn users who still have it in their config.
    if (args.IsArgSet("-checkpoints")) {
        InitWarning(_("Option '-checkpoints' is set but checkpoints were removed. This option has no effect."));
    }

    // Error if network-specific options (-addnode, -connect, etc) are
    // specified in default section of config file, but not overridden
    // on the command line or in this chain's section of the config file.
    ChainType chain = args.GetChainType();
    if (chain == ChainType::SIGNET) {
        // An empty challenge is what SigNetParams uses without
        // -signetchallenge. No block can satisfy it, so a node started that
        // way could never sync anything.
        if (chainparams.GetConsensus().signet_challenge.empty()) {
            return InitError(_("There is no default signet network yet: set -signetchallenge to the challenge of the signet to join."));
        }
        LogPrintf("Signet derived magic (message start): %s\n", HexStr(chainparams.MessageStart()));
    }
    bilingual_str errors;
    for (const auto& arg : args.GetUnsuitableSectionOnlyArgs()) {
        errors += strprintf(_("Config setting for %s only applied on %s network when in [%s] section.") + Untranslated("\n"), arg, ChainTypeToString(chain), ChainTypeToString(chain));
    }

    if (!errors.empty()) {
        return InitError(errors);
    }

    // Warn if unrecognized section name are present in the config file.
    bilingual_str warnings;
    for (const auto& section : args.GetUnrecognizedSections()) {
        warnings += strprintf(Untranslated("%s:%i ") + _("Section [%s] is not recognized.") + Untranslated("\n"), section.m_file, section.m_line, section.m_name);
    }

    if (!warnings.empty()) {
        InitWarning(warnings);
    }

    if (!fs::is_directory(args.GetBlocksDirPath())) {
        return InitError(strprintf(_("Specified blocks directory \"%s\" does not exist."), args.GetArg("-blocksdir", "")));
    }

    // parse and validate enabled filter types
    std::string blockfilterindex_value = args.GetArg("-blockfilterindex", DEFAULT_BLOCKFILTERINDEX);
    if (blockfilterindex_value == "" || blockfilterindex_value == "1") {
        g_enabled_filter_types = AllBlockFilterTypes();
    } else if (blockfilterindex_value != "0") {
        const std::vector<std::string> names = args.GetArgs("-blockfilterindex");
        for (const auto& name : names) {
            BlockFilterType filter_type;
            if (!BlockFilterTypeByName(name, filter_type)) {
                return InitError(strprintf(_("Unknown -blockfilterindex value %s."), name));
            }
            g_enabled_filter_types.insert(filter_type);
        }
    }

    // Signal NODE_P2P_V2 if BIP324 v2 transport is enabled.
    if (args.GetBoolArg("-v2transport", DEFAULT_V2_TRANSPORT)) {
        nLocalServices = ServiceFlags(nLocalServices | NODE_P2P_V2);
    }

    // Signal NODE_COMPACT_FILTERS if peerblockfilters and basic filters index are both enabled.
    if (args.GetBoolArg("-peerblockfilters", DEFAULT_PEERBLOCKFILTERS)) {
        if (g_enabled_filter_types.count(BlockFilterType::BASIC) != 1) {
            return InitError(_("Cannot set -peerblockfilters without -blockfilterindex."));
        }

        nLocalServices = ServiceFlags(nLocalServices | NODE_COMPACT_FILTERS);
    }

    // Signal NODE_OUTKEYS if peeroutkeys is enabled. Replies are built from the
    // block files, so every block must be kept.
    if (args.GetBoolArg("-peeroutkeys", DEFAULT_PEEROUTKEYS)) {
        if (args.GetIntArg("-prune", 0)) {
            return InitError(Untranslated("Cannot set -peeroutkeys together with -prune."));
        }
        nLocalServices = ServiceFlags(nLocalServices | NODE_OUTKEYS);
    }

    if (args.GetIntArg("-prune", 0)) {
        if (args.GetBoolArg("-txindex", DEFAULT_TXINDEX))
            return InitError(_("Prune mode is incompatible with -txindex."));
        if (args.GetBoolArg("-outindex", DEFAULT_OUTINDEX))
            return InitError(Untranslated("Prune mode is incompatible with -outindex."));
        if (args.GetBoolArg("-reindex-chainstate", false)) {
            return InitError(_("Prune mode is incompatible with -reindex-chainstate. Use full -reindex instead."));
        }
    }

    // If -forcednsseed is set to true, ensure -dnsseed has not been set to false
    if (args.GetBoolArg("-forcednsseed", DEFAULT_FORCEDNSSEED) && !args.GetBoolArg("-dnsseed", DEFAULT_DNSSEED)){
        return InitError(_("Cannot set -forcednsseed to true when setting -dnsseed to false."));
    }

    // -bind, -whitebind and -p2pwsbind can't be set when not listening
    const size_t ws_binds{args.GetArgs("-p2pwsbind").size()};
    size_t nUserBind = args.GetArgs("-bind").size() + args.GetArgs("-whitebind").size() + ws_binds;
    if (nUserBind != 0 && !args.GetBoolArg("-listen", DEFAULT_LISTEN)) {
        return InitError(Untranslated(ws_binds != 0 ? "Cannot set -bind, -whitebind or -p2pwsbind together with -listen=0" :
                                                      "Cannot set -bind or -whitebind together with -listen=0"));
    }

    // if listen=0, then disallow listenonion=1
    if (!args.GetBoolArg("-listen", DEFAULT_LISTEN) && args.GetBoolArg("-listenonion", DEFAULT_LISTEN_ONION)) {
        return InitError(Untranslated("Cannot set -listen=0 together with -listenonion=1"));
    }

    // A leaf is a way of taking part in p2pmsg, so it needs p2pmsg on
    if (args.GetBoolArg("-p2pmsgleaf", p2pmsg::DEFAULT_LEAF_ENABLE) && !args.GetBoolArg("-p2pmsg", p2pmsg::DEFAULT_P2PMSG_ENABLE)) {
        return InitError(Untranslated("Cannot set -p2pmsgleaf together with -p2pmsg=0."));
    }

    // Make sure enough file descriptors are available
    int nBind = std::max(nUserBind, size_t(1));
    nUserMaxConnections = args.GetIntArg("-maxconnections", DEFAULT_MAX_PEER_CONNECTIONS);
    nMaxConnections = std::max(nUserMaxConnections, 0);

    nFD = RaiseFileDescriptorLimit(nMaxConnections + MIN_CORE_FILEDESCRIPTORS + MAX_ADDNODE_CONNECTIONS + nBind + NUM_FDS_MESSAGE_CAPTURE);

#ifdef USE_POLL
    int fd_max = nFD;
#else
    int fd_max = FD_SETSIZE;
#endif
    // Trim requested connection counts, to fit into system limitations
    // <int> in std::min<int>(...) to work around FreeBSD compilation issue described in #2695
    nMaxConnections = std::max(std::min<int>(nMaxConnections, fd_max - nBind - MIN_CORE_FILEDESCRIPTORS - MAX_ADDNODE_CONNECTIONS - NUM_FDS_MESSAGE_CAPTURE), 0);
    if (nFD < MIN_CORE_FILEDESCRIPTORS)
        return InitError(_("Not enough file descriptors available."));
    nMaxConnections = std::min(nFD - MIN_CORE_FILEDESCRIPTORS - MAX_ADDNODE_CONNECTIONS - NUM_FDS_MESSAGE_CAPTURE, nMaxConnections);

    if (nMaxConnections < nUserMaxConnections)
        InitWarning(strprintf(_("Reducing -maxconnections from %d to %d, because of system limitations."), nUserMaxConnections, nMaxConnections));

    // ********************************************************* Step 3: parameter-to-internal-flags
    auto result = init::SetLoggingCategories(args);
    if (!result) return InitError(util::ErrorString(result));
    result = init::SetLoggingLevel(args);
    if (!result) return InitError(util::ErrorString(result));

    nConnectTimeout = args.GetIntArg("-timeout", DEFAULT_CONNECT_TIMEOUT);
    if (nConnectTimeout <= 0) {
        nConnectTimeout = DEFAULT_CONNECT_TIMEOUT;
    }

    peer_connect_timeout = args.GetIntArg("-peertimeout", DEFAULT_PEER_CONNECT_TIMEOUT);
    if (peer_connect_timeout <= 0) {
        return InitError(Untranslated("peertimeout must be a positive integer."));
    }

    // Sanity check argument for min fee for including tx in block
    // TODO: Harmonize which arguments need sanity checking and where that happens
    if (args.IsArgSet("-blockmintxfee")) {
        if (!ParseMoney(args.GetArg("-blockmintxfee", ""))) {
            return InitError(AmountErrMsg("blockmintxfee", args.GetArg("-blockmintxfee", "")));
        }
    }

    nBytesPerSigOp = args.GetIntArg("-bytespersigop", nBytesPerSigOp);

    if (!g_wallet_init_interface.ParameterInteraction()) return false;

    // Option to startup with mocktime set (used for regression testing):
    SetMockTime(args.GetIntArg("-mocktime", 0)); // SetMockTime(0) is a no-op

    if (args.GetBoolArg("-peerbloomfilters", DEFAULT_PEERBLOOMFILTERS))
        nLocalServices = ServiceFlags(nLocalServices | NODE_BLOOM);

    // Also report errors from parsing before daemonization
    {
        kernel::Notifications notifications{};
        ChainstateManager::Options chainman_opts_dummy{
            .chainparams = chainparams,
            .datadir = args.GetDataDirNet(),
            .notifications = notifications,
        };
        auto chainman_result{ApplyArgsManOptions(args, chainman_opts_dummy)};
        if (!chainman_result) {
            return InitError(util::ErrorString(chainman_result));
        }
        BlockManager::Options blockman_opts_dummy{
            .chainparams = chainman_opts_dummy.chainparams,
            .blocks_dir = args.GetBlocksDirPath(),
            .notifications = chainman_opts_dummy.notifications,
        };
        auto blockman_result{ApplyArgsManOptions(args, blockman_opts_dummy)};
        if (!blockman_result) {
            return InitError(util::ErrorString(blockman_result));
        }
    }

    return true;
}

static bool LockDataDirectory(bool probeOnly)
{
    // Make sure only a single Bitcoin process is using the data directory.
    const fs::path& datadir = gArgs.GetDataDirNet();
    switch (util::LockDirectory(datadir, ".lock", probeOnly)) {
    case util::LockResult::ErrorWrite:
        return InitError(strprintf(_("Cannot write to data directory '%s'; check permissions."), fs::PathToString(datadir)));
    case util::LockResult::ErrorLock:
        return InitError(strprintf(_("Cannot obtain a lock on data directory %s. %s is probably already running."), fs::PathToString(datadir), PACKAGE_NAME));
    case util::LockResult::Success: return true;
    } // no default case, so the compiler can warn about missing cases
    assert(false);
}

bool AppInitSanityChecks(const kernel::Context& kernel)
{
    // ********************************************************* Step 4: sanity checks
    auto result{kernel::SanityChecks(kernel)};
    if (!result) {
        InitError(util::ErrorString(result));
        return InitError(strprintf(_("Initialization sanity check failed. %s is shutting down."), PACKAGE_NAME));
    }

    // Probe the data directory lock to give an early error message, if possible
    // We cannot hold the data directory lock here, as the forking for daemon() hasn't yet happened,
    // and a fork will cause weird behavior to it.
    return LockDataDirectory(true);
}

bool AppInitLockDataDirectory()
{
    // After daemonization get the data directory lock again and hold on to it until exit
    // This creates a slight window for a race condition to happen, however this condition is harmless: it
    // will at most make us exit without printing a message to console.
    if (!LockDataDirectory(false)) {
        // Detailed error printed inside LockDataDirectory
        return false;
    }
    return true;
}

bool AppInitInterfaces(NodeContext& node)
{
    node.chain = node.init->makeChain();
    return true;
}

/**
 * Port of a ws:// or wss:// URL: the explicit one, else the scheme default.
 * Returns std::nullopt for anything that is not a well-formed ws(s) URL,
 * including an explicit port 0 or an empty port (SplitHostPort rejects both),
 * so "ws://host:0" is an error rather than a silent fall back to port 80.
 */
static std::optional<uint16_t> WsUrlPort(const std::string& url)
{
    std::string rest;
    uint16_t default_port;
    if (url.starts_with("wss://")) {
        rest = url.substr(6);
        default_port = 443;
    } else if (url.starts_with("ws://")) {
        rest = url.substr(5);
        default_port = 80;
    } else {
        return std::nullopt;
    }
    const std::string authority{rest.substr(0, rest.find_first_of("/?#"))};
    uint16_t port{0};
    std::string host;
    if (authority.empty() || !SplitHostPort(authority, port, host) || host.empty()) return std::nullopt;
    return port != 0 ? port : default_port;
}

bool AppInitMain(NodeContext& node)
{
    const ArgsManager& args = *Assert(node.args);
    const CChainParams& chainparams = Params();

    auto opt_max_upload = ParseByteUnits(args.GetArg("-maxuploadtarget", DEFAULT_MAX_UPLOAD_TARGET), ByteUnit::M);
    if (!opt_max_upload) {
        return InitError(strprintf(_("Unable to parse -maxuploadtarget: '%s'"), args.GetArg("-maxuploadtarget", "")));
    }

    // ********************************************************* Step 4a: application initialization
    if (!CreatePidFile(args)) {
        // Detailed error printed inside CreatePidFile().
        return false;
    }
    if (!init::StartLogging(args)) {
        // Detailed error printed inside StartLogging().
        return false;
    }

    LogPrintf("Using at most %i automatic connections (%i file descriptors available)\n", nMaxConnections, nFD);

    // Warn about relative -datadir path.
    if (args.IsArgSet("-datadir") && !args.GetPathArg("-datadir").is_absolute()) {
        LogPrintf("Warning: relative datadir option '%s' specified, which will be interpreted relative to the "
                  "current working directory '%s'. This is fragile, because if Navio is started in the future "
                  "from a different location, it will be unable to locate the current data files. There could "
                  "also be data loss if Navio is started while in a temporary directory.\n",
                  args.GetArg("-datadir", ""), fs::PathToString(fs::current_path()));
    }

    ValidationCacheSizes validation_cache_sizes{};
    ApplyArgsManOptions(args, validation_cache_sizes);
    if (!InitSignatureCache(validation_cache_sizes.signature_cache_bytes)
        || !InitScriptExecutionCache(validation_cache_sizes.script_execution_cache_bytes))
    {
        return InitError(strprintf(_("Unable to allocate memory for -maxsigcachesize: '%s' MiB"), args.GetIntArg("-maxsigcachesize", DEFAULT_MAX_SIG_CACHE_BYTES >> 20)));
    }

    assert(!node.scheduler);
    node.scheduler = std::make_unique<CScheduler>();

    // Start the lightweight task scheduler thread
    node.scheduler->m_service_thread = std::thread(util::TraceThread, "scheduler", [&] { node.scheduler->serviceQueue(); });

    // Gather some entropy once per minute.
    node.scheduler->scheduleEvery([] {
        RandAddPeriodic();
    },
                                  std::chrono::minutes{1});

    if (args.GetBoolArg("-logratelimit", BCLog::DEFAULT_LOGRATELIMIT)) {
        LogInstance().SetRateLimiting(BCLog::LogRateLimiter::Create(
            [&scheduler = *node.scheduler](auto func, auto window) { scheduler.scheduleEvery(std::move(func), window); },
            BCLog::RATELIMIT_MAX_BYTES,
            BCLog::RATELIMIT_WINDOW));
    } else {
        LogInfo("Log rate limiting disabled\n");
    }

    // Check disk space every 5 minutes to avoid db corruption.
    node.scheduler->scheduleEvery([&args, &node]{
        constexpr uint64_t min_disk_space = 50 << 20; // 50 MB
        if (!CheckDiskSpace(args.GetBlocksDirPath(), min_disk_space)) {
            LogPrintf("Shutting down due to lack of disk space!\n");
            if (!(*Assert(node.shutdown))()) {
                LogPrintf("Error: failed to send shutdown signal after disk space check\n");
            }
        }
    }, std::chrono::minutes{5});

    GetMainSignals().RegisterBackgroundSignalScheduler(*node.scheduler);

    // Create client interfaces for wallets that are supposed to be loaded
    // according to -wallet and -disablewallet options. This only constructs
    // the interfaces, it doesn't load wallet data. Wallets actually get loaded
    // when load() and start() interface methods are called below.
    g_wallet_init_interface.Construct(node);

    /* Register RPC commands regardless of -server setting so they will be
     * available in the GUI RPC console even if external calls are disabled.
     */
    RegisterAllCoreRPCCommands(tableRPC);
    for (const auto& client : node.chain_clients) {
        client->registerRpcs();
    }
#if ENABLE_ZMQ
    RegisterZMQRPCCommands(tableRPC);
#endif

    /* Start the RPC server already.  It will be started in "warmup" mode
     * and not really process calls already (but it will signify connections
     * that the server is there and will be ready later).  Warmup mode will
     * be disabled when initialisation is finished.
     */
    if (args.GetBoolArg("-server", false)) {
        uiInterface.InitMessage_connect(SetRPCWarmupStatus);
        if (!AppInitServers(node))
            return InitError(_("Unable to start HTTP server. See debug log for details."));
    }

    // ********************************************************* Step 5: verify wallet database integrity
    for (const auto& client : node.chain_clients) {
        if (!client->verify()) {
            return false;
        }
    }

    // ********************************************************* Step 6: network initialization
    // Note that we absolutely cannot open any actual connections
    // until the very end ("start node") as the UTXO/block state
    // is not yet setup and may end up being set up twice if we
    // need to reindex later.

    fListen = args.GetBoolArg("-listen", DEFAULT_LISTEN);
    fDiscover = args.GetBoolArg("-discover", true);

    PeerManager::Options peerman_opts{};
    ApplyArgsManOptions(args, peerman_opts);

    // WebSocket listener announcement (NODE_P2P_WS + wsendpoint). The port is
    // the public one: from -p2pwsexternal when proxied, else the first
    // -p2pwsbind that is not loopback-only, else (-p2pws) the first regular
    // P2P listener that is not loopback-only.
    const bool ws_on_p2p_port{args.GetBoolArg("-p2pws", DEFAULT_P2P_WS) && args.GetBoolArg("-listen", DEFAULT_LISTEN)};
    if (args.IsArgSet("-p2pwsbind") || ws_on_p2p_port) {
        const uint16_t default_ws_port =
            static_cast<uint16_t>(args.GetIntArg("-port", Params().GetDefaultPort()));
        const std::string ws_external{args.GetArg("-p2pwsexternal", "")};
        if (!ws_external.empty()) {
            const auto port{WsUrlPort(ws_external)};
            if (!port || ws_external.size() > MAX_WS_URL_LENGTH) {
                return InitError(strprintf(_("Invalid -p2pwsexternal URL: '%s' (expected ws://host[:port][/path] or wss://...)"), ws_external));
            }
            peerman_opts.ws_port = *port;
            peerman_opts.ws_url = ws_external;
        } else {
            for (const std::string& bind_arg : args.GetArgs("-p2pwsbind")) {
                const std::optional<CService> bind_addr{Lookup(bind_arg, default_ws_port, /*fAllowLookup=*/false)};
                if (bind_addr && (bind_addr->IsBindAny() || !bind_addr->IsLocal())) {
                    peerman_opts.ws_port = bind_addr->GetPort();
                    break;
                }
            }
            if (peerman_opts.ws_port == 0 && ws_on_p2p_port) {
                // Only listeners that offer WebSocket count: -bind (onion
                // ones are for Tor only) and -whitebind without permissions.
                // A -whitebind that grants any (noban included, whose port
                // GetListenPort() never advertises either) never sniffs.
                const bool bind_on_any{args.GetArgs("-bind").empty() && args.GetArgs("-whitebind").empty()};
                std::vector<CService> p2p_binds;
                for (const std::string& bind_arg : args.GetArgs("-bind")) {
                    const auto eq{bind_arg.rfind('=')};
                    if (eq != std::string::npos && bind_arg.substr(eq + 1) == "onion") continue; // Tor only
                    if (auto bind_addr{Lookup(bind_arg.substr(0, eq), default_ws_port, /*fAllowLookup=*/false)}) p2p_binds.push_back(*bind_addr);
                }
                for (const std::string& whitebind_arg : args.GetArgs("-whitebind")) {
                    NetWhitebindPermissions whitebind;
                    bilingual_str error;
                    if (!NetWhitebindPermissions::TryParse(whitebind_arg, whitebind, error)) continue;
                    if (whitebind.m_flags == NetPermissionFlags::None) {
                        p2p_binds.push_back(whitebind.m_service);
                    } else {
                        peerman_opts.ws_excluded_binds.push_back(whitebind.m_service);
                    }
                }
                if (bind_on_any) {
                    peerman_opts.ws_port = default_ws_port;
                } else {
                    for (const CService& bind_addr : p2p_binds) {
                        if (bind_addr.IsBindAny() || !bind_addr.IsLocal()) {
                            peerman_opts.ws_port = bind_addr.GetPort();
                            break;
                        }
                    }
                }
                // The endpoint is the P2P port itself, so announce the port
                // of the address we advertise to each peer (-externalip,
                // NAT-PMP), falling back to the listener's.
                peerman_opts.ws_port_is_p2p_port = peerman_opts.ws_port != 0;
            }
            if (peerman_opts.ws_port == 0) {
                LogPrintf("No WebSocket listener on a non-loopback address and -p2pwsexternal is unset; not advertising NODE_P2P_WS\n");
            }
        }
        if (!ws_external.empty() && !args.IsArgSet("-p2pwsbind")) {
            // -p2pwsexternal then names a reverse proxy in front of the P2P
            // port. Its connections come from the proxy's address, typically
            // loopback, where two things can refuse them.
            for (const std::string& net : args.GetArgs("-whitelist")) {
                NetWhitelistPermissions subnet;
                bilingual_str error;
                if (!NetWhitelistPermissions::TryParse(net, subnet, error)) continue;
                if (subnet.m_flags == NetPermissionFlags::None) continue;
                if (subnet.m_subnet.Match(LookupNumeric("127.0.0.1")) || subnet.m_subnet.Match(LookupNumeric("::1"))) {
                    InitWarning(strprintf(_("-whitelist=%s grants permissions to loopback, and WebSocket is never accepted on the P2P port from such an address, so a reverse proxy on this machine for -p2pwsexternal cannot reach it. Use -p2pwsbind for the proxy."), net));
                    break;
                }
            }
            if (!args.GetBoolArg("-p2pwsallowlocalorigin", DEFAULT_P2P_WS_ALLOW_LOCAL_ORIGIN)) {
                LogPrintf("Note: browser WebSocket connections that a reverse proxy forwards to the P2P port from a loopback or private address are refused unless -p2pwsallowlocalorigin is set (or use -p2pwsbind)\n");
            }
        }
        if (peerman_opts.ws_port != 0) {
            nLocalServices = ServiceFlags(nLocalServices | NODE_P2P_WS);
        }
    } else if (args.IsArgSet("-p2pwsexternal")) {
        return InitError(Untranslated("-p2pwsexternal requires -p2pwsbind, or -p2pws with -listen"));
    }

    {

        // Read asmap file if configured
        std::vector<bool> asmap;
        if (args.IsArgSet("-asmap")) {
            fs::path asmap_path = args.GetPathArg("-asmap", DEFAULT_ASMAP_FILENAME);
            if (!asmap_path.is_absolute()) {
                asmap_path = args.GetDataDirNet() / asmap_path;
            }
            if (!fs::exists(asmap_path)) {
                InitError(strprintf(_("Could not find asmap file %s"), fs::quoted(fs::PathToString(asmap_path))));
                return false;
            }
            asmap = DecodeAsmap(asmap_path);
            if (asmap.size() == 0) {
                InitError(strprintf(_("Could not parse asmap file %s"), fs::quoted(fs::PathToString(asmap_path))));
                return false;
            }
            const uint256 asmap_version = (HashWriter{} << asmap).GetHash();
            LogPrintf("Using asmap version %s for IP bucketing\n", asmap_version.ToString());
        } else {
            LogPrintf("Using /16 prefix for IP bucketing\n");
        }

        // Initialize netgroup manager
        assert(!node.netgroupman);
        node.netgroupman = std::make_unique<NetGroupManager>(std::move(asmap));

        // Initialize addrman
        assert(!node.addrman);
        uiInterface.InitMessage(_("Loading P2P addresses…").translated);
        auto addrman{LoadAddrman(*node.netgroupman, args)};
        if (!addrman) return InitError(util::ErrorString(addrman));
        node.addrman = std::move(*addrman);
    }

    assert(!node.banman);
    node.banman = std::make_unique<BanMan>(args.GetDataDirNet() / "banlist", &uiInterface, args.GetIntArg("-bantime", DEFAULT_MISBEHAVING_BANTIME));
    assert(!node.connman);
    node.connman = std::make_unique<CConnman>(GetRand<uint64_t>(),
                                              GetRand<uint64_t>(),
                                              *node.addrman, *node.netgroupman, chainparams, args.GetBoolArg("-networkactive", true));

    assert(!node.fee_estimator);
    // Don't initialize fee estimation with old data if we don't relay transactions,
    // as they would never get updated.
    if (!peerman_opts.ignore_incoming_txs) {
        bool read_stale_estimates = args.GetBoolArg("-acceptstalefeeestimates", DEFAULT_ACCEPT_STALE_FEE_ESTIMATES);
        if (read_stale_estimates && (chainparams.GetChainType() != ChainType::REGTEST)) {
            return InitError(strprintf(_("acceptstalefeeestimates is not supported on %s chain."), chainparams.GetChainTypeString()));
        }
        node.fee_estimator = std::make_unique<CBlockPolicyEstimator>(FeeestPath(args), read_stale_estimates);

        // Flush estimates to disk periodically
        CBlockPolicyEstimator* fee_estimator = node.fee_estimator.get();
        node.scheduler->scheduleEvery([fee_estimator] { fee_estimator->FlushFeeEstimates(); }, FEE_FLUSH_INTERVAL);
        RegisterValidationInterface(fee_estimator);
    }

    // Check port numbers
    for (const std::string port_option : {
        "-port",
        "-rpcport",
    }) {
        if (args.IsArgSet(port_option)) {
            const std::string port = args.GetArg(port_option, "");
            uint16_t n;
            if (!ParseUInt16(port, &n) || n == 0) {
                return InitError(InvalidPortErrMsg(port_option, port));
            }
        }
    }

    for (const std::string port_option : {
        "-i2psam",
        "-onion",
        "-proxy",
        "-rpcbind",
        "-torcontrol",
        "-whitebind",
        "-zmqpubhashblock",
        "-zmqpubhashtx",
        "-zmqpubrawblock",
        "-zmqpubrawtx",
        "-zmqpubsequence",
    }) {
        for (const std::string& socket_addr : args.GetArgs(port_option)) {
            std::string host_out;
            uint16_t port_out{0};
            if (!SplitHostPort(socket_addr, port_out, host_out)) {
                return InitError(InvalidPortErrMsg(port_option, socket_addr));
            }
        }
    }

    for (const std::string& socket_addr : args.GetArgs("-bind")) {
        std::string host_out;
        uint16_t port_out{0};
        std::string bind_socket_addr = socket_addr.substr(0, socket_addr.rfind('='));
        if (!SplitHostPort(bind_socket_addr, port_out, host_out)) {
            return InitError(InvalidPortErrMsg("-bind", socket_addr));
        }
    }

    for (const std::string& socket_addr : args.GetArgs("-p2pwsbind")) {
        std::string host_out;
        uint16_t port_out{0};
        if (!SplitHostPort(socket_addr, port_out, host_out)) {
            return InitError(InvalidPortErrMsg("-p2pwsbind", socket_addr));
        }
    }

    // sanitize comments per BIP-0014, format user agent and check total size
    std::vector<std::string> uacomments;
    for (const std::string& cmt : args.GetArgs("-uacomment")) {
        if (cmt != SanitizeString(cmt, SAFE_CHARS_UA_COMMENT))
            return InitError(strprintf(_("User Agent comment (%s) contains unsafe characters."), cmt));
        uacomments.push_back(cmt);
    }
    strSubVersion = FormatSubVersion(CLIENT_NAME, FormatFullVersion(), uacomments);
    if (strSubVersion.size() > MAX_SUBVERSION_LENGTH) {
        return InitError(strprintf(_("Total length of network version string (%i) exceeds maximum length (%i). Reduce the number or size of uacomments."),
            strSubVersion.size(), MAX_SUBVERSION_LENGTH));
    }

    if (args.IsArgSet("-onlynet")) {
        g_reachable_nets.RemoveAll();
        for (const std::string& snet : args.GetArgs("-onlynet")) {
            enum Network net = ParseNetwork(snet);
            if (net == NET_UNROUTABLE)
                return InitError(strprintf(_("Unknown network specified in -onlynet: '%s'"), snet));
            g_reachable_nets.Add(net);
        }
    }

    if (!args.IsArgSet("-cjdnsreachable")) {
        if (args.IsArgSet("-onlynet") && g_reachable_nets.Contains(NET_CJDNS)) {
            return InitError(
                _("Outbound connections restricted to CJDNS (-onlynet=cjdns) but "
                  "-cjdnsreachable is not provided"));
        }
        g_reachable_nets.Remove(NET_CJDNS);
    }
    // Now g_reachable_nets.Contains(NET_CJDNS) is true if:
    // 1. -cjdnsreachable is given and
    // 2.1. -onlynet is not given or
    // 2.2. -onlynet=cjdns is given

    // Requesting DNS seeds entails connecting to IPv4/IPv6, which -onlynet options may prohibit:
    // If -dnsseed=1 is explicitly specified, abort. If it's left unspecified by the user, we skip
    // the DNS seeds by adjusting -dnsseed in InitParameterInteraction.
    if (args.GetBoolArg("-dnsseed") == true && !g_reachable_nets.Contains(NET_IPV4) && !g_reachable_nets.Contains(NET_IPV6)) {
        return InitError(strprintf(_("Incompatible options: -dnsseed=1 was explicitly specified, but -onlynet forbids connections to IPv4/IPv6")));
    };

    // Check for host lookup allowed before parsing any network related parameters
    fNameLookup = args.GetBoolArg("-dns", DEFAULT_NAME_LOOKUP);

    Proxy onion_proxy;

    bool proxyRandomize = args.GetBoolArg("-proxyrandomize", DEFAULT_PROXYRANDOMIZE);
    // -proxy sets a proxy for all outgoing network traffic
    // -noproxy (or -proxy=0) as well as the empty string can be used to not set a proxy, this is the default
    std::string proxyArg = args.GetArg("-proxy", "");
    if (proxyArg != "" && proxyArg != "0") {
        const std::optional<CService> proxyAddr{Lookup(proxyArg, 9050, fNameLookup)};
        if (!proxyAddr.has_value()) {
            return InitError(strprintf(_("Invalid -proxy address or hostname: '%s'"), proxyArg));
        }

        Proxy addrProxy = Proxy(proxyAddr.value(), proxyRandomize);
        if (!addrProxy.IsValid())
            return InitError(strprintf(_("Invalid -proxy address or hostname: '%s'"), proxyArg));

        SetProxy(NET_IPV4, addrProxy);
        SetProxy(NET_IPV6, addrProxy);
        SetProxy(NET_CJDNS, addrProxy);
        SetNameProxy(addrProxy);
        onion_proxy = addrProxy;
    }

    const bool onlynet_used_with_onion{args.IsArgSet("-onlynet") && g_reachable_nets.Contains(NET_ONION)};

    // -onion can be used to set only a proxy for .onion, or override normal proxy for .onion addresses
    // -noonion (or -onion=0) disables connecting to .onion entirely
    // An empty string is used to not override the onion proxy (in which case it defaults to -proxy set above, or none)
    std::string onionArg = args.GetArg("-onion", "");
    if (onionArg != "") {
        if (onionArg == "0") { // Handle -noonion/-onion=0
            onion_proxy = Proxy{};
            if (onlynet_used_with_onion) {
                return InitError(
                    _("Outbound connections restricted to Tor (-onlynet=onion) but the proxy for "
                      "reaching the Tor network is explicitly forbidden: -onion=0"));
            }
        } else {
            const std::optional<CService> addr{Lookup(onionArg, 9050, fNameLookup)};
            if (!addr.has_value() || !addr->IsValid()) {
                return InitError(strprintf(_("Invalid -onion address or hostname: '%s'"), onionArg));
            }
            onion_proxy = Proxy{addr.value(), proxyRandomize};
        }
    }

    if (onion_proxy.IsValid()) {
        SetProxy(NET_ONION, onion_proxy);
    } else {
        // If -listenonion is set, then we will (try to) connect to the Tor control port
        // later from the torcontrol thread and may retrieve the onion proxy from there.
        const bool listenonion_disabled{!args.GetBoolArg("-listenonion", DEFAULT_LISTEN_ONION)};
        if (onlynet_used_with_onion && listenonion_disabled) {
            return InitError(
                _("Outbound connections restricted to Tor (-onlynet=onion) but the proxy for "
                  "reaching the Tor network is not provided: none of -proxy, -onion or "
                  "-listenonion is given"));
        }
        g_reachable_nets.Remove(NET_ONION);
    }

    for (const std::string& strAddr : args.GetArgs("-externalip")) {
        const std::optional<CService> addrLocal{Lookup(strAddr, GetListenPort(), fNameLookup)};
        if (addrLocal.has_value() && addrLocal->IsValid())
            AddLocal(addrLocal.value(), LOCAL_MANUAL);
        else
            return InitError(ResolveErrMsg("externalip", strAddr));
    }

#if ENABLE_ZMQ
    g_zmq_notification_interface = CZMQNotificationInterface::Create(
        [&chainman = node.chainman](CBlock& block, const CBlockIndex& index) {
            assert(chainman);
            return chainman->m_blockman.ReadBlockFromDisk(block, index);
        });

    if (g_zmq_notification_interface) {
        RegisterValidationInterface(g_zmq_notification_interface.get());
    }
#endif

    // ********************************************************* Step 7: load block chain

    node.notifications = std::make_unique<KernelNotifications>(*Assert(node.shutdown), node.exit_status);
    ReadNotificationArgs(args, *node.notifications);
    fReindex = args.GetBoolArg("-reindex", false);
    bool fReindexChainState = args.GetBoolArg("-reindex-chainstate", false);
    ChainstateManager::Options chainman_opts{
        .chainparams = chainparams,
        .datadir = args.GetDataDirNet(),
        .adjusted_time_callback = GetAdjustedTime,
        .notifications = *node.notifications,
    };
    Assert(ApplyArgsManOptions(args, chainman_opts)); // no error can happen, already checked in AppInitParameterInteraction

    BlockManager::Options blockman_opts{
        .chainparams = chainman_opts.chainparams,
        .blocks_dir = args.GetBlocksDirPath(),
        .notifications = chainman_opts.notifications,
    };
    Assert(ApplyArgsManOptions(args, blockman_opts)); // no error can happen, already checked in AppInitParameterInteraction

    // cache size calculations
    CacheSizes cache_sizes = CalculateCacheSizes(args, g_enabled_filter_types.size());

    LogPrintf("Cache configuration:\n");
    LogPrintf("* Using %.1f MiB for block index database\n", cache_sizes.block_tree_db * (1.0 / 1024 / 1024));
    if (args.GetBoolArg("-txindex", DEFAULT_TXINDEX)) {
        LogPrintf("* Using %.1f MiB for transaction index database\n", cache_sizes.tx_index * (1.0 / 1024 / 1024));
    }
    if (args.GetBoolArg("-outindex", DEFAULT_OUTINDEX)) {
        LogPrintf("* Using %.1f MiB for output index database\n", cache_sizes.out_index * (1.0 / 1024 / 1024));
    }
    for (BlockFilterType filter_type : g_enabled_filter_types) {
        LogPrintf("* Using %.1f MiB for %s block filter index database\n",
                  cache_sizes.filter_index * (1.0 / 1024 / 1024), BlockFilterTypeName(filter_type));
    }
    LogPrintf("* Using %.1f MiB for chain state database\n", cache_sizes.coins_db * (1.0 / 1024 / 1024));

    assert(!node.mempool);
    assert(!node.chainman);

    CTxMemPool::Options mempool_opts{
        .check_ratio = 0,
    };
    auto result{ApplyArgsManOptions(args, chainparams, mempool_opts)};
    if (!result) {
        return InitError(util::ErrorString(result));
    }
    mempool_opts.check_ratio = std::clamp<int>(mempool_opts.check_ratio, 0, 1'000'000);

    int64_t descendant_limit_bytes = mempool_opts.limits.descendant_size_vbytes * 40;
    if (mempool_opts.max_size_bytes < 0 || mempool_opts.max_size_bytes < descendant_limit_bytes) {
        return InitError(strprintf(_("-maxmempool must be at least %d MB"), std::ceil(descendant_limit_bytes / 1'000'000.0)));
    }
    LogPrintf("* Using %.1f MiB for in-memory UTXO set (plus up to %.1f MiB of unused mempool space)\n", cache_sizes.coins * (1.0 / 1024 / 1024), mempool_opts.max_size_bytes * (1.0 / 1024 / 1024));

    // BLSCT fixed-base generator tables (on by default; the lib/bench/test
    // builds default them on without this since they never reach here). Set
    // before the chainstate loads, so the first block verified picks up the
    // config. Only -blsctfixedbase=0 turns it off.
    if (!args.GetBoolArg("-blsctfixedbase", true)) {
        bulletproofs_plus::FixedBaseCache::SetEnabled(false);
    } else {
        if (args.IsArgSet("-blsctfixedbaseprefix")) {
            bulletproofs_plus::FixedBaseCache::SetPrefix(static_cast<size_t>(std::max<int64_t>(0, args.GetIntArg("-blsctfixedbaseprefix", bulletproofs_plus::FixedBaseCache::DEFAULT_PREFIX))));
        }
        if (args.IsArgSet("-blsctfixedbasewin")) {
            bulletproofs_plus::FixedBaseCache::SetWinSize(static_cast<size_t>(std::clamp<int64_t>(args.GetIntArg("-blsctfixedbasewin", bulletproofs_plus::FixedBaseCache::DEFAULT_WIN_SIZE), FixedBaseWindow::MIN_WIN_SIZE, FixedBaseWindow::MAX_WIN_SIZE)));
        }
    }

    for (bool fLoaded = false; !fLoaded && !ShutdownRequested(node);) {
        node.mempool = std::make_unique<CTxMemPool>(mempool_opts);

        node.chainman = std::make_unique<ChainstateManager>(*Assert(node.shutdown), chainman_opts, blockman_opts);
        ChainstateManager& chainman = *node.chainman;

        // This is defined and set here instead of inline in validation.h to avoid a hard
        // dependency between validation and index/base, since the latter is not in
        // libnaviokernel.
        chainman.restart_indexes = [&node]() {
            LogPrintf("[snapshot] restarting indexes\n");

            // Drain the validation interface queue to ensure that the old indexes
            // don't have any pending work.
            SyncWithValidationInterfaceQueue();

            for (auto* index : node.indexes) {
                index->Interrupt();
                index->Stop();
                if (!(index->Init() && index->StartBackgroundSync())) {
                    LogPrintf("[snapshot] WARNING failed to restart index %s on snapshot chain\n", index->GetName());
                }
            }
        };

        node::ChainstateLoadOptions options;
        options.mempool = Assert(node.mempool.get());
        options.reindex = node::fReindex;
        options.reindex_chainstate = fReindexChainState;
        options.prune = chainman.m_blockman.IsPruneMode();
        options.check_blocks = args.GetIntArg("-checkblocks", DEFAULT_CHECKBLOCKS);
        options.check_level = args.GetIntArg("-checklevel", DEFAULT_CHECKLEVEL);
        options.require_full_verification = args.IsArgSet("-checkblocks") || args.IsArgSet("-checklevel");
        options.coins_error_cb = [] {
            uiInterface.ThreadSafeMessageBox(
                _("Error reading from database, shutting down."),
                "", CClientUIInterface::MSG_ERROR);
        };

        uiInterface.InitMessage(_("Loading block index…").translated);
        const auto load_block_index_start_time{SteadyClock::now()};
        auto catch_exceptions = [](auto&& f) {
            try {
                return f();
            } catch (const std::exception& e) {
                LogPrintf("%s\n", e.what());
                return std::make_tuple(node::ChainstateLoadStatus::FAILURE, _("Error opening block database"));
            }
        };
        auto [status, error] = catch_exceptions([&]{ return LoadChainstate(chainman, cache_sizes, options); });
        if (status == node::ChainstateLoadStatus::SUCCESS) {
            uiInterface.InitMessage(_("Verifying blocks…").translated);
            if (chainman.m_blockman.m_have_pruned && options.check_blocks > MIN_BLOCKS_TO_KEEP) {
                LogWarning("pruned datadir may not have more than %d blocks; only checking available blocks\n",
                                  MIN_BLOCKS_TO_KEEP);
            }
            std::tie(status, error) = catch_exceptions([&]{ return VerifyLoadedChainstate(chainman, options);});
            if (status == node::ChainstateLoadStatus::SUCCESS) {
                fLoaded = true;
                LogPrintf(" block index %15dms\n", Ticks<std::chrono::milliseconds>(SteadyClock::now() - load_block_index_start_time));
            }
        }

        if (status == node::ChainstateLoadStatus::FAILURE_FATAL || status == node::ChainstateLoadStatus::FAILURE_INCOMPATIBLE_DB || status == node::ChainstateLoadStatus::FAILURE_INSUFFICIENT_DBCACHE) {
            return InitError(error);
        }

        if (!fLoaded && !ShutdownRequested(node)) {
            // first suggest a reindex
            if (!options.reindex) {
                bool fRet = uiInterface.ThreadSafeQuestion(
                    error + Untranslated(".\n\n") + _("Do you want to rebuild the block database now?"),
                    error.original + ".\nPlease restart with -reindex or -reindex-chainstate to recover.",
                    "", CClientUIInterface::MSG_ERROR | CClientUIInterface::BTN_ABORT);
                if (fRet) {
                    fReindex = true;
                    if (!Assert(node.shutdown)->reset()) {
                        LogPrintf("Internal error: failed to reset shutdown signal.\n");
                    }
                } else {
                    LogPrintf("Aborted block database rebuild. Exiting.\n");
                    return false;
                }
            } else {
                return InitError(error);
            }
        }
    }

    // As LoadBlockIndex can take several minutes, it's possible the user
    // requested to kill the GUI during the last operation. If so, exit.
    // As the program has not fully started yet, Shutdown() is possibly overkill.
    if (ShutdownRequested(node)) {
        LogPrintf("Shutdown requested. Exiting.\n");
        return false;
    }

    ChainstateManager& chainman = *Assert(node.chainman);

    assert(!node.peerman);
    node.peerman = PeerManager::make(*node.connman, *node.addrman,
                                     node.banman.get(), chainman,
                                     *node.mempool, peerman_opts);
    RegisterValidationInterface(node.peerman.get());

    // p2p encrypted-messaging subsystem (dark until features land; gated).
    if (args.GetBoolArg("-p2pmsg", p2pmsg::DEFAULT_P2PMSG_ENABLE)) {
        // Advertise the NODE_P2PMSG_V2 relay capability so peers route the
        // overlay through us (avoids stemming/broadcasting P2PMSG to nodes
        // that would silently drop it, see forward() below). Note this is a
        // network-wide signal: it rides ADDR gossip, so enabling -p2pmsg makes
        // participation visible beyond direct peers -- documented in
        // doc/p2p-encrypted-messaging.md. The bit promises relay only, not that
        // we serve candidates (that is the separate -servecandidates budget).
        // A leaf (-p2pmsgleaf) adds NODE_P2PMSG_LEAF, which withdraws the
        // relay promise and leaves the bit to name the envelope format.
        //
        // NOT NODE_P2PMSG, which means envelope v1. This build rejects a v1
        // header outright, so advertising v1 would invite traffic we answer
        // with discouragement points, and would invite v1 nodes to charge us
        // the same for the v2 traffic we sent them. Until the network has
        // moved, the two overlays stay disjoint.
        nLocalServices = ServiceFlags(nLocalServices | NODE_P2PMSG_V2);
        const bool leaf = args.GetBoolArg("-p2pmsgleaf", p2pmsg::DEFAULT_LEAF_ENABLE);
        if (leaf) nLocalServices = ServiceFlags(nLocalServices | NODE_P2PMSG_LEAF);
        p2pmsg::WorkerPool::Options pool_opts;
        const int64_t workers = args.GetIntArg("-onionworkers", 0);
        // Clamp to a sane range: 0 keeps the default; an unbounded value would
        // spawn arbitrarily many threads.
        if (workers > 0) {
            pool_opts.num_workers = static_cast<size_t>(std::min<int64_t>(workers, 64));
        }
        node.p2pmsg_pool = std::make_unique<p2pmsg::WorkerPool>(pool_opts);

        p2pmsg::Transport::Options tr_opts;
        // Clamp -p2pmsgpowbits to [1, 32]. Unclamped this is a foot-gun: a
        // negative value casts to a huge uint32 (infinite Grind on the sending
        // RPC thread), and a value >= ~60 makes TargetFromBits() ~0 so every
        // inbound message fails the difficulty check -- which, before the
        // timestamp/difficulty split, also got every honest relaying peer
        // Misbehaving-scored. 32 bits is already far above any useful CPU cost.
        {
            // Regtest chains don't need production anti-spam PoW: at the 23-bit
            // default a background serve/pull tick can be mid-grind when the
            // node shuts down, and the shutdown join then waits on that grind,
            // which repeatedly tripped the functional tests' 60s node-stop
            // timeout. Default regtest to a trivial difficulty so grinds are
            // instant; an explicit -p2pmsgpowbits still overrides on any chain.
            const bool is_regtest =
                Params().GetChainType() == ChainType::REGTEST ||
                Params().GetChainType() == ChainType::BLSCTREGTEST;
            const int64_t default_bits = is_regtest ? 8 : p2pmsg::DEFAULT_POW_BITS;
            const int64_t bits = args.GetIntArg("-p2pmsgpowbits", default_bits);
            tr_opts.pow_bits = static_cast<uint32_t>(std::clamp<int64_t>(bits, 1, 32));
        }
        // Manual by default (0): rotate the inbox prekey via the
        // rotatep2pmsginbox RPC. A positive value opts into periodic rotation.
        tr_opts.prekey_rotation_secs =
            std::max<int64_t>(0, args.GetIntArg("-p2pmsginboxrotation", 0));

        CConnman* connman = node.connman.get();

        // Dandelion++ stem mapping. Unlike plain Dandelion (a fresh random
        // successor per message, which lets an adversary observing many of our
        // stem messages fan out to different peers learn our stem graph and
        // trace back), Dandelion++ PINS a single stem successor for the whole
        // epoch: every stem message we relay in the epoch goes to the same peer,
        // so an observer cannot distinguish our originated traffic from what we
        // merely relay. The successor is re-rolled only when the epoch rolls
        // over or the pinned peer disconnects: a peer's service bits are fixed
        // by its VERSION message, so it cannot stop being stem-eligible while
        // connected. The epoch phase is offset by a per-node random value so
        // rotations are not globally synchronized (which would itself leak
        // timing). Stem cadence is intentionally ~inbox-rotation scale.
        struct StemGraph {
            std::mutex mutex;
            int64_t epoch{-1};
            NodeId successor{-1};
        };
        auto stem_graph = std::make_shared<StemGraph>();
        const int64_t stem_epoch_secs = 600; // Dandelion++ epoch (~10 min)
        const int64_t stem_phase = static_cast<int64_t>(GetRand(stem_epoch_secs));

        // Forward an envelope. In the FLUFF phase (stem=false) flood every peer
        // except `exclude_peer`. In the STEM phase (stem=true) forward to the
        // epoch's single pinned Dandelion++ successor. If no eligible successor
        // exists (or it would be the peer we received from), fall back to
        // fluffing so the message still propagates rather than dead-ending.
        // See the fallback below for what that costs in privacy.
        auto forward = [connman, leaf, stem_graph, stem_epoch_secs, stem_phase](bool stem, bool wire_stem, int64_t exclude_peer, const p2pmsg::Envelope& env) {
            // Never send p2pmsg traffic to block-relay-only connections: their
            // whole purpose is to carry blocks and nothing else, so pushing
            // application messages to them both wastes the connection and
            // fingerprints it as p2pmsg-carrying, weakening its privacy role.
            // Only route to peers that advertised a p2pmsg service bit: a
            // non-supporting node silently drops P2PMSG/DP2PMSG without
            // relaying, so a fluff copy to it is wasted and a stem hop to it is
            // LOST (the message never fluffs). Advertisements are
            // unauthenticated, so a peer may set a bit and still not relay --
            // the message is then simply lost, exactly as if it had no path, so
            // this is best-effort but strictly better than routing blind.
            //
            // Two bits, two eligibility sets:
            //  - NODE_P2PMSG_V2: a relay that speaks this envelope format. Gets
            //    fluff copies AND may be pinned as the Dandelion++ stem
            //    successor. A peer advertising only NODE_P2PMSG speaks v1 and
            //    is not eligible for either: it cannot parse what we would
            //    send, and it would charge us for sending it.
            //  - NODE_P2PMSG_LEAF: a receive-only client (standalone SDK in a
            //    browser/mobile) with no peers to forward to. Gets fluff copies
            //    so it sees bus traffic, but is NEVER a stem successor: a stem
            //    hop is a single unicast, and a leaf would black-hole it before
            //    it ever fluffs.
            // NODE_P2PMSG_V2 says "I speak this envelope format"; a leaf says
            // "and do not stem to me". Both are needed, and a leaf that
            // advertises only NODE_P2PMSG_LEAF has not said which format it
            // wants -- it may be a v1 client, which would receive bytes it
            // cannot parse.
            const auto speaks_v2 = [&](const CNode* pnode) {
                return !pnode->IsBlockOnlyConn() && (pnode->m_their_services.load() & NODE_P2PMSG_V2) != 0;
            };
            const auto fluff_eligible = [&](const CNode* pnode) { return speaks_v2(pnode); };
            const auto stem_eligible = [&](const CNode* pnode) {
                return speaks_v2(pnode) && (pnode->m_their_services.load() & NODE_P2PMSG_LEAF) == 0;
            };
            // A leaf forwards nothing it received: every caller with an origin
            // is relaying. That includes the echo of our own message, since a
            // peer getting a second copy from a node that relays nothing
            // learns the message is ours. Nor is a stem unicast returned to
            // its sender: our own message never would be, so the reply would
            // tell any peer which messages are ours. The transport still
            // delivers locally.
            if (leaf && exclude_peer != -1) return;
            // Fluff: flood every fluff-eligible peer (relays and leaves) except
            // the origin -- then make sure the flood actually left this node.
            //
            // It has not if no RELAYING peer got a copy: leaves forward
            // nothing, so fluffing to them alone is a dead end, and the
            // envelope would vanish here in silence. That is not a corner
            // case. Every line topology ends in a node whose only relaying
            // peer is the one it just heard from, and a stem hop is a single
            // unicast, so each message routed to such an end was simply lost.
            //
            // Hand it back to the origin as a fluff copy instead. The origin
            // has so far only stem-relayed it, so its duplicate-rescue path
            // floods it onward and the message escapes. Privacy is unchanged
            // -- the origin is the one peer that already knows we hold this
            // envelope -- and the exchange cannot ping-pong, because each node
            // relays a given envelope at most twice.
            //
            // Only for an envelope that ARRIVED as a stem unicast, including
            // one we then rolled over into fluff. One that arrived as a flood
            // was already flooded by its sender, so reflecting it is a
            // guaranteed replay drop there and a wasted envelope here.
            const auto fluff = [&]() {
                int relays = 0;
                connman->ForEachNode([&](CNode* pnode) {
                    if (pnode->GetId() == exclude_peer || !fluff_eligible(pnode)) return;
                    connman->PushMessage(pnode, NetMsg::Make(NetMsgType::P2PMSG, env));
                    if (stem_eligible(pnode)) ++relays;
                });
                if (relays > 0 || exclude_peer == -1 || !wire_stem) return;
                connman->ForEachNode([&](CNode* pnode) {
                    if (pnode->GetId() != exclude_peer || !fluff_eligible(pnode)) return;
                    connman->PushMessage(pnode, NetMsg::Make(NetMsgType::P2PMSG, env));
                });
            };
            if (!stem) { fluff(); return; }

            // Stem: resolve the Dandelion++ epoch's pinned successor, re-rolling
            // only when the epoch changes or the pinned peer is no longer
            // stem-eligible (relays only, never leaves). Then verify the
            // resolved successor is still connected and eligible at send time.
            const int64_t epoch = (GetTime() + stem_phase) / stem_epoch_secs;
            NodeId chosen = -1;
            {
                std::lock_guard<std::mutex> lk(stem_graph->mutex);
                bool pinned_ok = false;
                if (stem_graph->epoch == epoch && stem_graph->successor != -1) {
                    connman->ForEachNode([&](CNode* pnode) {
                        if (pnode->GetId() == stem_graph->successor && stem_eligible(pnode)) pinned_ok = true;
                    });
                }
                if (!pinned_ok) {
                    std::vector<NodeId> ids;
                    connman->ForEachNode([&](CNode* pnode) {
                        if (stem_eligible(pnode)) ids.push_back(pnode->GetId());
                    });
                    stem_graph->epoch = epoch;
                    stem_graph->successor = ids.empty() ? -1 : ids[GetRand(ids.size())];
                }
                chosen = stem_graph->successor;
            }
            // No stem route (no relay-capable peer -- e.g. only leaves are
            // connected), or the route is the very peer we received from
            // (relaying back would loop): fluff instead. For a RELAYED envelope
            // that keeps the originator hidden, since the flood starts here and
            // not at them. For one we ORIGINATED (exclude_peer == -1) it does
            // not: every peer receives it straight from us, with no stem
            // anonymity at all. That happens whenever no stem-eligible peer is
            // connected: at startup before any relay peer has finished its
            // handshake, when our only p2pmsg peers are leaves, or under an
            // eclipse.
            if (chosen == -1 || chosen == exclude_peer) { fluff(); return; }
            connman->ForEachNode([&](CNode* pnode) {
                if (pnode->GetId() == chosen) connman->PushMessage(pnode, NetMsg::Make(NetMsgType::DP2PMSG, env));
            });
        };
        auto broadcast = [forward](bool stem, const p2pmsg::Envelope& env) {
            forward(stem, /*wire_stem=*/false, /*exclude_peer=*/-1, env);
        };
        // App-agnostic relay: re-broadcast a received message (fluff = all peers
        // except origin; stem = one successor). Kind-blind — carries apps this
        // node may not implement, so future uses propagate with no upgrade.
        auto relay = [forward](int64_t origin_peer, bool stem, bool wire_stem, const p2pmsg::Envelope& env) {
            forward(stem, wire_stem, /*exclude_peer=*/origin_peer, env);
        };

        node.p2pmsg_transport = std::make_unique<p2pmsg::Transport>(
            *node.p2pmsg_pool, std::move(broadcast), std::move(relay), tr_opts);
        node.p2pmsg_pool->Start();

        // Optional persistent node identity. By default the identity key is
        // ephemeral per run (nothing at rest); with -p2pmsgpersistidentity the
        // node keeps a stable, reachable address across restarts by storing the
        // identity scalar in <datadir>/p2pmsg_identity.dat. This trades the
        // not-on-disk property for reachability, so it is strictly opt-in.
        if (args.GetBoolArg("-p2pmsgpersistidentity", false)) {
            const fs::path id_path = args.GetDataDirNet() / "p2pmsg_identity.dat";
            if (fs::exists(id_path)) {
                std::vector<unsigned char> raw;
                {
                    std::ifstream f(id_path, std::ios::binary);
                    raw.assign(std::istreambuf_iterator<char>(f), {});
                }
                // A short/corrupt file is a hard error, not something to silently
                // overwrite -- overwriting would discard the very identity this
                // option exists to preserve.
                if (raw.size() != blsct::PrivateKey::SIZE) {
                    return InitError(strprintf(_("p2pmsg identity file %s is invalid (expected %d bytes, got %d). Move it aside to regenerate."),
                                               fs::PathToString(id_path), blsct::PrivateKey::SIZE, raw.size()));
                }
                BlstScalar s;
                s.SetVch(raw);
                if (s.IsZero()) {
                    return InitError(strprintf(_("p2pmsg identity file %s holds an invalid (zero) key. Move it aside to regenerate."),
                                               fs::PathToString(id_path)));
                }
                node.p2pmsg_transport->SetIdentity(blsct::PrivateKey(s));
                LogPrintf("p2pmsg: loaded persistent identity from %s\n", fs::PathToString(id_path));
            } else {
                const std::vector<unsigned char> bytes = node.p2pmsg_transport->IdentityPrivBytes();
                // Create the file, narrow it to 0600 BEFORE the secret bytes are
                // written (so the key never exists on disk world-readable), then
                // write and fsync via FileCommit so a crash right after first
                // start does not lose the identity this option exists to keep.
                FILE* raw = fsbridge::fopen(id_path, "wb");
                if (raw == nullptr) {
                    return InitError(strprintf(_("Failed to create p2pmsg identity file %s"), fs::PathToString(id_path)));
                }
                // Any failure after the file exists removes the partial file, so
                // a transient ENOSPC / chmod / fsync failure regenerates on the
                // next start instead of leaving a short file that bricks startup.
                const auto bail = [&](const bilingual_str& err) {
                    fclose(raw);
                    std::error_code rm_ec;
                    fs::remove(id_path, rm_ec);
                    return err;
                };
                std::error_code perm_ec;
                fs::permissions(id_path, fs::perms::owner_read | fs::perms::owner_write,
                                fs::perm_options::replace, perm_ec);
                if (perm_ec) {
                    return InitError(bail(strprintf(_("Failed to set permissions on p2pmsg identity file %s: %s"),
                                                    fs::PathToString(id_path), perm_ec.message())));
                }
                if (fwrite(bytes.data(), 1, bytes.size(), raw) != bytes.size()) {
                    return InitError(bail(strprintf(_("Failed to write p2pmsg identity file %s"), fs::PathToString(id_path))));
                }
                if (!FileCommit(raw)) { // flush + fsync to the platter
                    return InitError(bail(strprintf(_("Failed to flush p2pmsg identity file %s to disk"), fs::PathToString(id_path))));
                }
                fclose(raw);
                LogPrintf("p2pmsg: wrote new persistent identity to %s\n", fs::PathToString(id_path));
            }
        }
        p2pmsg::SetActiveTransport(node.p2pmsg_transport.get());

        // Inbox-prekey rotation is MANUAL by default (rotatep2pmsginbox RPC): the
        // prekey is a contact address, so timer rotation would break senders who
        // cached it. Only when the operator opts into a positive interval do we
        // drive periodic rotation off the scheduler; the transport gates on the
        // elapsed interval, so a cheap frequent tick suffices.
        if (node.scheduler && tr_opts.prekey_rotation_secs > 0) {
            p2pmsg::Transport* tr = node.p2pmsg_transport.get();
            node.scheduler->scheduleEvery([tr] { tr->MaybeRotatePrekey(); },
                                          std::chrono::seconds{30});
        }

        // Cover-traffic candidate pool: evicts candidates whose inputs get spent.
        node.agg_pool = std::make_unique<aggregation::CandidatePool>();
        RegisterValidationInterface(node.agg_pool.get());
        aggregation::SetActivePool(node.agg_pool.get());

        // Producer-side queue of candidate pull requests awaiting a wallet reply.
        node.agg_requests = std::make_unique<aggregation::CandidateRequestQueue>();
        aggregation::SetActiveRequestQueue(node.agg_requests.get());

        // Maker-local RFQ swap intents.
        node.rfq_intents = std::make_unique<rfq::IntentStore>();

        // Standing-order cache; evicts on spent inputs like the candidate pool.
        node.rfq_orders = std::make_unique<rfq::OrderCache>(GetTime<std::chrono::seconds>().count());
        RegisterValidationInterface(node.rfq_orders.get());
        rfq::SetActiveOrderCache(node.rfq_orders.get());
        // FindMatching only prunes lazily, so a node that never serves an RFQ
        // would otherwise keep expired orders until LRU pressure evicts them.
        if (node.scheduler) {
            rfq::OrderCache* orders = node.rfq_orders.get();
            node.scheduler->scheduleEvery([orders] { orders->PruneExpired(GetTime<std::chrono::seconds>().count()); },
                                          rfq::ORDER_PRUNE_INTERVAL);
        }

        // Taker-side RFQ request/quote registry.
        node.rfq_matcher = std::make_unique<rfq::MatcherRegistry>();
        rfq::SetActiveMatcher(node.rfq_matcher.get());

        // Inbound USER_DATA store, drained via listp2pmsgs (chat and other
        // applications built on the bus). On disk so infrequently-polling
        // applications and restarts do not lose messages; bounded by
        // -p2pmsgstoresize (one budget per scope, each pruned oldest first)
        // and -p2pmsgstoreexpiry.
        // -p2pmsgstoresize=0 disables the store entirely: no LevelDB dir, no
        // message retention, listp2pmsgs errors "store disabled". The old
        // behavior (0 -> UNLIMITED store) inverted the obvious reading and
        // cut against -p2pmsgpersistidentity's nothing-at-rest default.
        if (args.GetIntArg("-p2pmsgstoresize", p2pmsg::DEFAULT_USER_STORE_MB) > 0) {
            p2pmsg::UserInbox::Options inbox_opts;
            inbox_opts.path = args.GetDataDirNet() / "p2pmsg_inbox";
            int64_t store_mb = args.GetIntArg("-p2pmsgstoresize", p2pmsg::DEFAULT_USER_STORE_MB);
            // Clamp before the MiB shift: on a 32-bit size_t, store_mb >= 4096
            // would wrap the shift and silently disable the cap.
            const int64_t max_mb = static_cast<int64_t>(std::numeric_limits<size_t>::max() >> 20);
            if (store_mb > max_mb) store_mb = max_mb;
            inbox_opts.max_total_bytes = static_cast<size_t>(store_mb) << 20;
            const int64_t expiry_days = args.GetIntArg("-p2pmsgstoreexpiry", p2pmsg::DEFAULT_USER_STORE_EXPIRY_DAYS);
            inbox_opts.expiry_seconds = expiry_days > 0 ? expiry_days * int64_t{24 * 3600} : 0;
            node.p2pmsg_user_inbox = std::make_unique<p2pmsg::UserInbox>(std::move(inbox_opts));
            for (const std::string& topic : args.GetArgs("-p2pmsgtopic")) {
                if (!topic.empty() && topic.size() <= p2pmsg::MAX_USER_MSG_TOPIC_BYTES && p2pmsg::IsValidTopic(topic)) {
                    node.p2pmsg_user_inbox->Subscribe(topic);
                } else if (!topic.empty()) {
                    LogPrintf("p2pmsg: ignoring -p2pmsgtopic=%s (must be 1-%d printable-ASCII bytes)\n", SanitizeString(topic), p2pmsg::MAX_USER_MSG_TOPIC_BYTES);
                }
            }
        }

        // Envelope archive: retain the FLAGGED envelopes we relay so a peer
        // that was offline can retrieve them later. Strictly opt-in -- it costs
        // disk, it makes this node a service other peers depend on, and it is
        // the one part of the subsystem that keeps other people's traffic.
        //
        // Only flagged envelopes are kept: an unflagged one can never be
        // retrieved, so storing it would be pure cost. The node holds
        // ciphertext it cannot read; it learns who an envelope is for only as
        // precisely as a requester's detection key allows, which is
        // deliberately fuzzy. See doc/p2p-encrypted-messaging.md.
        if (args.GetBoolArg("-p2pmsgarchive", p2pmsg::DEFAULT_ARCHIVE_ENABLE)) {
            p2pmsg::EnvelopeArchive::Options arch_opts;
            arch_opts.path = args.GetDataDirNet() / "p2pmsg_archive";
            int64_t arch_mb = args.GetIntArg("-p2pmsgarchivesize", p2pmsg::DEFAULT_ARCHIVE_MB);
            if (arch_mb < 0) arch_mb = 0;
            // Clamp before the MiB shift, as with the user store: on a 32-bit
            // size_t a large value would wrap and silently disable the cap.
            const int64_t arch_max_mb = static_cast<int64_t>(std::numeric_limits<size_t>::max() >> 20);
            if (arch_mb > arch_max_mb) arch_mb = arch_max_mb;
            arch_opts.max_total_bytes = static_cast<uint64_t>(arch_mb) << 20;
            const int64_t arch_days = args.GetIntArg("-p2pmsgarchiveexpiry", p2pmsg::DEFAULT_ARCHIVE_EXPIRY_DAYS);
            arch_opts.expiry_seconds = arch_days > 0 ? arch_days * int64_t{24 * 3600} : 0;
            // Asking for messages costs about what sending one costs, before
            // the term that scales with the size of the scan requested.
            arch_opts.stamp_base_bits = static_cast<uint32_t>(
                std::clamp<int64_t>(args.GetIntArg("-p2pmsgarchivepowbits", tr_opts.pow_bits), 1, 32));

            node.p2pmsg_archive = std::make_unique<p2pmsg::EnvelopeArchive>(std::move(arch_opts));
            p2pmsg::EnvelopeArchive* archive = node.p2pmsg_archive.get();
            node.p2pmsg_transport->SetArchiveSink(
                [archive](int64_t received_at, uint8_t kind,
                          std::span<const uint8_t> flag, std::span<const uint8_t> envelope) {
                    archive->Add(received_at, kind, flag, envelope);
                });
            p2pmsg::SetActiveArchive(archive);

            // Scans run here, off the message-handling thread: one of them can
            // walk MAX_ARCHIVE_SCAN_ENTRIES flags, and it holds the archive
            // mutex the decrypt workers also need.
            CConnman* arch_connman = node.connman.get();
            node.p2pmsg_archive_scanner = std::make_unique<p2pmsg::ArchiveScanner>(
                *archive,
                [arch_connman](p2pmsg::PeerId peer, p2pmsg::ArchiveResponse&& resp, size_t scanned) {
                    const size_t items = resp.items.size();
                    const bool complete = resp.complete != 0;
                    // The peer may be gone by the time the scan finishes; that
                    // is the normal cost of answering asynchronously and the
                    // requester simply retries.
                    arch_connman->ForNode(peer, [&](CNode* pnode) {
                        arch_connman->PushMessage(pnode, NetMsg::Make(NetMsgType::P2PMSGS, resp));
                        return true;
                    });
                    LogPrint(BCLog::NET, "p2pmsg: served %d archived envelopes (scanned %d, complete=%d) peer=%d\n",
                             items, scanned, complete, peer);
                });
            node.p2pmsg_archive_scanner->Start();
            p2pmsg::SetActiveArchiveScanner(node.p2pmsg_archive_scanner.get());

            // Advertise it so a client can find an archiving node through ADDR
            // gossip. Like NODE_P2PMSG this is a network-wide signal.
            nLocalServices = ServiceFlags(nLocalServices | NODE_P2PMSG_ARCHIVE);
            LogPrintf("p2pmsg: envelope archive enabled (%d MiB, %d day expiry, query base %d bits)\n",
                      arch_mb, arch_days, node.p2pmsg_archive->StampBaseBits());
        }

        // Route decrypted inbound payloads to the right subsystem. These run on
        // a worker thread (after the net thread's PoW/replay gate + decrypt), so
        // they only do cheap deserialize + in-memory bookkeeping.
        {
            aggregation::CandidatePool* pool = node.agg_pool.get();
            rfq::MatcherRegistry* matcher = node.rfq_matcher.get();
            rfq::OrderCache* orders = node.rfq_orders.get();
            rfq::IntentStore* intents = node.rfq_intents.get();

            // A public RFQ request: if we are a maker with a matching local
            // intent, note the match. (Building + sending the encrypted quote
            // half needs the wallet and is handled by the wallet-side flow.)
            node.p2pmsg_transport->RegisterHandler(
                p2pmsg::PayloadKind::RFQ_REQ, p2pmsg::RECIPIENTS_RFQ_REQ,
                [intents, matcher](const p2pmsg::InboundMessage& m) {
                    try {
                        DataStream ss{MakeByteSpan(m.body)};
                        rfq::RfqRequest req;
                        ss >> req;
                        const int64_t now = GetTime<std::chrono::seconds>().count();
                        if (auto match = intents->TryMatch(req, now)) {
                            // Queue for the wallet to answer (it builds + signs the
                            // quote half and replies, off the worker thread).
                            matcher->AddPendingMatch(req, match->fill, match->sell_cost);
                            LogPrint(BCLog::NET, "p2pmsg: RFQ_REQ matches local intent %d (fill=%d cost=%d)\n",
                                     match->intent_id, match->fill, match->sell_cost);
                        }
                    } catch (const std::exception&) { /* drop malformed */ }
                });

            // A cover candidate answering one of OUR pull requests: add to the
            // pool. Only accepted under an internal session key (see
            // RECIPIENTS_CANDIDATE_TX) — a candidate readable under the inbox
            // or broadcast key was not solicited by us 1:1, and pooling
            // publicly readable candidates would let any bus observer
            // subtract the cover halves back out of a later aggregate
            // (defeating the decoys entirely).
            ChainstateManager* cover_chainman = node.chainman.get();
            const CTxMemPool* cover_mempool = node.mempool.get();
            node.p2pmsg_transport->RegisterHandler(
                p2pmsg::PayloadKind::CANDIDATE_TX, p2pmsg::RECIPIENTS_CANDIDATE_TX,
                [pool, cover_chainman, cover_mempool](const p2pmsg::InboundMessage& m) {
                    try {
                        DataStream ss{MakeByteSpan(m.body)};
                        ParamsStream ps{TX_WITH_WITNESS, ss};
                        CTransactionRef tx;
                        ps >> tx;
                        // The reply key is published on the public broadcast
                        // channel, so any bus observer can inject a
                        // candidate. Cheap checks first, without cs_main:
                        // anything the pool would refuse anyway (bad shape,
                        // input already pooled, pool full) or whose input a
                        // mempool tx already spends costs no lock and no
                        // verification.
                        if (!tx || !pool->WouldAccept(*tx)) {
                            LogPrint(BCLog::NET, "p2pmsg: dropping CANDIDATE_TX (bad shape, duplicate input or pool full, peer=%d)\n", m.from_peer);
                            return;
                        }
                        const COutPoint& prevout = tx->vin[0].prevout;
                        if (cover_mempool && cover_mempool->isSpent(prevout)) {
                            LogPrint(BCLog::NET, "p2pmsg: dropping CANDIDATE_TX %s: txn-mempool-conflict\n", tx->GetHash().ToString());
                            return;
                        }
                        bool reward_input{false};
                        bool added{false};
                        {
                            LOCK(cs_main);
                            Chainstate& chainstate = cover_chainman->ActiveChainstate();
                            const CBlockIndex* tip = chainstate.m_chain.Tip();
                            if (!tip) return;
                            // Check against the confirmed UTXO set, with the
                            // mempool consulted only for conflicts (input
                            // already spent, output already created): a
                            // candidate spending an unconfirmed output is
                            // dropped. Candidates are fee-0, so only the
                            // minimum-fee rule is skipped.
                            CCoinsViewCache view(&chainstate.CoinsTip());
                            TxValidationState st;
                            if (!aggregation::CheckCandidate(*tx, view, cover_mempool, tip->nHeight + 1,
                                                             tip->GetMedianTimePast(), Params().GetConsensus(), st)) {
                                LogPrint(BCLog::NET, "p2pmsg: dropping CANDIDATE_TX %s: %s\n",
                                         tx->GetHash().ToString(), st.GetRejectReason());
                                return;
                            }
                            // Reward-ness of the prev-out is public chain
                            // data the initiator matches against its own
                            // input types (see PickForAggregate).
                            reward_input = view.AccessCoin(prevout).IsCoinBase();
                            // Insert while still holding cs_main: no block
                            // can connect and no tx can enter the mempool
                            // between the check and the insert, so the
                            // eviction hooks of any later spend of the input
                            // find the candidate.
                            added = pool->AddCandidate(tx, reward_input);
                        }
                        LogPrint(BCLog::NET, "p2pmsg: CANDIDATE_TX %s %s (peer=%d reward_input=%d)\n",
                                 tx->GetHash().ToString(), added ? "pooled" : "rejected (duplicate input or cap)", m.from_peer, reward_input);
                    } catch (const std::exception&) { /* drop malformed */ }
                });

            // A candidate pull request: queue the requester's reply key for
            // the serving daemon to answer with a wallet-built candidate.
            {
                aggregation::CandidateRequestQueue* requests = node.agg_requests.get();
                node.p2pmsg_transport->RegisterHandler(
                    p2pmsg::PayloadKind::AGG_ANN, p2pmsg::RECIPIENTS_AGG_ANN,
                    [requests, transport = node.p2pmsg_transport.get()](const p2pmsg::InboundMessage& m) {
                        blsct::PublicKey reply_key;
                        if (!reply_key.SetVch(m.body)) return; // drop malformed
                        // Our own pull request, handed back by a dead-end peer
                        // and delivered locally as a self-echo. Serving it
                        // would pool a candidate built from our own coins --
                        // cover that hides nothing.
                        if (transport->HasSessionKey(reply_key)) return;
                        // m.from_peer is the relaying neighbour (pfrom.GetId()),
                        // not the origin (Dandelion hides it). It feeds the
                        // queue's per-neighbour flood cap, which is local DoS
                        // protection rather than per-requester accounting.
                        const bool queued = requests->Add(
                            reply_key, m.from_peer, GetTime<std::chrono::seconds>().count());
                        LogPrint(BCLog::NET, "p2pmsg: AGG_ANN request from peer=%d %s\n",
                                 m.from_peer,
                                 queued ? "queued" : "dropped (per-neighbour cap or duplicate)");
                    });
            }

            // An application message: stored in the user inbox (see
            // p2pmsg::StoreUserData for the delivery rules), then announced.
            if (node.p2pmsg_user_inbox) {
                p2pmsg::UserInbox* inbox = node.p2pmsg_user_inbox.get();
#if HAVE_SYSTEM
                const std::string msg_notify = args.GetArg("-p2pmsgnotify", "");
                struct NotifyState {
                    std::atomic<uint64_t> latest{0};
                    std::atomic<bool> running{false};
                };
                auto notify_state = std::make_shared<NotifyState>();
#else
                const std::string msg_notify;
                struct NotifyState { };
                auto notify_state = std::make_shared<NotifyState>();
#endif
                p2pmsg::RegisterUserDataHandler(
                    *node.p2pmsg_transport, *inbox,
                    [msg_notify, notify_state](const p2pmsg::UserInbox::Entry& stored) {
#if ENABLE_ZMQ
                        // Push notifiers run on the validation-interface queue so
                        // zmq sends are serialized with the validation-driven ones
                        // (this handler runs on a p2pmsg worker thread).
                        if (g_zmq_notification_interface) {
                            CallFunctionInValidationInterfaceQueue([entry = stored] {
                                if (g_zmq_notification_interface) g_zmq_notification_interface->NotifyP2PMsg(entry);
                            });
                        }
#endif
#if HAVE_SYSTEM
                        if (!msg_notify.empty()) {
                            // Coalesced: one in-flight notifier at a time, and
                            // a burst collapses to a single trailing run with
                            // the newest id (%s), instead of one detached
                            // thread per message -- a flood would otherwise
                            // hit thread/process limits and the throwing
                            // std::thread constructor would terminate the
                            // worker. The consumer treats %s as a cursor
                            // ("something at or before this id is new"), which
                            // listp2pmsgs' since_id polling already implies.
                            // fetch-max: workers can race here and a plain
                            // store could regress latest to a lower id.
                            uint64_t prev = notify_state->latest.load(std::memory_order_relaxed);
                            while (prev < stored.id &&
                                   !notify_state->latest.compare_exchange_weak(prev, stored.id, std::memory_order_relaxed)) {}
                            if (!notify_state->running.exchange(true, std::memory_order_acq_rel)) {
                                try {
                                    std::thread([state = notify_state, tmpl = msg_notify] {
                                        uint64_t done = 0;
                                        for (;;) {
                                            const uint64_t id = state->latest.load(std::memory_order_relaxed);
                                            if (id == done) {
                                                state->running.store(false, std::memory_order_release);
                                                // Re-check: a producer may have
                                                // updated latest between our load
                                                // and the store above.
                                                if (state->latest.load(std::memory_order_relaxed) == done ||
                                                    state->running.exchange(true, std::memory_order_acq_rel)) {
                                                    return;
                                                }
                                                continue;
                                            }
                                            std::string command = tmpl;
                                            ReplaceAll(command, "%s", strprintf("%d", id));
                                            runCommand(command);
                                            done = id;
                                        }
                                    }).detach();
                                } catch (const std::system_error& e) {
                                    notify_state->running.store(false, std::memory_order_release);
                                    LogPrintf("p2pmsg: could not spawn -p2pmsgnotify thread: %s\n", e.what());
                                }
                            }
                        }
#endif
                    });
            }

            // A maker quote for one of our open RFQs: record it.
            node.p2pmsg_transport->RegisterHandler(
                p2pmsg::PayloadKind::RFQ_QUOTE, p2pmsg::RECIPIENTS_RFQ_QUOTE,
                [matcher](const p2pmsg::InboundMessage& m) {
                    try {
                        DataStream ss{MakeByteSpan(m.body)};
                        ParamsStream ps{TX_WITH_WITNESS, ss};
                        rfq::RfqQuote q;
                        ps >> q;
                        // Authenticate before caching: an unsigned/forged quote
                        // must not poison the taker's ranked quote set.
                        if (!q.VerifySig()) return;
                        // Range-check the advertised amounts like the RPC
                        // ingest paths do (rpc/p2pmsg.cpp): a quote with a
                        // zero/negative/out-of-range fill or cost can never
                        // build a valid half and only wastes cache slots.
                        if (q.fill <= 0 || !MoneyRange(q.fill) || q.sell_cost <= 0 || !MoneyRange(q.sell_cost)) return;
                        matcher->AddQuote(q);
                    } catch (const std::exception&) { /* drop malformed */ }
                });

            // A broadcast standing order: cache it.
            node.p2pmsg_transport->RegisterHandler(
                p2pmsg::PayloadKind::ORDER_ANN, p2pmsg::RECIPIENTS_ORDER_ANN,
                [orders](const p2pmsg::InboundMessage& m) {
                    try {
                        DataStream ss{MakeByteSpan(m.body)};
                        ParamsStream ps{TX_WITH_WITNESS, ss};
                        rfq::RfqQuote q;
                        ps >> q;
                        // Authenticate before caching the standing order.
                        if (!q.VerifySig()) return;
                        // Same amount range check as the RFQ_QUOTE handler.
                        if (q.fill <= 0 || !MoneyRange(q.fill) || q.sell_cost <= 0 || !MoneyRange(q.sell_cost)) return;
                        orders->StoreOrder(q, GetTime<std::chrono::seconds>().count());
                    } catch (const std::exception&) { /* drop malformed */ }
                });
        }

        // Background candidate puller: keeps the pool supplied via AGG_ANN
        // pull rounds on a steady cadence, decoupled from any actual send (so
        // pull traffic never signals that a send is imminent). Replies arrive
        // 1:1-encrypted to a per-round key, keeping this node's pool contents
        // private to it.
        {
            const int64_t interval = std::clamp<int64_t>(
                args.GetIntArg("-candidatepullinterval", aggregation::PULL_INTERVAL_SECONDS), 1, 3600);
            node.agg_puller = std::make_unique<aggregation::CandidatePuller>(
                *node.p2pmsg_transport, *node.agg_pool, interval);
            node.agg_puller->Start();
        }

        LogPrintf("p2pmsg: enabled (workers=%u, powbits=%u)\n",
                  node.p2pmsg_pool->NumWorkers(), tr_opts.pow_bits);
    }

    // ********************************************************* Step 8: start indexers

    if (args.GetBoolArg("-txindex", DEFAULT_TXINDEX)) {
        g_txindex = std::make_unique<TxIndex>(interfaces::MakeChain(node), cache_sizes.tx_index, false, fReindex);
        node.indexes.emplace_back(g_txindex.get());
    }

    if (args.GetBoolArg("-outindex", DEFAULT_OUTINDEX)) {
        g_outindex = std::make_unique<OutIndex>(interfaces::MakeChain(node), cache_sizes.out_index, false, fReindex);
        node.indexes.emplace_back(g_outindex.get());
    }

    for (const auto& filter_type : g_enabled_filter_types) {
        InitBlockFilterIndex([&]{ return interfaces::MakeChain(node); }, filter_type, cache_sizes.filter_index, false, fReindex);
        node.indexes.emplace_back(GetBlockFilterIndex(filter_type));
    }

    if (args.GetBoolArg("-coinstatsindex", DEFAULT_COINSTATSINDEX)) {
        g_coin_stats_index = std::make_unique<CoinStatsIndex>(interfaces::MakeChain(node), /*cache_size=*/0, false, fReindex);
        node.indexes.emplace_back(g_coin_stats_index.get());
    }

    // Init indexes
    for (auto index : node.indexes) if (!index->Init()) return false;

    // ********************************************************* Step 9: load wallet
    for (const auto& client : node.chain_clients) {
        if (!client->load()) {
            return false;
        }
    }

    // ********************************************************* Step 10: data directory maintenance

    // if pruning, perform the initial blockstore prune
    // after any wallet rescanning has taken place.
    if (chainman.m_blockman.IsPruneMode()) {
        if (!fReindex) {
            LOCK(cs_main);
            for (Chainstate* chainstate : chainman.GetAll()) {
                uiInterface.InitMessage(_("Pruning blockstore…").translated);
                chainstate->PruneAndFlush();
            }
        }
    } else {
        LogPrintf("Setting NODE_NETWORK on non-prune mode\n");
        nLocalServices = ServiceFlags(nLocalServices | NODE_NETWORK);
    }

    // ********************************************************* Step 11: import blocks

    if (!CheckDiskSpace(args.GetDataDirNet())) {
        InitError(strprintf(_("Error: Disk space is low for %s"), fs::quoted(fs::PathToString(args.GetDataDirNet()))));
        return false;
    }
    if (!CheckDiskSpace(args.GetBlocksDirPath())) {
        InitError(strprintf(_("Error: Disk space is low for %s"), fs::quoted(fs::PathToString(args.GetBlocksDirPath()))));
        return false;
    }

    int chain_active_height = WITH_LOCK(cs_main, return chainman.ActiveChain().Height());

    // On first startup, warn on low block storage space
    if (!fReindex && !fReindexChainState && chain_active_height <= 1) {
        uint64_t assumed_chain_bytes{chainparams.AssumedBlockchainSize() * 1024 * 1024 * 1024};
        uint64_t additional_bytes_needed{
            chainman.m_blockman.IsPruneMode() ?
                std::min(chainman.m_blockman.GetPruneTarget(), assumed_chain_bytes) :
                assumed_chain_bytes};

        if (!CheckDiskSpace(args.GetBlocksDirPath(), additional_bytes_needed)) {
            InitWarning(strprintf(_(
                    "Disk space for %s may not accommodate the block files. " \
                    "Approximately %u GB of data will be stored in this directory."
                ),
                fs::quoted(fs::PathToString(args.GetBlocksDirPath())),
                chainparams.AssumedBlockchainSize()
            ));
        }
    }

    // Either install a handler to notify us when genesis activates, or set fHaveGenesis directly.
    // No locking, as this happens before any background thread is started.
    btcsignals::connection block_notify_genesis_wait_connection;
    if (WITH_LOCK(chainman.GetMutex(), return chainman.ActiveChain().Tip() == nullptr)) {
        block_notify_genesis_wait_connection = uiInterface.NotifyBlockTip_connect([](SynchronizationState, const CBlockIndex* index) { BlockNotifyGenesisWait(index); });
    } else {
        fHaveGenesis = true;
    }

#if HAVE_SYSTEM
    const std::string block_notify = args.GetArg("-blocknotify", "");
    if (!block_notify.empty()) {
        uiInterface.NotifyBlockTip_connect([block_notify](SynchronizationState sync_state, const CBlockIndex* pBlockIndex) {
            if (sync_state != SynchronizationState::POST_INIT || !pBlockIndex) return;
            std::string command = block_notify;
            ReplaceAll(command, "%s", pBlockIndex->GetBlockHash().GetHex());
            std::thread t(runCommand, command);
            t.detach(); // thread runs free
        });
    }
#endif

    std::vector<fs::path> vImportFiles;
    for (const std::string& strFile : args.GetArgs("-loadblock")) {
        vImportFiles.push_back(fs::PathFromString(strFile));
    }

    chainman.m_thread_load = std::thread(&util::TraceThread, "initload", [=, &chainman, &args, &node] {
        // Import blocks
        ImportBlocks(chainman, vImportFiles);
        if (args.GetBoolArg("-stopafterblockimport", DEFAULT_STOPAFTERBLOCKIMPORT)) {
            LogPrintf("Stopping after block import\n");
            if (!(*Assert(node.shutdown))()) {
                LogPrintf("Error: failed to send shutdown signal after finishing block import\n");
            }
            return;
        }

        // Start indexes initial sync
        if (!StartIndexBackgroundSync(node)) {
            bilingual_str err_str = _("Failed to start indexes, shutting down..");
            chainman.GetNotifications().fatalError(err_str.original, err_str);
            return;
        }
        // Load mempool from disk
        if (auto* pool{chainman.ActiveChainstate().GetMempool()}) {
            LoadMempool(*pool, ShouldPersistMempool(args) ? MempoolPath(args) : fs::path{}, chainman.ActiveChainstate(), {});
            pool->SetLoadTried(!chainman.m_interrupt);
        }
    });

    // Wait for genesis block to be processed
    {
        WAIT_LOCK(g_genesis_wait_mutex, lock);
        // We previously could hang here if shutdown was requested prior to
        // ImportBlocks getting started, so instead we just wait on a timer to
        // check ShutdownRequested() regularly.
        while (!fHaveGenesis && !ShutdownRequested(node)) {
            g_genesis_wait_cv.wait_for(lock, std::chrono::milliseconds(500));
        }
        block_notify_genesis_wait_connection.disconnect();
    }

    if (ShutdownRequested(node)) {
        return false;
    }

    // ********************************************************* Step 12: start node

    //// debug print
    {
        LOCK(cs_main);
        LogPrintf("block tree size = %u\n", chainman.BlockIndex().size());
        chain_active_height = chainman.ActiveChain().Height();
    }
    LogPrintf("nBestHeight = %d\n", chain_active_height);
    if (node.peerman) node.peerman->SetBestHeight(chain_active_height);

    // Map ports with NAT-PMP.
    StartMapPort(args.GetBoolArg("-natpmp", DEFAULT_NATPMP));

    CConnman::Options connOptions;
    connOptions.nLocalServices = nLocalServices;
    connOptions.m_max_automatic_connections = nMaxConnections;
    connOptions.uiInterface = &uiInterface;
    connOptions.m_banman = node.banman.get();
    connOptions.m_msgproc = node.peerman.get();
    connOptions.nSendBufferMaxSize = 1000 * args.GetIntArg("-maxsendbuffer", DEFAULT_MAXSENDBUFFER);
    connOptions.nReceiveFloodSize = 1000 * args.GetIntArg("-maxreceivebuffer", DEFAULT_MAXRECEIVEBUFFER);
    connOptions.m_added_nodes = args.GetArgs("-addnode");
    connOptions.nMaxOutboundLimit = *opt_max_upload;
    connOptions.m_peer_connect_timeout = peer_connect_timeout;

    // Port to bind to if `-bind=addr` is provided without a `:port` suffix.
    const uint16_t default_bind_port =
        static_cast<uint16_t>(args.GetIntArg("-port", Params().GetDefaultPort()));

    const auto BadPortWarning = [](const char* prefix, uint16_t port) {
        return strprintf(_("%s request to listen on port %u. This port is considered \"bad\" and "
                           "thus it is unlikely that any peer will connect to it. See "
                           "doc/p2p-bad-ports.md for details and a full list."),
                         prefix,
                         port);
    };

    for (const std::string& bind_arg : args.GetArgs("-bind")) {
        std::optional<CService> bind_addr;
        const size_t index = bind_arg.rfind('=');
        if (index == std::string::npos) {
            bind_addr = Lookup(bind_arg, default_bind_port, /*fAllowLookup=*/false);
            if (bind_addr.has_value()) {
                connOptions.vBinds.push_back(bind_addr.value());
                if (IsBadPort(bind_addr.value().GetPort())) {
                    InitWarning(BadPortWarning("-bind", bind_addr.value().GetPort()));
                }
                continue;
            }
        } else {
            const std::string network_type = bind_arg.substr(index + 1);
            if (network_type == "onion") {
                const std::string truncated_bind_arg = bind_arg.substr(0, index);
                bind_addr = Lookup(truncated_bind_arg, BaseParams().OnionServiceTargetPort(), false);
                if (bind_addr.has_value()) {
                    connOptions.onion_binds.push_back(bind_addr.value());
                    continue;
                }
            }
        }
        return InitError(ResolveErrMsg("bind", bind_arg));
    }

    for (const std::string& strBind : args.GetArgs("-whitebind")) {
        NetWhitebindPermissions whitebind;
        bilingual_str error;
        if (!NetWhitebindPermissions::TryParse(strBind, whitebind, error)) return InitError(error);
        connOptions.vWhiteBinds.push_back(whitebind);
    }

    for (const std::string& bind_arg : args.GetArgs("-p2pwsbind")) {
        const std::optional<CService> bind_addr{Lookup(bind_arg, default_bind_port, /*fAllowLookup=*/false)};
        if (!bind_addr.has_value()) {
            return InitError(ResolveErrMsg("p2pwsbind", bind_arg));
        }
        connOptions.vWsBinds.push_back(bind_addr.value());
        if (IsBadPort(bind_addr->GetPort())) {
            InitWarning(BadPortWarning("-p2pwsbind", bind_addr->GetPort()));
        }
    }

    // If the user did not specify -bind= or -whitebind= then we bind
    // on any address - 0.0.0.0 (IPv4) and :: (IPv6).
    connOptions.bind_on_any = args.GetArgs("-bind").empty() && args.GetArgs("-whitebind").empty();
    connOptions.ws_on_p2p_port = args.GetBoolArg("-p2pws", DEFAULT_P2P_WS);
    connOptions.ws_allow_local_origin = args.GetBoolArg("-p2pwsallowlocalorigin", DEFAULT_P2P_WS_ALLOW_LOCAL_ORIGIN);

    // Emit a warning if a bad port is given to -port= but only if -bind and -whitebind are not
    // given, because if they are, then -port= is ignored.
    if (connOptions.bind_on_any && args.IsArgSet("-port")) {
        const uint16_t port_arg = args.GetIntArg("-port", 0);
        if (IsBadPort(port_arg)) {
            InitWarning(BadPortWarning("-port", port_arg));
        }
    }

    CService onion_service_target;
    if (!connOptions.onion_binds.empty()) {
        onion_service_target = connOptions.onion_binds.front();
    } else {
        onion_service_target = DefaultOnionServiceTarget();
        connOptions.onion_binds.push_back(onion_service_target);
    }

    if (args.GetBoolArg("-listenonion", DEFAULT_LISTEN_ONION)) {
        if (connOptions.onion_binds.size() > 1) {
            InitWarning(strprintf(_("More than one onion bind address is provided. Using %s "
                                    "for the automatically created Tor onion service."),
                                  onion_service_target.ToStringAddrPort()));
        }
        const bool tor_control_configured{args.IsArgSet("-listenonion") || args.IsArgSet("-torcontrol") || args.IsArgSet("-torpassword")};
        node.tor_controller = std::make_unique<TorController>(args.GetArg("-torcontrol", DEFAULT_TOR_CONTROL), onion_service_target,
                                                              tor_control_configured);
    }

    if (connOptions.bind_on_any) {
        // Only add all IP addresses of the machine if we would be listening on
        // any address - 0.0.0.0 (IPv4) and :: (IPv6).
        Discover();
    }

    for (const auto& net : args.GetArgs("-whitelist")) {
        NetWhitelistPermissions subnet;
        bilingual_str error;
        if (!NetWhitelistPermissions::TryParse(net, subnet, error)) return InitError(error);
        connOptions.vWhitelistedRange.push_back(subnet);
    }

    connOptions.vSeedNodes = args.GetArgs("-seednode");

    // Initiate outbound connections unless connect=0
    connOptions.m_use_addrman_outgoing = !args.IsArgSet("-connect");
    if (!connOptions.m_use_addrman_outgoing) {
        const auto connect = args.GetArgs("-connect");
        if (connect.size() != 1 || connect[0] != "0") {
            connOptions.m_specified_outgoing = connect;
        }
        if (!connOptions.m_specified_outgoing.empty() && !connOptions.vSeedNodes.empty()) {
            LogPrintf("-seednode is ignored when -connect is used\n");
        }

        if (args.IsArgSet("-dnsseed") && args.GetBoolArg("-dnsseed", DEFAULT_DNSSEED) && args.IsArgSet("-proxy")) {
            LogPrintf("-dnsseed is ignored when -connect is used and -proxy is specified\n");
        }
    }

    const std::string& i2psam_arg = args.GetArg("-i2psam", "");
    if (!i2psam_arg.empty()) {
        const std::optional<CService> addr{Lookup(i2psam_arg, 7656, fNameLookup)};
        if (!addr.has_value() || !addr->IsValid()) {
            return InitError(strprintf(_("Invalid -i2psam address or hostname: '%s'"), i2psam_arg));
        }
        SetProxy(NET_I2P, Proxy{addr.value()});
    } else {
        if (args.IsArgSet("-onlynet") && g_reachable_nets.Contains(NET_I2P)) {
            return InitError(
                _("Outbound connections restricted to i2p (-onlynet=i2p) but "
                  "-i2psam is not provided"));
        }
        g_reachable_nets.Remove(NET_I2P);
    }

    connOptions.m_i2p_accept_incoming = args.GetBoolArg("-i2pacceptincoming", DEFAULT_I2P_ACCEPT_INCOMING);

    if (!node.connman->Start(*node.scheduler, connOptions)) {
        return false;
    }

    // ********************************************************* Step 13: finished

    // At this point, the RPC is "started", but still in warmup, which means it
    // cannot yet be called. Before we make it callable, we need to make sure
    // that the RPC's view of the best block is valid and consistent with
    // ChainstateManager's active tip.
    //
    // If we do not do this, RPC's view of the best block will be height=0 and
    // hash=0x0. This will lead to erroroneous responses for things like
    // waitforblockheight.
    RPCNotifyBlockChange(WITH_LOCK(chainman.GetMutex(), return chainman.ActiveTip()));

    // Deliberately differs from upstream, which starts the clients after
    // SetRPCWarmupFinished(). WalletLoaderImpl::start() stores the scheduler
    // in the wallet context; started after warmup, that write would race with
    // RPC threads reading it and leave a window in which walletpassphrase
    // would fail and mockscheduler's Assert would abort the node. Start the
    // clients while RPC is still in warmup so the context is fully set before
    // any RPC can run.
    for (const auto& client : node.chain_clients) {
        client->start(*node.scheduler);
    }

    SetRPCWarmupFinished();

    uiInterface.InitMessage(_("Done loading").translated);

    BanMan* banman = node.banman.get();
    node.scheduler->scheduleEvery([banman]{
        banman->DumpBanlist();
    }, DUMP_BANS_INTERVAL);

    if (node.peerman) node.peerman->StartScheduledTasks(*node.scheduler);

#if HAVE_SYSTEM
    StartupNotify(args);
#endif

    return true;
}

bool StartIndexBackgroundSync(NodeContext& node)
{
    // Find the oldest block among all indexes.
    // This block is used to verify that we have the required blocks' data stored on disk,
    // starting from that point up to the current tip.
    // indexes_start_block='nullptr' means "start from height 0".
    std::optional<const CBlockIndex*> indexes_start_block;
    std::string older_index_name;
    ChainstateManager& chainman = *Assert(node.chainman);
    const Chainstate& chainstate = WITH_LOCK(::cs_main, return chainman.GetChainstateForIndexing());
    const CChain& index_chain = chainstate.m_chain;

    for (auto index : node.indexes) {
        const IndexSummary& summary = index->GetSummary();
        if (summary.synced) continue;

        // Get the last common block between the index best block and the active chain
        LOCK(::cs_main);
        const CBlockIndex* pindex = chainman.m_blockman.LookupBlockIndex(summary.best_block_hash);
        if (!index_chain.Contains(pindex)) {
            pindex = index_chain.FindFork(pindex);
        }

        if (!indexes_start_block || !pindex || pindex->nHeight < indexes_start_block.value()->nHeight) {
            indexes_start_block = pindex;
            older_index_name = summary.name;
            if (!pindex) break; // Starting from genesis so no need to look for earlier block.
        }
    };

    // Verify all blocks needed to sync to current tip are present.
    if (indexes_start_block) {
        LOCK(::cs_main);
        const CBlockIndex* start_block = *indexes_start_block;
        if (!start_block) start_block = chainman.ActiveChain().Genesis();
        if (!chainman.m_blockman.CheckBlockDataAvailability(*index_chain.Tip(), *Assert(start_block))) {
            return InitError(strprintf(Untranslated("%s best block of the index goes beyond pruned data. Please disable the index or reindex (which will download the whole blockchain again)"), older_index_name));
        }
    }

    // Start threads
    for (auto index : node.indexes) if (!index->StartBackgroundSync()) return false;
    return true;
}
