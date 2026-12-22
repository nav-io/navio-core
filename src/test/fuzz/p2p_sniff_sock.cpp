// Copyright (c) 2026-present The Navio Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <compat/compat.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>
#include <util/sock_ws.h>

#include <algorithm>
#include <cassert>
#include <cerrno>
#include <cstring>
#include <string>

namespace {

void SetWouldBlock()
{
#ifdef WIN32
    WSASetLastError(WSAEWOULDBLOCK);
#else
    errno = EWOULDBLOCK;
#endif
}

/** A P2PSniffSock whose wire is a byte string delivered in fuzzer-chosen chunks. */
class FuzzSniffSock : public P2PSniffSock
{
public:
    FuzzSniffSock(FuzzedDataProvider& fdp, std::string input)
        : P2PSniffSock{INVALID_SOCKET}, m_fdp{fdp}, m_input{std::move(input)} {}
    ~FuzzSniffSock() override { m_socket = INVALID_SOCKET; }

    bool Drained() const { return m_pos == m_input.size(); }

protected:
    ssize_t WireSend(const void*, size_t len, int) const override { return static_cast<ssize_t>(len); }
    ssize_t WireRecv(void* buf, size_t len, int flags) const override
    {
        if (m_pos == m_input.size()) {
            SetWouldBlock();
            return -1;
        }
        const size_t n{std::min({len, m_input.size() - m_pos, m_fdp.ConsumeIntegralInRange<size_t>(1, 64)})};
        std::memcpy(buf, m_input.data() + m_pos, n);
        if (!(flags & MSG_PEEK)) m_pos += n;
        return static_cast<ssize_t>(n);
    }

private:
    FuzzedDataProvider& m_fdp;
    const std::string m_input;
    mutable size_t m_pos{0};
};

} // namespace

FUZZ_TARGET(p2p_sniff_sock)
{
    FuzzedDataProvider fdp{buffer.data(), buffer.size()};
    std::string input{fdp.ConsumeRandomLengthString(4096)};
    if (fdp.ConsumeBool()) input.insert(0, P2PSniffSock::WEBSOCKET_PREFIX);
    const bool websocket{input.compare(0, P2PSniffSock::WEBSOCKET_PREFIX.size(), P2PSniffSock::WEBSOCKET_PREFIX) == 0};

    FuzzSniffSock sock{fdp, input};
    std::string out;
    char buf[256];
    for (int i = 0; i < 10000; ++i) {
        const size_t len{fdp.ConsumeIntegralInRange<size_t>(1, sizeof(buf))};
        const int flags{fdp.ConsumeBool() ? MSG_PEEK : 0};
        const ssize_t r{sock.Recv(buf, len, flags)};
        if (r > 0) {
            assert(static_cast<size_t>(r) <= len);
            if (!(flags & MSG_PEEK)) out.append(buf, static_cast<size_t>(r));
            continue;
        }
        if (r == 0) break;
        // Would-block with nothing left on the wire, or a WebSocket protocol error.
        if (sock.Drained() || (sock.Decided() && sock.IsWebSocket())) break;
    }
    // The classification follows the prefix alone once enough bytes arrived.
    if (sock.Decided()) assert(sock.IsWebSocket() == websocket);
    // A plain stream comes through byte for byte. (A stream shorter than the
    // prefix that matches it so far stays undecided and is held back.)
    if (sock.Decided() && !websocket && sock.Drained()) assert(out == input);
}
