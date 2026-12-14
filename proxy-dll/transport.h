#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mstcpip.h>
#include <windows.h>

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <mutex>
#include <string>
#include <vector>

#include "config.h"
#include "protocol.h"

namespace sctransport {

inline void ensure_winsock() {
    static std::once_flag wsa_once;
    std::call_once(wsa_once, []() {
        WSADATA wsa{};
        WSAStartup(MAKEWORD(2, 2), &wsa);
    });
}

inline uint64_t fnv1a_64(const std::string& s) {
    uint64_t h = 14695981039346656037ULL;
    for (unsigned char c : s) {
        h ^= static_cast<uint64_t>(c);
        h *= 1099511628211ULL;
    }
    return h;
}

inline bool is_auto_host(const std::string& host) {
    if (host.empty()) return true;
    return _stricmp(host.c_str(), "auto") == 0;
}

inline bool send_all(SOCKET s, const uint8_t* data, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        int n = send(s, reinterpret_cast<const char*>(data + sent), static_cast<int>(len - sent), 0);
        if (n <= 0) return false;
        sent += static_cast<size_t>(n);
    }
    return true;
}

inline bool recv_all(SOCKET s, uint8_t* data, size_t len) {
    size_t got = 0;
    while (got < len) {
        int n = recv(s, reinterpret_cast<char*>(data + got), static_cast<int>(len - got), 0);
        if (n <= 0) return false;
        got += static_cast<size_t>(n);
    }
    return true;
}

inline bool rpc_call(SOCKET s, uint16_t op, const scproto::Writer& req, std::vector<uint8_t>& respPayload) {
    const auto& payload = req.data();
    uint8_t hdr[8];
    hdr[0] = static_cast<uint8_t>(scproto::PROTO_MAGIC & 0xFF);
    hdr[1] = static_cast<uint8_t>((scproto::PROTO_MAGIC >> 8) & 0xFF);
    hdr[2] = static_cast<uint8_t>(op & 0xFF);
    hdr[3] = static_cast<uint8_t>((op >> 8) & 0xFF);
    uint32_t len = static_cast<uint32_t>(payload.size());
    hdr[4] = static_cast<uint8_t>(len & 0xFF);
    hdr[5] = static_cast<uint8_t>((len >> 8) & 0xFF);
    hdr[6] = static_cast<uint8_t>((len >> 16) & 0xFF);
    hdr[7] = static_cast<uint8_t>((len >> 24) & 0xFF);

    if (!send_all(s, hdr, sizeof(hdr))) return false;
    if (len > 0 && !send_all(s, payload.data(), len)) return false;

    uint8_t rhdr[8];
    if (!recv_all(s, rhdr, sizeof(rhdr))) return false;
    uint16_t rmagic = static_cast<uint16_t>(rhdr[0]) | (static_cast<uint16_t>(rhdr[1]) << 8);
    uint32_t rlen = static_cast<uint32_t>(rhdr[4]) |
                    (static_cast<uint32_t>(rhdr[5]) << 8) |
                    (static_cast<uint32_t>(rhdr[6]) << 16) |
                    (static_cast<uint32_t>(rhdr[7]) << 24);
    if (rmagic != scproto::PROTO_MAGIC || rlen > scproto::MAX_PAYLOAD) return false;

    respPayload.resize(rlen);
    if (rlen > 0 && !recv_all(s, respPayload.data(), rlen)) return false;
    return true;
}

// ============================================================================
// UDP Subnet Auto-Discovery
// ============================================================================
inline bool discover_broker_udp(std::string& outHost, int& outPort) {
    ensure_winsock();
    const auto& cfg = ConfigStore::instance().cfg();
    if (cfg.discovery_port <= 0) return false;

    SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (s == INVALID_SOCKET) return false;

    BOOL bcast = TRUE;
    setsockopt(s, SOL_SOCKET, SO_BROADCAST, reinterpret_cast<const char*>(&bcast), sizeof(bcast));

    sockaddr_in local{};
    local.sin_family = AF_INET;
    local.sin_addr.s_addr = INADDR_ANY;
    local.sin_port = 0;
    if (bind(s, reinterpret_cast<sockaddr*>(&local), sizeof(local)) == SOCKET_ERROR) {
        closesocket(s);
        return false;
    }

    // Collect broadcast targets: directed subnet broadcasts + 255.255.255.255 + 127.0.0.1
    std::vector<uint32_t> targets;
    auto add_target = [&](uint32_t ipNetOrder) {
        if (std::find(targets.begin(), targets.end(), ipNetOrder) == targets.end()) {
            targets.push_back(ipNetOrder);
        }
    };

    INTERFACE_INFO ifList[32];
    DWORD bytesRet = 0;
    if (WSAIoctl(s, SIO_GET_INTERFACE_LIST, nullptr, 0, ifList, sizeof(ifList), &bytesRet, nullptr, nullptr) == 0) {
        DWORD cnt = bytesRet / sizeof(INTERFACE_INFO);
        for (DWORD i = 0; i < cnt; ++i) {
            if (!(ifList[i].iiFlags & IFF_UP)) continue;
            if (ifList[i].iiFlags & IFF_LOOPBACK) continue;
            if (ifList[i].iiAddress.Address.sa_family != AF_INET) continue;
            uint32_t ip = ifList[i].iiAddress.AddressIn.sin_addr.s_addr;
            uint32_t mask = ifList[i].iiNetmask.AddressIn.sin_addr.s_addr;
            if (ip != 0 && mask != 0) {
                add_target((ip & mask) | (~mask));
            }
        }
    }
    add_target(INADDR_BROADCAST);            // 255.255.255.255
    add_target(htonl(INADDR_LOOPBACK));      // 127.0.0.1 (for local host smoke tests)

    // Build discovery request: "SCD?" | ver(1) | flags(0) | fnv1a64(token)
    uint8_t req[14];
    req[0] = 'S'; req[1] = 'C'; req[2] = 'D'; req[3] = '?';
    req[4] = 1;
    req[5] = 0;
    uint64_t h = fnv1a_64(cfg.token);
    for (int i = 0; i < 8; ++i) {
        req[6 + i] = static_cast<uint8_t>((h >> (8 * i)) & 0xFF);
    }

    int totalMs = (cfg.discovery_timeout_ms > 200) ? cfg.discovery_timeout_ms : 1200;
    const int attempts = 3;
    int perAttemptMs = totalMs / attempts;
    if (perAttemptMs < 100) perAttemptMs = 100;

    bool found = false;
    for (int attempt = 0; attempt < attempts && !found; ++attempt) {
        for (uint32_t ip : targets) {
            sockaddr_in dst{};
            dst.sin_family = AF_INET;
            dst.sin_addr.s_addr = ip;
            dst.sin_port = htons(static_cast<u_short>(cfg.discovery_port));
            sendto(s, reinterpret_cast<const char*>(req), sizeof(req), 0,
                   reinterpret_cast<sockaddr*>(&dst), sizeof(dst));
        }

        ULONGLONG deadline = GetTickCount64() + static_cast<ULONGLONG>(perAttemptMs);
        while (true) {
            ULONGLONG now = GetTickCount64();
            if (now >= deadline) break;
            ULONGLONG rem = deadline - now;

            fd_set rfds;
            FD_ZERO(&rfds);
            FD_SET(s, &rfds);
            timeval tv{};
            tv.tv_sec = static_cast<long>(rem / 1000);
            tv.tv_usec = static_cast<long>((rem % 1000) * 1000);
            int sel = select(0, &rfds, nullptr, nullptr, &tv);
            if (sel <= 0) break;

            uint8_t resp[256];
            sockaddr_in from{};
            int fromLen = sizeof(from);
            int n = recvfrom(s, reinterpret_cast<char*>(resp), sizeof(resp), 0,
                             reinterpret_cast<sockaddr*>(&from), &fromLen);
            if (n < 10) continue;
            if (resp[0] != 'S' || resp[1] != 'C' || resp[2] != 'D' || resp[3] != '!') continue;
            if (resp[4] != 1) continue;

            uint16_t tcpPort = static_cast<uint16_t>(resp[6]) | (static_cast<uint16_t>(resp[7]) << 8);
            uint16_t hostNameLen = static_cast<uint16_t>(resp[8]) | (static_cast<uint16_t>(resp[9]) << 8);
            std::string hostName;
            if (10 + hostNameLen <= n) {
                hostName.assign(reinterpret_cast<const char*>(resp + 10), hostNameLen);
            }

            char ipStr[INET_ADDRSTRLEN] = {};
            if (inet_ntop(AF_INET, &from.sin_addr, ipStr, sizeof(ipStr)) && tcpPort > 0) {
                outHost = ipStr;
                outPort = static_cast<int>(tcpPort);
                found = true;
                ConfigStore::instance().log(1, "Auto-discovered broker at %s:%d (host=%s)",
                                            outHost.c_str(), outPort, hostName.c_str());
                break;
            }
        }
    }

    closesocket(s);
    if (!found) {
        ConfigStore::instance().log(1, "UDP auto-discovery timed out on port %d", cfg.discovery_port);
    }
    return found;
}

class EndpointCache {
public:
    static EndpointCache& instance() {
        static EndpointCache inst;
        return inst;
    }

    bool resolve(std::string& host, int& port, bool forceRediscover) {
        const auto& cfg = ConfigStore::instance().cfg();
        if (!is_auto_host(cfg.host)) {
            host = cfg.host;
            port = cfg.port;
            return true;
        }
        std::lock_guard<std::mutex> lk(mu_);
        if (!forceRediscover && valid_) {
            host = cached_host_;
            port = cached_port_;
            return true;
        }
        valid_ = false;
        std::string h;
        int p = 0;
        if (!discover_broker_udp(h, p)) {
            return false;
        }
        cached_host_ = h;
        cached_port_ = p;
        valid_ = true;
        host = h;
        port = p;
        return true;
    }

    void invalidate(const std::string& failedHost, int failedPort) {
        std::lock_guard<std::mutex> lk(mu_);
        if (valid_ && cached_host_ == failedHost && cached_port_ == failedPort) {
            valid_ = false;
        }
    }

private:
    std::mutex mu_;
    bool valid_ = false;
    std::string cached_host_;
    int cached_port_ = 0;
};

inline SOCKET connect_tcp_endpoint(const std::string& host, int port, int timeoutMs) {
    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;

    char portStr[16];
    snprintf(portStr, sizeof(portStr), "%d", port);

    addrinfo* res = nullptr;
    if (getaddrinfo(host.c_str(), portStr, &hints, &res) != 0 || !res) {
        ConfigStore::instance().log(1, "getaddrinfo failed for %s:%s", host.c_str(), portStr);
        return INVALID_SOCKET;
    }

    SOCKET s = INVALID_SOCKET;
    for (addrinfo* p = res; p != nullptr; p = p->ai_next) {
        s = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (s == INVALID_SOCKET) continue;

        u_long nb = 1;
        ioctlsocket(s, FIONBIO, &nb);
        int cr = connect(s, p->ai_addr, static_cast<int>(p->ai_addrlen));
        if (cr == SOCKET_ERROR) {
            int err = WSAGetLastError();
            if (err == WSAEWOULDBLOCK || err == WSAEINPROGRESS) {
                fd_set wfds, efds;
                FD_ZERO(&wfds);
                FD_ZERO(&efds);
                FD_SET(s, &wfds);
                FD_SET(s, &efds);
                timeval tv{};
                tv.tv_sec = timeoutMs / 1000;
                tv.tv_usec = (timeoutMs % 1000) * 1000;
                int sel = select(0, nullptr, &wfds, &efds, &tv);
                int so_err = 0;
                int so_len = sizeof(so_err);
                if (sel <= 0 || FD_ISSET(s, &efds) ||
                    getsockopt(s, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&so_err), &so_len) != 0 ||
                    so_err != 0) {
                    closesocket(s);
                    s = INVALID_SOCKET;
                    continue;
                }
            } else {
                closesocket(s);
                s = INVALID_SOCKET;
                continue;
            }
        }
        nb = 0;
        ioctlsocket(s, FIONBIO, &nb);

        BOOL nodelay = TRUE;
        setsockopt(s, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&nodelay), sizeof(nodelay));

        tcp_keepalive ka{};
        ka.onoff = 1;
        ka.keepalivetime = 5000;
        ka.keepaliveinterval = 2000;
        DWORD bytesRet = 0;
        WSAIoctl(s, SIO_KEEPALIVE_VALS, &ka, sizeof(ka), nullptr, 0, &bytesRet, nullptr, nullptr);
        break;
    }
    freeaddrinfo(res);
    return s;
}

inline SOCKET connect_and_auth() {
    ensure_winsock();
    const auto& cfg = ConfigStore::instance().cfg();
    bool autoMode = is_auto_host(cfg.host);

    std::string host;
    int port = 0;
    if (!EndpointCache::instance().resolve(host, port, false)) {
        return INVALID_SOCKET;
    }

    SOCKET s = connect_tcp_endpoint(host, port, cfg.connect_timeout_ms);
    if (s == INVALID_SOCKET && autoMode) {
        // Cached endpoint unreachable (e.g. host IP changed or restarted) -> rediscover once!
        EndpointCache::instance().invalidate(host, port);
        if (EndpointCache::instance().resolve(host, port, true)) {
            s = connect_tcp_endpoint(host, port, cfg.connect_timeout_ms);
        }
    }

    if (s == INVALID_SOCKET) {
        ConfigStore::instance().log(1, "connect failed to %s:%d", host.c_str(), port);
        return INVALID_SOCKET;
    }

    // Send OP_AUTH
    scproto::Writer w;
    w.write_string(cfg.token);
    w.write_string(cfg.vm_name);
    w.write_u32(GetCurrentProcessId());
    std::vector<uint8_t> resp;
    if (!rpc_call(s, scproto::OP_AUTH, w, resp)) {
        ConfigStore::instance().log(1, "OP_AUTH transport failed");
        closesocket(s);
        return INVALID_SOCKET;
    }
    scproto::Reader r(resp.data(), resp.size());
    int32_t rc = -1;
    if (!r.read_i32(rc) || rc != 0) {
        ConfigStore::instance().log(1, "OP_AUTH rejected rc=0x%08x", static_cast<uint32_t>(rc));
        closesocket(s);
        return INVALID_SOCKET;
    }
    return s;
}

} // namespace sctransport
