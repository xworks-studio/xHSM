#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef NTDDI_VERSION
#define NTDDI_VERSION 0x0A000000
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

// Suppress dllimport so we can define & export all symbols via WinSCard.def
#define WINSCARDAPI
#define WINSCARDDATA
#include <winscard.h>

#include <atomic>
#include <cstring>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

#include "autoalloc.h"
#include "config.h"
#include "orig_loader.h"
#include "protocol.h"
#include "transport.h"

// ============================================================================
// Exported global DATA symbols (ordinals 78, 79, 80)
// ============================================================================
extern "C" {
const SCARD_IO_REQUEST g_rgSCardRawPci = { SCARD_PROTOCOL_RAW, sizeof(SCARD_IO_REQUEST) };
const SCARD_IO_REQUEST g_rgSCardT0Pci  = { SCARD_PROTOCOL_T0,  sizeof(SCARD_IO_REQUEST) };
const SCARD_IO_REQUEST g_rgSCardT1Pci  = { SCARD_PROTOCOL_T1,  sizeof(SCARD_IO_REQUEST) };
}

namespace {

HMODULE g_selfMod = nullptr;

void ensure_init() {
    ConfigStore::instance().init(g_selfMod);
    OrigWinSCard::instance().init(g_selfMod);
}

bool proxy_enabled() {
    ensure_init();
    return ConfigStore::instance().cfg().enabled;
}

// ============================================================================
// String / Multi-String / Buffer helpers
// ============================================================================
std::string wide_to_utf8(LPCWSTR ws, int len = -1) {
    if (!ws) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, ws, len, nullptr, 0, nullptr, nullptr);
    if (n <= 0) return {};
    if (len == -1 && n > 0) --n;
    std::string out(n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, ws, len, out.data(), n, nullptr, nullptr);
    return out;
}

std::wstring utf8_to_wide(const std::string& s) {
    if (s.empty()) return {};
    int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (n <= 0) return {};
    std::wstring out(n, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), out.data(), n);
    return out;
}

std::string ansi_to_utf8(LPCSTR as) {
    if (!as) return {};
    int wn = MultiByteToWideChar(CP_ACP, 0, as, -1, nullptr, 0);
    if (wn <= 1) return {};
    std::wstring ws(wn - 1, L'\0');
    MultiByteToWideChar(CP_ACP, 0, as, -1, ws.data(), wn);
    return wide_to_utf8(ws.c_str(), static_cast<int>(ws.size()));
}

std::string utf8_to_ansi(const std::string& s) {
    if (s.empty()) return {};
    std::wstring ws = utf8_to_wide(s);
    int an = WideCharToMultiByte(CP_ACP, 0, ws.c_str(), static_cast<int>(ws.size()), nullptr, 0, nullptr, nullptr);
    if (an <= 0) return {};
    std::string out(an, '\0');
    WideCharToMultiByte(CP_ACP, 0, ws.c_str(), static_cast<int>(ws.size()), out.data(), an, nullptr, nullptr);
    return out;
}

std::vector<std::string> parse_multisz_w(LPCWSTR msz) {
    std::vector<std::string> out;
    if (!msz) return out;
    const wchar_t* p = msz;
    while (*p) {
        size_t len = wcslen(p);
        out.push_back(wide_to_utf8(p, static_cast<int>(len)));
        p += len + 1;
    }
    return out;
}

std::vector<std::string> parse_multisz_a(LPCSTR msz) {
    std::vector<std::string> out;
    if (!msz) return out;
    const char* p = msz;
    while (*p) {
        size_t len = strlen(p);
        out.push_back(ansi_to_utf8(p));
        p += len + 1;
    }
    return out;
}

LONG write_bytes_out(const std::vector<uint8_t>& src, LPBYTE dst, LPDWORD pcbLen) {
    if (!pcbLen) return SCARD_E_INVALID_PARAMETER;
    DWORD needed = static_cast<DWORD>(src.size());
    if (!dst) {
        *pcbLen = needed;
        return SCARD_S_SUCCESS;
    }
    if (*pcbLen == SCARD_AUTOALLOCATE) {
        void* p = AutoAllocTracker::instance().alloc(needed);
        if (!p) return SCARD_E_NO_MEMORY;
        if (needed > 0) memcpy(p, src.data(), needed);
        *reinterpret_cast<LPVOID*>(dst) = p;
        *pcbLen = needed;
        return SCARD_S_SUCCESS;
    }
    if (*pcbLen < needed) {
        *pcbLen = needed;
        return SCARD_E_INSUFFICIENT_BUFFER;
    }
    if (needed > 0) memcpy(dst, src.data(), needed);
    *pcbLen = needed;
    return SCARD_S_SUCCESS;
}

LONG write_multisz_w_out(const std::vector<std::string>& list, LPWSTR dst, LPDWORD pcch) {
    if (!pcch) return SCARD_E_INVALID_PARAMETER;
    std::vector<wchar_t> buf;
    for (const auto& s : list) {
        std::wstring ws = utf8_to_wide(s);
        buf.insert(buf.end(), ws.begin(), ws.end());
        buf.push_back(L'\0');
    }
    if (buf.empty()) buf.push_back(L'\0');
    buf.push_back(L'\0');

    DWORD needed = static_cast<DWORD>(buf.size());
    if (!dst) {
        *pcch = needed;
        return SCARD_S_SUCCESS;
    }
    if (*pcch == SCARD_AUTOALLOCATE) {
        void* p = AutoAllocTracker::instance().alloc(needed * sizeof(wchar_t));
        if (!p) return SCARD_E_NO_MEMORY;
        memcpy(p, buf.data(), needed * sizeof(wchar_t));
        *reinterpret_cast<LPVOID*>(dst) = p;
        *pcch = needed;
        return SCARD_S_SUCCESS;
    }
    if (*pcch < needed) {
        *pcch = needed;
        return SCARD_E_INSUFFICIENT_BUFFER;
    }
    memcpy(dst, buf.data(), needed * sizeof(wchar_t));
    *pcch = needed;
    return SCARD_S_SUCCESS;
}

LONG write_multisz_a_out(const std::vector<std::string>& list, LPSTR dst, LPDWORD pcch) {
    if (!pcch) return SCARD_E_INVALID_PARAMETER;
    std::vector<char> buf;
    for (const auto& s : list) {
        std::string as = utf8_to_ansi(s);
        buf.insert(buf.end(), as.begin(), as.end());
        buf.push_back('\0');
    }
    if (buf.empty()) buf.push_back('\0');
    buf.push_back('\0');

    DWORD needed = static_cast<DWORD>(buf.size());
    if (!dst) {
        *pcch = needed;
        return SCARD_S_SUCCESS;
    }
    if (*pcch == SCARD_AUTOALLOCATE) {
        void* p = AutoAllocTracker::instance().alloc(needed);
        if (!p) return SCARD_E_NO_MEMORY;
        memcpy(p, buf.data(), needed);
        *reinterpret_cast<LPVOID*>(dst) = p;
        *pcch = needed;
        return SCARD_S_SUCCESS;
    }
    if (*pcch < needed) {
        *pcch = needed;
        return SCARD_E_INSUFFICIENT_BUFFER;
    }
    memcpy(dst, buf.data(), needed);
    *pcch = needed;
    return SCARD_S_SUCCESS;
}

LONG write_str_w_out(const std::string& utf8, LPWSTR dst, LPDWORD pcch) {
    if (!pcch) return SCARD_E_INVALID_PARAMETER;
    std::wstring ws = utf8_to_wide(utf8);
    DWORD needed = static_cast<DWORD>(ws.size() + 1);
    if (!dst) {
        *pcch = needed;
        return SCARD_S_SUCCESS;
    }
    if (*pcch == SCARD_AUTOALLOCATE) {
        void* p = AutoAllocTracker::instance().alloc(needed * sizeof(wchar_t));
        if (!p) return SCARD_E_NO_MEMORY;
        memcpy(p, ws.c_str(), needed * sizeof(wchar_t));
        *reinterpret_cast<LPVOID*>(dst) = p;
        *pcch = needed;
        return SCARD_S_SUCCESS;
    }
    if (*pcch < needed) {
        *pcch = needed;
        return SCARD_E_INSUFFICIENT_BUFFER;
    }
    memcpy(dst, ws.c_str(), needed * sizeof(wchar_t));
    *pcch = needed;
    return SCARD_S_SUCCESS;
}

LONG write_str_a_out(const std::string& utf8, LPSTR dst, LPDWORD pcch) {
    if (!pcch) return SCARD_E_INVALID_PARAMETER;
    std::string as = utf8_to_ansi(utf8);
    DWORD needed = static_cast<DWORD>(as.size() + 1);
    if (!dst) {
        *pcch = needed;
        return SCARD_S_SUCCESS;
    }
    if (*pcch == SCARD_AUTOALLOCATE) {
        void* p = AutoAllocTracker::instance().alloc(needed);
        if (!p) return SCARD_E_NO_MEMORY;
        memcpy(p, as.c_str(), needed);
        *reinterpret_cast<LPVOID*>(dst) = p;
        *pcch = needed;
        return SCARD_S_SUCCESS;
    }
    if (*pcch < needed) {
        *pcch = needed;
        return SCARD_E_INSUFFICIENT_BUFFER;
    }
    memcpy(dst, as.c_str(), needed);
    *pcch = needed;
    return SCARD_S_SUCCESS;
}

// ============================================================================
// Remote Context & Card Handle Tables
// ============================================================================
struct CtxObj {
    uint32_t remoteId = 0;
    SOCKET sock = INVALID_SOCKET;
    std::mutex ioMu;

    ~CtxObj() {
        if (sock != INVALID_SOCKET) {
            closesocket(sock);
            sock = INVALID_SOCKET;
        }
    }
};

struct CardObj {
    uint32_t remoteId = 0;
    uint32_t remoteCtxId = 0;
    SOCKET sock = INVALID_SOCKET;
    std::mutex ioMu;

    ~CardObj() {
        if (sock != INVALID_SOCKET) {
            closesocket(sock);
            sock = INVALID_SOCKET;
        }
    }
};

std::mutex g_handleMu;
std::atomic<uint32_t> g_localHandleSeq{ 0x1000 };
std::unordered_map<SCARDCONTEXT, std::shared_ptr<CtxObj>> g_ctxMap;
std::unordered_map<SCARDHANDLE, std::shared_ptr<CardObj>> g_cardMap;

SCARDCONTEXT alloc_local_ctx() {
    return static_cast<SCARDCONTEXT>(g_localHandleSeq.fetch_add(1));
}

SCARDHANDLE alloc_local_card() {
    return static_cast<SCARDHANDLE>(g_localHandleSeq.fetch_add(1));
}

std::shared_ptr<CtxObj> find_ctx(SCARDCONTEXT h) {
    std::lock_guard<std::mutex> lk(g_handleMu);
    auto it = g_ctxMap.find(h);
    return (it != g_ctxMap.end()) ? it->second : nullptr;
}

std::shared_ptr<CardObj> find_card(SCARDHANDLE h) {
    std::lock_guard<std::mutex> lk(g_handleMu);
    auto it = g_cardMap.find(h);
    return (it != g_cardMap.end()) ? it->second : nullptr;
}

// Local signaled started event for proxy mode
HANDLE g_startedEvent = nullptr;
HANDLE g_newReaderEvent = nullptr;
std::mutex g_eventMu;

HANDLE get_proxy_started_event() {
    std::lock_guard<std::mutex> lk(g_eventMu);
    if (!g_startedEvent) {
        g_startedEvent = CreateEventW(nullptr, TRUE, TRUE, nullptr);
    }
    return g_startedEvent;
}

HANDLE get_proxy_new_reader_event() {
    std::lock_guard<std::mutex> lk(g_eventMu);
    if (!g_newReaderEvent) {
        g_newReaderEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    }
    return g_newReaderEvent;
}

// Helper to forward to original WinSCard DLL when proxy disabled or for local DB APIs
#define CALL_ORIG(fn_name, fn_type, ...)                                       \
    do {                                                                       \
        ensure_init();                                                         \
        auto _fn = OrigWinSCard::instance().get<fn_type>(#fn_name);            \
        if (!_fn) return SCARD_E_NO_SERVICE;                                   \
        return _fn(__VA_ARGS__);                                               \
    } while (0)

} // namespace

// ============================================================================
// DllMain (keep minimal and loader-lock safe!)
// ============================================================================
BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID /*lpvReserved*/) {
    if (fdwReason == DLL_PROCESS_ATTACH) {
        g_selfMod = hinstDLL;
        DisableThreadLibraryCalls(hinstDLL);
    }
    return TRUE;
}

// ============================================================================
// Remote-routed Core WinSCard APIs
// ============================================================================

LONG WINAPI SCardEstablishContext(DWORD dwScope, LPCVOID pvReserved1, LPCVOID pvReserved2, LPSCARDCONTEXT phContext) {
    if (!proxy_enabled()) {
        CALL_ORIG(SCardEstablishContext, decltype(&SCardEstablishContext), dwScope, pvReserved1, pvReserved2, phContext);
    }
    if (!phContext) return SCARD_E_INVALID_PARAMETER;
    *phContext = 0;

    SOCKET s = sctransport::connect_and_auth();
    if (s == INVALID_SOCKET) {
        return SCARD_E_NO_SERVICE;
    }

    scproto::Writer w;
    w.write_u32(dwScope);
    std::vector<uint8_t> resp;
    if (!sctransport::rpc_call(s, scproto::OP_ESTABLISH_CONTEXT, w, resp)) {
        closesocket(s);
        return SCARD_E_COMM_DATA_LOST;
    }
    scproto::Reader r(resp.data(), resp.size());
    int32_t rc = SCARD_E_COMM_DATA_LOST;
    uint32_t remoteId = 0;
    if (!r.read_i32(rc) || !r.read_u32(remoteId)) {
        closesocket(s);
        return SCARD_E_COMM_DATA_LOST;
    }
    if (rc != SCARD_S_SUCCESS) {
        closesocket(s);
        return rc;
    }

    auto obj = std::make_shared<CtxObj>();
    obj->remoteId = remoteId;
    obj->sock = s;
    SCARDCONTEXT localH = alloc_local_ctx();
    {
        std::lock_guard<std::mutex> lk(g_handleMu);
        g_ctxMap[localH] = std::move(obj);
    }
    *phContext = localH;
    ConfigStore::instance().log(2, "SCardEstablishContext -> local=%llu remote=%u",
                                static_cast<unsigned long long>(localH), remoteId);
    return SCARD_S_SUCCESS;
}

LONG WINAPI SCardReleaseContext(SCARDCONTEXT hContext) {
    if (!proxy_enabled()) {
        CALL_ORIG(SCardReleaseContext, decltype(&SCardReleaseContext), hContext);
    }
    std::shared_ptr<CtxObj> ctx;
    {
        std::lock_guard<std::mutex> lk(g_handleMu);
        auto it = g_ctxMap.find(hContext);
        if (it == g_ctxMap.end()) return SCARD_E_INVALID_HANDLE;
        ctx = std::move(it->second);
        g_ctxMap.erase(it);
    }
    std::lock_guard<std::mutex> ioLk(ctx->ioMu);
    scproto::Writer w;
    w.write_u32(ctx->remoteId);
    std::vector<uint8_t> resp;
    int32_t rc = SCARD_S_SUCCESS;
    if (sctransport::rpc_call(ctx->sock, scproto::OP_RELEASE_CONTEXT, w, resp)) {
        scproto::Reader r(resp.data(), resp.size());
        r.read_i32(rc);
    }
    closesocket(ctx->sock);
    ctx->sock = INVALID_SOCKET;
    return rc;
}

LONG WINAPI SCardCancel(SCARDCONTEXT hContext) {
    if (!proxy_enabled()) {
        CALL_ORIG(SCardCancel, decltype(&SCardCancel), hContext);
    }
    auto ctx = find_ctx(hContext);
    if (!ctx) return SCARD_E_INVALID_HANDLE;

    // Dedicated ephemeral connection so we never deadlock on a blocked SCardGetStatusChange!
    SOCKET s = sctransport::connect_and_auth();
    if (s == INVALID_SOCKET) return SCARD_E_NO_SERVICE;

    scproto::Writer w;
    w.write_u32(ctx->remoteId);
    std::vector<uint8_t> resp;
    int32_t rc = SCARD_E_COMM_DATA_LOST;
    if (sctransport::rpc_call(s, scproto::OP_CANCEL, w, resp)) {
        scproto::Reader r(resp.data(), resp.size());
        r.read_i32(rc);
    }
    closesocket(s);
    return rc;
}

LONG WINAPI SCardIsValidContext(SCARDCONTEXT hContext) {
    if (!proxy_enabled()) {
        CALL_ORIG(SCardIsValidContext, decltype(&SCardIsValidContext), hContext);
    }
    auto ctx = find_ctx(hContext);
    if (!ctx) return SCARD_E_INVALID_HANDLE;
    std::lock_guard<std::mutex> ioLk(ctx->ioMu);
    scproto::Writer w;
    w.write_u32(ctx->remoteId);
    std::vector<uint8_t> resp;
    if (!sctransport::rpc_call(ctx->sock, scproto::OP_IS_VALID_CONTEXT, w, resp)) {
        return SCARD_E_INVALID_HANDLE;
    }
    scproto::Reader r(resp.data(), resp.size());
    int32_t rc = SCARD_E_INVALID_HANDLE;
    r.read_i32(rc);
    return rc;
}

static LONG list_readers_remote(SCARDCONTEXT hContext, const std::vector<std::string>* groups,
                                std::vector<std::string>& outReaders) {
    auto ctx = find_ctx(hContext);
    if (!ctx) return SCARD_E_INVALID_HANDLE;
    std::lock_guard<std::mutex> ioLk(ctx->ioMu);
    scproto::Writer w;
    w.write_u32(ctx->remoteId);
    w.write_opt_string_list(groups);
    std::vector<uint8_t> resp;
    if (!sctransport::rpc_call(ctx->sock, scproto::OP_LIST_READERS, w, resp)) {
        return SCARD_E_COMM_DATA_LOST;
    }
    scproto::Reader r(resp.data(), resp.size());
    int32_t rc = SCARD_E_COMM_DATA_LOST;
    bool present = false;
    if (!r.read_i32(rc) || !r.read_opt_string_list(outReaders, present)) {
        return SCARD_E_COMM_DATA_LOST;
    }
    return rc;
}

LONG WINAPI SCardListReadersW(SCARDCONTEXT hContext, LPCWSTR mszGroups, LPWSTR mszReaders, LPDWORD pcchReaders) {
    if (!proxy_enabled() || hContext == 0) {
        CALL_ORIG(SCardListReadersW, decltype(&SCardListReadersW), hContext, mszGroups, mszReaders, pcchReaders);
    }
    std::vector<std::string> grpList;
    const std::vector<std::string>* grpPtr = nullptr;
    if (mszGroups) {
        grpList = parse_multisz_w(mszGroups);
        grpPtr = &grpList;
    }
    std::vector<std::string> readers;
    LONG rc = list_readers_remote(hContext, grpPtr, readers);
    if (rc != SCARD_S_SUCCESS) return rc;
    return write_multisz_w_out(readers, mszReaders, pcchReaders);
}

LONG WINAPI SCardListReadersA(SCARDCONTEXT hContext, LPCSTR mszGroups, LPSTR mszReaders, LPDWORD pcchReaders) {
    if (!proxy_enabled() || hContext == 0) {
        CALL_ORIG(SCardListReadersA, decltype(&SCardListReadersA), hContext, mszGroups, mszReaders, pcchReaders);
    }
    std::vector<std::string> grpList;
    const std::vector<std::string>* grpPtr = nullptr;
    if (mszGroups) {
        grpList = parse_multisz_a(mszGroups);
        grpPtr = &grpList;
    }
    std::vector<std::string> readers;
    LONG rc = list_readers_remote(hContext, grpPtr, readers);
    if (rc != SCARD_S_SUCCESS) return rc;
    return write_multisz_a_out(readers, mszReaders, pcchReaders);
}

static LONG list_groups_remote(SCARDCONTEXT hContext, std::vector<std::string>& outGroups) {
    auto ctx = find_ctx(hContext);
    if (!ctx) return SCARD_E_INVALID_HANDLE;
    std::lock_guard<std::mutex> ioLk(ctx->ioMu);
    scproto::Writer w;
    w.write_u32(ctx->remoteId);
    std::vector<uint8_t> resp;
    if (!sctransport::rpc_call(ctx->sock, scproto::OP_LIST_READER_GROUPS, w, resp)) {
        return SCARD_E_COMM_DATA_LOST;
    }
    scproto::Reader r(resp.data(), resp.size());
    int32_t rc = SCARD_E_COMM_DATA_LOST;
    bool present = false;
    if (!r.read_i32(rc) || !r.read_opt_string_list(outGroups, present)) {
        return SCARD_E_COMM_DATA_LOST;
    }
    return rc;
}

LONG WINAPI SCardListReaderGroupsW(SCARDCONTEXT hContext, LPWSTR mszGroups, LPDWORD pcchGroups) {
    if (!proxy_enabled() || hContext == 0) {
        CALL_ORIG(SCardListReaderGroupsW, decltype(&SCardListReaderGroupsW), hContext, mszGroups, pcchGroups);
    }
    std::vector<std::string> groups;
    LONG rc = list_groups_remote(hContext, groups);
    if (rc != SCARD_S_SUCCESS) return rc;
    return write_multisz_w_out(groups, mszGroups, pcchGroups);
}

LONG WINAPI SCardListReaderGroupsA(SCARDCONTEXT hContext, LPSTR mszGroups, LPDWORD pcchGroups) {
    if (!proxy_enabled() || hContext == 0) {
        CALL_ORIG(SCardListReaderGroupsA, decltype(&SCardListReaderGroupsA), hContext, mszGroups, pcchGroups);
    }
    std::vector<std::string> groups;
    LONG rc = list_groups_remote(hContext, groups);
    if (rc != SCARD_S_SUCCESS) return rc;
    return write_multisz_a_out(groups, mszGroups, pcchGroups);
}

template <typename ReaderStateT, typename ToUtf8Fn>
static LONG get_status_change_impl(SCARDCONTEXT hContext, DWORD dwTimeout,
                                   ReaderStateT* rgReaderStates, DWORD cReaders, ToUtf8Fn toUtf8) {
    auto ctx = find_ctx(hContext);
    if (!ctx) return SCARD_E_INVALID_HANDLE;

    // Dedicated connection so blocking SCardGetStatusChange never starves other calls on hContext!
    SOCKET s = sctransport::connect_and_auth();
    if (s == INVALID_SOCKET) return SCARD_E_NO_SERVICE;

    scproto::Writer w;
    w.write_u32(ctx->remoteId);
    w.write_u32(dwTimeout);
    w.write_u32(cReaders);
    for (DWORD i = 0; i < cReaders; ++i) {
        w.write_string(toUtf8(rgReaderStates[i].szReader));
        w.write_u32(rgReaderStates[i].dwCurrentState);
        DWORD atrLen = rgReaderStates[i].cbAtr;
        if (atrLen > 36) atrLen = 36;
        w.write_bytes(rgReaderStates[i].rgbAtr, atrLen);
    }

    std::vector<uint8_t> resp;
    if (!sctransport::rpc_call(s, scproto::OP_GET_STATUS_CHANGE, w, resp)) {
        closesocket(s);
        return SCARD_E_COMM_DATA_LOST;
    }
    closesocket(s);

    scproto::Reader r(resp.data(), resp.size());
    int32_t rc = SCARD_E_COMM_DATA_LOST;
    uint32_t outCnt = 0;
    if (!r.read_i32(rc) || !r.read_u32(outCnt)) return SCARD_E_COMM_DATA_LOST;
    if (rc != SCARD_S_SUCCESS) return rc;

    DWORD n = (outCnt < cReaders) ? outCnt : cReaders;
    for (DWORD i = 0; i < n; ++i) {
        uint32_t ev = 0;
        std::vector<uint8_t> atr;
        if (!r.read_u32(ev) || !r.read_bytes(atr)) return SCARD_E_COMM_DATA_LOST;
        rgReaderStates[i].dwEventState = ev;
        DWORD copyLen = static_cast<DWORD>(atr.size());
        if (copyLen > 36) copyLen = 36;
        rgReaderStates[i].cbAtr = copyLen;
        if (copyLen > 0) memcpy(rgReaderStates[i].rgbAtr, atr.data(), copyLen);
    }
    return SCARD_S_SUCCESS;
}

LONG WINAPI SCardGetStatusChangeW(SCARDCONTEXT hContext, DWORD dwTimeout, LPSCARD_READERSTATEW rgReaderStates, DWORD cReaders) {
    if (!proxy_enabled()) {
        CALL_ORIG(SCardGetStatusChangeW, decltype(&SCardGetStatusChangeW), hContext, dwTimeout, rgReaderStates, cReaders);
    }
    return get_status_change_impl(hContext, dwTimeout, rgReaderStates, cReaders,
                                  [](LPCWSTR p) { return wide_to_utf8(p); });
}

LONG WINAPI SCardGetStatusChangeA(SCARDCONTEXT hContext, DWORD dwTimeout, LPSCARD_READERSTATEA rgReaderStates, DWORD cReaders) {
    if (!proxy_enabled()) {
        CALL_ORIG(SCardGetStatusChangeA, decltype(&SCardGetStatusChangeA), hContext, dwTimeout, rgReaderStates, cReaders);
    }
    return get_status_change_impl(hContext, dwTimeout, rgReaderStates, cReaders,
                                  [](LPCSTR p) { return ansi_to_utf8(p); });
}

static LONG connect_remote(SCARDCONTEXT hContext, const std::string& readerUtf8,
                           DWORD dwShareMode, DWORD dwPreferredProtocols,
                           LPSCARDHANDLE phCard, LPDWORD pdwActiveProtocol) {
    if (!phCard) return SCARD_E_INVALID_PARAMETER;
    *phCard = 0;
    auto ctx = find_ctx(hContext);
    if (!ctx) return SCARD_E_INVALID_HANDLE;

    // Dedicated connection per card handle so transactions on card A never block card B or ctx
    SOCKET s = sctransport::connect_and_auth();
    if (s == INVALID_SOCKET) return SCARD_E_NO_SERVICE;

    scproto::Writer w;
    w.write_u32(ctx->remoteId);
    w.write_string(readerUtf8);
    w.write_u32(dwShareMode);
    w.write_u32(dwPreferredProtocols);

    std::vector<uint8_t> resp;
    if (!sctransport::rpc_call(s, scproto::OP_CONNECT, w, resp)) {
        closesocket(s);
        return SCARD_E_COMM_DATA_LOST;
    }
    scproto::Reader r(resp.data(), resp.size());
    int32_t rc = SCARD_E_COMM_DATA_LOST;
    uint32_t remoteCardId = 0;
    uint32_t activeProto = 0;
    if (!r.read_i32(rc) || !r.read_u32(remoteCardId) || !r.read_u32(activeProto)) {
        closesocket(s);
        return SCARD_E_COMM_DATA_LOST;
    }
    if (rc != SCARD_S_SUCCESS) {
        closesocket(s);
        return rc;
    }

    auto card = std::make_shared<CardObj>();
    card->remoteId = remoteCardId;
    card->remoteCtxId = ctx->remoteId;
    card->sock = s;
    SCARDHANDLE localCard = alloc_local_card();
    {
        std::lock_guard<std::mutex> lk(g_handleMu);
        g_cardMap[localCard] = std::move(card);
    }
    *phCard = localCard;
    if (pdwActiveProtocol) *pdwActiveProtocol = activeProto;
    ConfigStore::instance().log(2, "SCardConnect(%s) -> local=%llu remote=%u proto=%u",
                                readerUtf8.c_str(), static_cast<unsigned long long>(localCard), remoteCardId, activeProto);
    return SCARD_S_SUCCESS;
}

LONG WINAPI SCardConnectW(SCARDCONTEXT hContext, LPCWSTR szReader, DWORD dwShareMode,
                          DWORD dwPreferredProtocols, LPSCARDHANDLE phCard, LPDWORD pdwActiveProtocol) {
    if (!proxy_enabled()) {
        CALL_ORIG(SCardConnectW, decltype(&SCardConnectW), hContext, szReader, dwShareMode, dwPreferredProtocols, phCard, pdwActiveProtocol);
    }
    if (!szReader) return SCARD_E_INVALID_PARAMETER;
    return connect_remote(hContext, wide_to_utf8(szReader), dwShareMode, dwPreferredProtocols, phCard, pdwActiveProtocol);
}

LONG WINAPI SCardConnectA(SCARDCONTEXT hContext, LPCSTR szReader, DWORD dwShareMode,
                          DWORD dwPreferredProtocols, LPSCARDHANDLE phCard, LPDWORD pdwActiveProtocol) {
    if (!proxy_enabled()) {
        CALL_ORIG(SCardConnectA, decltype(&SCardConnectA), hContext, szReader, dwShareMode, dwPreferredProtocols, phCard, pdwActiveProtocol);
    }
    if (!szReader) return SCARD_E_INVALID_PARAMETER;
    return connect_remote(hContext, ansi_to_utf8(szReader), dwShareMode, dwPreferredProtocols, phCard, pdwActiveProtocol);
}

LONG WINAPI SCardReconnect(SCARDHANDLE hCard, DWORD dwShareMode, DWORD dwPreferredProtocols,
                           DWORD dwInitialization, LPDWORD pdwActiveProtocol) {
    if (!proxy_enabled()) {
        CALL_ORIG(SCardReconnect, decltype(&SCardReconnect), hCard, dwShareMode, dwPreferredProtocols, dwInitialization, pdwActiveProtocol);
    }
    auto card = find_card(hCard);
    if (!card) return SCARD_E_INVALID_HANDLE;
    std::lock_guard<std::mutex> ioLk(card->ioMu);
    scproto::Writer w;
    w.write_u32(card->remoteId);
    w.write_u32(dwShareMode);
    w.write_u32(dwPreferredProtocols);
    w.write_u32(dwInitialization);
    std::vector<uint8_t> resp;
    if (!sctransport::rpc_call(card->sock, scproto::OP_RECONNECT, w, resp)) {
        return SCARD_E_COMM_DATA_LOST;
    }
    scproto::Reader r(resp.data(), resp.size());
    int32_t rc = SCARD_E_COMM_DATA_LOST;
    uint32_t active = 0;
    if (!r.read_i32(rc) || !r.read_u32(active)) return SCARD_E_COMM_DATA_LOST;
    if (rc == SCARD_S_SUCCESS && pdwActiveProtocol) *pdwActiveProtocol = active;
    return rc;
}

LONG WINAPI SCardDisconnect(SCARDHANDLE hCard, DWORD dwDisposition) {
    if (!proxy_enabled()) {
        CALL_ORIG(SCardDisconnect, decltype(&SCardDisconnect), hCard, dwDisposition);
    }
    std::shared_ptr<CardObj> card;
    {
        std::lock_guard<std::mutex> lk(g_handleMu);
        auto it = g_cardMap.find(hCard);
        if (it == g_cardMap.end()) return SCARD_E_INVALID_HANDLE;
        card = std::move(it->second);
        g_cardMap.erase(it);
    }
    std::lock_guard<std::mutex> ioLk(card->ioMu);
    scproto::Writer w;
    w.write_u32(card->remoteId);
    w.write_u32(dwDisposition);
    std::vector<uint8_t> resp;
    int32_t rc = SCARD_S_SUCCESS;
    if (sctransport::rpc_call(card->sock, scproto::OP_DISCONNECT, w, resp)) {
        scproto::Reader r(resp.data(), resp.size());
        r.read_i32(rc);
    }
    closesocket(card->sock);
    card->sock = INVALID_SOCKET;
    return rc;
}

LONG WINAPI SCardBeginTransaction(SCARDHANDLE hCard) {
    if (!proxy_enabled()) {
        CALL_ORIG(SCardBeginTransaction, decltype(&SCardBeginTransaction), hCard);
    }
    auto card = find_card(hCard);
    if (!card) return SCARD_E_INVALID_HANDLE;
    std::lock_guard<std::mutex> ioLk(card->ioMu);
    scproto::Writer w;
    w.write_u32(card->remoteId);
    std::vector<uint8_t> resp;
    if (!sctransport::rpc_call(card->sock, scproto::OP_BEGIN_TRANSACTION, w, resp)) {
        return SCARD_E_COMM_DATA_LOST;
    }
    scproto::Reader r(resp.data(), resp.size());
    int32_t rc = SCARD_E_COMM_DATA_LOST;
    r.read_i32(rc);
    return rc;
}

LONG WINAPI SCardEndTransaction(SCARDHANDLE hCard, DWORD dwDisposition) {
    if (!proxy_enabled()) {
        CALL_ORIG(SCardEndTransaction, decltype(&SCardEndTransaction), hCard, dwDisposition);
    }
    auto card = find_card(hCard);
    if (!card) return SCARD_E_INVALID_HANDLE;
    std::lock_guard<std::mutex> ioLk(card->ioMu);
    scproto::Writer w;
    w.write_u32(card->remoteId);
    w.write_u32(dwDisposition);
    std::vector<uint8_t> resp;
    if (!sctransport::rpc_call(card->sock, scproto::OP_END_TRANSACTION, w, resp)) {
        return SCARD_E_COMM_DATA_LOST;
    }
    scproto::Reader r(resp.data(), resp.size());
    int32_t rc = SCARD_E_COMM_DATA_LOST;
    r.read_i32(rc);
    return rc;
}

LONG WINAPI SCardTransmit(SCARDHANDLE hCard, LPCSCARD_IO_REQUEST pioSendPci, LPCBYTE pbSendBuffer,
                          DWORD cbSendLength, LPSCARD_IO_REQUEST pioRecvPci, LPBYTE pbRecvBuffer,
                          LPDWORD pcbRecvLength) {
    if (!proxy_enabled()) {
        CALL_ORIG(SCardTransmit, decltype(&SCardTransmit), hCard, pioSendPci, pbSendBuffer, cbSendLength, pioRecvPci, pbRecvBuffer, pcbRecvLength);
    }
    if (!pioSendPci || !pcbRecvLength) return SCARD_E_INVALID_PARAMETER;
    auto card = find_card(hCard);
    if (!card) return SCARD_E_INVALID_HANDLE;

    std::lock_guard<std::mutex> ioLk(card->ioMu);
    scproto::Writer w;
    w.write_u32(card->remoteId);
    w.write_u32(pioSendPci->dwProtocol);
    DWORD extraLen = (pioSendPci->cbPciLength > sizeof(SCARD_IO_REQUEST))
                         ? (pioSendPci->cbPciLength - sizeof(SCARD_IO_REQUEST))
                         : 0;
    const uint8_t* extraPtr = reinterpret_cast<const uint8_t*>(pioSendPci) + sizeof(SCARD_IO_REQUEST);
    w.write_bytes(extraPtr, extraLen);
    w.write_bytes(pbSendBuffer, cbSendLength);
    w.write_u8(pioRecvPci ? 1 : 0);
    w.write_u32(*pcbRecvLength);

    std::vector<uint8_t> resp;
    if (!sctransport::rpc_call(card->sock, scproto::OP_TRANSMIT, w, resp)) {
        return SCARD_E_COMM_DATA_LOST;
    }
    scproto::Reader r(resp.data(), resp.size());
    int32_t rc = SCARD_E_COMM_DATA_LOST;
    uint32_t recvProto = 0;
    std::vector<uint8_t> recvExtra;
    std::vector<uint8_t> recvBuf;
    if (!r.read_i32(rc) || !r.read_u32(recvProto) || !r.read_bytes(recvExtra) || !r.read_bytes(recvBuf)) {
        return SCARD_E_COMM_DATA_LOST;
    }
    if (rc != SCARD_S_SUCCESS) return rc;

    if (pioRecvPci) {
        pioRecvPci->dwProtocol = recvProto;
        DWORD totalPci = static_cast<DWORD>(sizeof(SCARD_IO_REQUEST) + recvExtra.size());
        if (pioRecvPci->cbPciLength >= totalPci && !recvExtra.empty()) {
            memcpy(reinterpret_cast<uint8_t*>(pioRecvPci) + sizeof(SCARD_IO_REQUEST), recvExtra.data(), recvExtra.size());
            pioRecvPci->cbPciLength = totalPci;
        } else {
            pioRecvPci->cbPciLength = sizeof(SCARD_IO_REQUEST);
        }
    }

    if (*pcbRecvLength < recvBuf.size()) {
        *pcbRecvLength = static_cast<DWORD>(recvBuf.size());
        return SCARD_E_INSUFFICIENT_BUFFER;
    }
    if (pbRecvBuffer && !recvBuf.empty()) {
        memcpy(pbRecvBuffer, recvBuf.data(), recvBuf.size());
    }
    *pcbRecvLength = static_cast<DWORD>(recvBuf.size());
    return SCARD_S_SUCCESS;
}

LONG WINAPI SCardControl(SCARDHANDLE hCard, DWORD dwControlCode, LPCVOID lpInBuffer, DWORD cbInBufferSize,
                         LPVOID lpOutBuffer, DWORD cbOutBufferSize, LPDWORD lpBytesReturned) {
    if (!proxy_enabled()) {
        CALL_ORIG(SCardControl, decltype(&SCardControl), hCard, dwControlCode, lpInBuffer, cbInBufferSize, lpOutBuffer, cbOutBufferSize, lpBytesReturned);
    }
    if (!lpBytesReturned) return SCARD_E_INVALID_PARAMETER;
    auto card = find_card(hCard);
    if (!card) return SCARD_E_INVALID_HANDLE;

    std::lock_guard<std::mutex> ioLk(card->ioMu);
    scproto::Writer w;
    w.write_u32(card->remoteId);
    w.write_u32(dwControlCode);
    w.write_bytes(lpInBuffer, cbInBufferSize);
    w.write_u32(cbOutBufferSize);

    std::vector<uint8_t> resp;
    if (!sctransport::rpc_call(card->sock, scproto::OP_CONTROL, w, resp)) {
        return SCARD_E_COMM_DATA_LOST;
    }
    scproto::Reader r(resp.data(), resp.size());
    int32_t rc = SCARD_E_COMM_DATA_LOST;
    std::vector<uint8_t> outBuf;
    if (!r.read_i32(rc) || !r.read_bytes(outBuf)) return SCARD_E_COMM_DATA_LOST;
    if (rc != SCARD_S_SUCCESS) return rc;

    if (cbOutBufferSize < outBuf.size()) {
        *lpBytesReturned = static_cast<DWORD>(outBuf.size());
        return SCARD_E_INSUFFICIENT_BUFFER;
    }
    if (lpOutBuffer && !outBuf.empty()) {
        memcpy(lpOutBuffer, outBuf.data(), outBuf.size());
    }
    *lpBytesReturned = static_cast<DWORD>(outBuf.size());
    return SCARD_S_SUCCESS;
}

static LONG status_remote(SCARDHANDLE hCard, std::vector<std::string>& names,
                          DWORD& state, DWORD& proto, std::vector<uint8_t>& atr) {
    auto card = find_card(hCard);
    if (!card) return SCARD_E_INVALID_HANDLE;
    std::lock_guard<std::mutex> ioLk(card->ioMu);
    scproto::Writer w;
    w.write_u32(card->remoteId);
    std::vector<uint8_t> resp;
    if (!sctransport::rpc_call(card->sock, scproto::OP_STATUS, w, resp)) {
        return SCARD_E_COMM_DATA_LOST;
    }
    scproto::Reader r(resp.data(), resp.size());
    int32_t rc = SCARD_E_COMM_DATA_LOST;
    bool present = false;
    uint32_t st = 0, pr = 0;
    if (!r.read_i32(rc) || !r.read_opt_string_list(names, present) || !r.read_u32(st) || !r.read_u32(pr) || !r.read_bytes(atr)) {
        return SCARD_E_COMM_DATA_LOST;
    }
    state = st;
    proto = pr;
    return rc;
}

LONG WINAPI SCardStatusW(SCARDHANDLE hCard, LPWSTR mszReaderNames, LPDWORD pcchReaderLen,
                         LPDWORD pdwState, LPDWORD pdwProtocol, LPBYTE pbAtr, LPDWORD pcbAtrLen) {
    if (!proxy_enabled()) {
        CALL_ORIG(SCardStatusW, decltype(&SCardStatusW), hCard, mszReaderNames, pcchReaderLen, pdwState, pdwProtocol, pbAtr, pcbAtrLen);
    }
    std::vector<std::string> names;
    DWORD st = 0, pr = 0;
    std::vector<uint8_t> atr;
    LONG rc = status_remote(hCard, names, st, pr, atr);
    if (rc != SCARD_S_SUCCESS) return rc;

    if (pdwState) *pdwState = st;
    if (pdwProtocol) *pdwProtocol = pr;
    if (pcchReaderLen) {
        LONG r1 = write_multisz_w_out(names, mszReaderNames, pcchReaderLen);
        if (r1 != SCARD_S_SUCCESS) return r1;
    }
    if (pcbAtrLen) {
        LONG r2 = write_bytes_out(atr, pbAtr, pcbAtrLen);
        if (r2 != SCARD_S_SUCCESS) return r2;
    }
    return SCARD_S_SUCCESS;
}

LONG WINAPI SCardStatusA(SCARDHANDLE hCard, LPSTR mszReaderNames, LPDWORD pcchReaderLen,
                         LPDWORD pdwState, LPDWORD pdwProtocol, LPBYTE pbAtr, LPDWORD pcbAtrLen) {
    if (!proxy_enabled()) {
        CALL_ORIG(SCardStatusA, decltype(&SCardStatusA), hCard, mszReaderNames, pcchReaderLen, pdwState, pdwProtocol, pbAtr, pcbAtrLen);
    }
    std::vector<std::string> names;
    DWORD st = 0, pr = 0;
    std::vector<uint8_t> atr;
    LONG rc = status_remote(hCard, names, st, pr, atr);
    if (rc != SCARD_S_SUCCESS) return rc;

    if (pdwState) *pdwState = st;
    if (pdwProtocol) *pdwProtocol = pr;
    if (pcchReaderLen) {
        LONG r1 = write_multisz_a_out(names, mszReaderNames, pcchReaderLen);
        if (r1 != SCARD_S_SUCCESS) return r1;
    }
    if (pcbAtrLen) {
        LONG r2 = write_bytes_out(atr, pbAtr, pcbAtrLen);
        if (r2 != SCARD_S_SUCCESS) return r2;
    }
    return SCARD_S_SUCCESS;
}

LONG WINAPI SCardState(SCARDHANDLE hCard, LPDWORD pdwState, LPDWORD pdwProtocol, LPBYTE pbAtr, LPDWORD pcbAtrLen) {
    if (!proxy_enabled()) {
        CALL_ORIG(SCardState, decltype(&SCardState), hCard, pdwState, pdwProtocol, pbAtr, pcbAtrLen);
    }
    auto card = find_card(hCard);
    if (!card) return SCARD_E_INVALID_HANDLE;
    std::lock_guard<std::mutex> ioLk(card->ioMu);
    scproto::Writer w;
    w.write_u32(card->remoteId);
    std::vector<uint8_t> resp;
    if (!sctransport::rpc_call(card->sock, scproto::OP_STATE, w, resp)) {
        return SCARD_E_COMM_DATA_LOST;
    }
    scproto::Reader r(resp.data(), resp.size());
    int32_t rc = SCARD_E_COMM_DATA_LOST;
    uint32_t st = 0, pr = 0;
    std::vector<uint8_t> atr;
    if (!r.read_i32(rc) || !r.read_u32(st) || !r.read_u32(pr) || !r.read_bytes(atr)) {
        return SCARD_E_COMM_DATA_LOST;
    }
    if (rc != SCARD_S_SUCCESS) return rc;
    if (pdwState) *pdwState = st;
    if (pdwProtocol) *pdwProtocol = pr;
    if (pcbAtrLen) return write_bytes_out(atr, pbAtr, pcbAtrLen);
    return SCARD_S_SUCCESS;
}

LONG WINAPI SCardGetAttrib(SCARDHANDLE hCard, DWORD dwAttrId, LPBYTE pbAttr, LPDWORD pcbAttrLen) {
    if (!proxy_enabled()) {
        CALL_ORIG(SCardGetAttrib, decltype(&SCardGetAttrib), hCard, dwAttrId, pbAttr, pcbAttrLen);
    }
    auto card = find_card(hCard);
    if (!card) return SCARD_E_INVALID_HANDLE;
    std::lock_guard<std::mutex> ioLk(card->ioMu);
    scproto::Writer w;
    w.write_u32(card->remoteId);
    w.write_u32(dwAttrId);
    std::vector<uint8_t> resp;
    if (!sctransport::rpc_call(card->sock, scproto::OP_GET_ATTRIB, w, resp)) {
        return SCARD_E_COMM_DATA_LOST;
    }
    scproto::Reader r(resp.data(), resp.size());
    int32_t rc = SCARD_E_COMM_DATA_LOST;
    std::vector<uint8_t> val;
    if (!r.read_i32(rc) || !r.read_bytes(val)) return SCARD_E_COMM_DATA_LOST;
    if (rc != SCARD_S_SUCCESS) return rc;
    return write_bytes_out(val, pbAttr, pcbAttrLen);
}

LONG WINAPI SCardSetAttrib(SCARDHANDLE hCard, DWORD dwAttrId, LPCBYTE pbAttr, DWORD cbAttrLen) {
    if (!proxy_enabled()) {
        CALL_ORIG(SCardSetAttrib, decltype(&SCardSetAttrib), hCard, dwAttrId, pbAttr, cbAttrLen);
    }
    auto card = find_card(hCard);
    if (!card) return SCARD_E_INVALID_HANDLE;
    std::lock_guard<std::mutex> ioLk(card->ioMu);
    scproto::Writer w;
    w.write_u32(card->remoteId);
    w.write_u32(dwAttrId);
    w.write_bytes(pbAttr, cbAttrLen);
    std::vector<uint8_t> resp;
    if (!sctransport::rpc_call(card->sock, scproto::OP_SET_ATTRIB, w, resp)) {
        return SCARD_E_COMM_DATA_LOST;
    }
    scproto::Reader r(resp.data(), resp.size());
    int32_t rc = SCARD_E_COMM_DATA_LOST;
    r.read_i32(rc);
    return rc;
}

LONG WINAPI SCardGetTransmitCount(SCARDHANDLE hCard, LPDWORD pcTransmitCount) {
    if (!proxy_enabled()) {
        CALL_ORIG(SCardGetTransmitCount, decltype(&SCardGetTransmitCount), hCard, pcTransmitCount);
    }
    if (!pcTransmitCount) return SCARD_E_INVALID_PARAMETER;
    auto card = find_card(hCard);
    if (!card) return SCARD_E_INVALID_HANDLE;
    std::lock_guard<std::mutex> ioLk(card->ioMu);
    scproto::Writer w;
    w.write_u32(card->remoteId);
    std::vector<uint8_t> resp;
    if (!sctransport::rpc_call(card->sock, scproto::OP_GET_TRANSMIT_COUNT, w, resp)) {
        return SCARD_E_COMM_DATA_LOST;
    }
    scproto::Reader r(resp.data(), resp.size());
    int32_t rc = SCARD_E_COMM_DATA_LOST;
    uint32_t cnt = 0;
    if (!r.read_i32(rc) || !r.read_u32(cnt)) return SCARD_E_COMM_DATA_LOST;
    if (rc == SCARD_S_SUCCESS) *pcTransmitCount = cnt;
    return rc;
}

static LONG read_cache_remote(SCARDCONTEXT hContext, UUID* CardIdentifier, DWORD FreshnessCounter,
                              const std::string& nameUtf8, PBYTE Data, DWORD* DataLen) {
    if (!CardIdentifier || !DataLen) return SCARD_E_INVALID_PARAMETER;
    auto ctx = find_ctx(hContext);
    if (!ctx) return SCARD_E_INVALID_HANDLE;
    std::lock_guard<std::mutex> ioLk(ctx->ioMu);
    scproto::Writer w;
    w.write_u32(ctx->remoteId);
    w.write_bytes(CardIdentifier, sizeof(UUID));
    w.write_u32(FreshnessCounter);
    w.write_string(nameUtf8);
    std::vector<uint8_t> resp;
    if (!sctransport::rpc_call(ctx->sock, scproto::OP_READ_CACHE, w, resp)) {
        return SCARD_E_COMM_DATA_LOST;
    }
    scproto::Reader r(resp.data(), resp.size());
    int32_t rc = SCARD_E_COMM_DATA_LOST;
    std::vector<uint8_t> data;
    if (!r.read_i32(rc) || !r.read_bytes(data)) return SCARD_E_COMM_DATA_LOST;
    if (rc != SCARD_S_SUCCESS) return rc;
    return write_bytes_out(data, Data, DataLen);
}

LONG WINAPI SCardReadCacheW(SCARDCONTEXT hContext, UUID* CardIdentifier, DWORD FreshnessCounter,
                            LPWSTR LookupName, PBYTE Data, DWORD* DataLen) {
    if (!proxy_enabled()) {
        CALL_ORIG(SCardReadCacheW, decltype(&SCardReadCacheW), hContext, CardIdentifier, FreshnessCounter, LookupName, Data, DataLen);
    }
    return read_cache_remote(hContext, CardIdentifier, FreshnessCounter, wide_to_utf8(LookupName), Data, DataLen);
}

LONG WINAPI SCardReadCacheA(SCARDCONTEXT hContext, UUID* CardIdentifier, DWORD FreshnessCounter,
                            LPSTR LookupName, PBYTE Data, DWORD* DataLen) {
    if (!proxy_enabled()) {
        CALL_ORIG(SCardReadCacheA, decltype(&SCardReadCacheA), hContext, CardIdentifier, FreshnessCounter, LookupName, Data, DataLen);
    }
    return read_cache_remote(hContext, CardIdentifier, FreshnessCounter, ansi_to_utf8(LookupName), Data, DataLen);
}

static LONG write_cache_remote(SCARDCONTEXT hContext, UUID* CardIdentifier, DWORD FreshnessCounter,
                               const std::string& nameUtf8, PBYTE Data, DWORD DataLen) {
    if (!CardIdentifier) return SCARD_E_INVALID_PARAMETER;
    auto ctx = find_ctx(hContext);
    if (!ctx) return SCARD_E_INVALID_HANDLE;
    std::lock_guard<std::mutex> ioLk(ctx->ioMu);
    scproto::Writer w;
    w.write_u32(ctx->remoteId);
    w.write_bytes(CardIdentifier, sizeof(UUID));
    w.write_u32(FreshnessCounter);
    w.write_string(nameUtf8);
    w.write_bytes(Data, DataLen);
    std::vector<uint8_t> resp;
    if (!sctransport::rpc_call(ctx->sock, scproto::OP_WRITE_CACHE, w, resp)) {
        return SCARD_E_COMM_DATA_LOST;
    }
    scproto::Reader r(resp.data(), resp.size());
    int32_t rc = SCARD_E_COMM_DATA_LOST;
    r.read_i32(rc);
    return rc;
}

LONG WINAPI SCardWriteCacheW(SCARDCONTEXT hContext, UUID* CardIdentifier, DWORD FreshnessCounter,
                             LPWSTR LookupName, PBYTE Data, DWORD DataLen) {
    if (!proxy_enabled()) {
        CALL_ORIG(SCardWriteCacheW, decltype(&SCardWriteCacheW), hContext, CardIdentifier, FreshnessCounter, LookupName, Data, DataLen);
    }
    return write_cache_remote(hContext, CardIdentifier, FreshnessCounter, wide_to_utf8(LookupName), Data, DataLen);
}

LONG WINAPI SCardWriteCacheA(SCARDCONTEXT hContext, UUID* CardIdentifier, DWORD FreshnessCounter,
                             LPSTR LookupName, PBYTE Data, DWORD DataLen) {
    if (!proxy_enabled()) {
        CALL_ORIG(SCardWriteCacheA, decltype(&SCardWriteCacheA), hContext, CardIdentifier, FreshnessCounter, LookupName, Data, DataLen);
    }
    return write_cache_remote(hContext, CardIdentifier, FreshnessCounter, ansi_to_utf8(LookupName), Data, DataLen);
}

static LONG get_device_type_id_remote(SCARDCONTEXT hContext, const std::string& readerUtf8, LPDWORD pdwDeviceTypeId) {
    if (!pdwDeviceTypeId) return SCARD_E_INVALID_PARAMETER;
    auto ctx = find_ctx(hContext);
    if (!ctx) return SCARD_E_INVALID_HANDLE;
    std::lock_guard<std::mutex> ioLk(ctx->ioMu);
    scproto::Writer w;
    w.write_u32(ctx->remoteId);
    w.write_string(readerUtf8);
    std::vector<uint8_t> resp;
    if (!sctransport::rpc_call(ctx->sock, scproto::OP_GET_DEVICE_TYPE_ID, w, resp)) {
        return SCARD_E_COMM_DATA_LOST;
    }
    scproto::Reader r(resp.data(), resp.size());
    int32_t rc = SCARD_E_COMM_DATA_LOST;
    uint32_t dt = 0;
    if (!r.read_i32(rc) || !r.read_u32(dt)) return SCARD_E_COMM_DATA_LOST;
    if (rc == SCARD_S_SUCCESS) *pdwDeviceTypeId = dt;
    return rc;
}

LONG WINAPI SCardGetDeviceTypeIdW(SCARDCONTEXT hContext, LPCWSTR szReaderName, LPDWORD pdwDeviceTypeId) {
    if (!proxy_enabled()) {
        CALL_ORIG(SCardGetDeviceTypeIdW, decltype(&SCardGetDeviceTypeIdW), hContext, szReaderName, pdwDeviceTypeId);
    }
    return get_device_type_id_remote(hContext, wide_to_utf8(szReaderName), pdwDeviceTypeId);
}

LONG WINAPI SCardGetDeviceTypeIdA(SCARDCONTEXT hContext, LPCSTR szReaderName, LPDWORD pdwDeviceTypeId) {
    if (!proxy_enabled()) {
        CALL_ORIG(SCardGetDeviceTypeIdA, decltype(&SCardGetDeviceTypeIdA), hContext, szReaderName, pdwDeviceTypeId);
    }
    return get_device_type_id_remote(hContext, ansi_to_utf8(szReaderName), pdwDeviceTypeId);
}

static LONG get_reader_dev_inst_remote(SCARDCONTEXT hContext, const std::string& readerUtf8, std::string& outInst) {
    auto ctx = find_ctx(hContext);
    if (!ctx) return SCARD_E_INVALID_HANDLE;
    std::lock_guard<std::mutex> ioLk(ctx->ioMu);
    scproto::Writer w;
    w.write_u32(ctx->remoteId);
    w.write_string(readerUtf8);
    std::vector<uint8_t> resp;
    if (!sctransport::rpc_call(ctx->sock, scproto::OP_GET_READER_DEVICE_INSTANCE_ID, w, resp)) {
        return SCARD_E_COMM_DATA_LOST;
    }
    scproto::Reader r(resp.data(), resp.size());
    int32_t rc = SCARD_E_COMM_DATA_LOST;
    if (!r.read_i32(rc) || !r.read_string(outInst)) return SCARD_E_COMM_DATA_LOST;
    return rc;
}

LONG WINAPI SCardGetReaderDeviceInstanceIdW(SCARDCONTEXT hContext, LPCWSTR szReaderName,
                                            LPWSTR szDeviceInstanceId, LPDWORD pcchDeviceInstanceId) {
    if (!proxy_enabled()) {
        CALL_ORIG(SCardGetReaderDeviceInstanceIdW, decltype(&SCardGetReaderDeviceInstanceIdW), hContext, szReaderName, szDeviceInstanceId, pcchDeviceInstanceId);
    }
    std::string inst;
    LONG rc = get_reader_dev_inst_remote(hContext, wide_to_utf8(szReaderName), inst);
    if (rc != SCARD_S_SUCCESS) return rc;
    return write_str_w_out(inst, szDeviceInstanceId, pcchDeviceInstanceId);
}

LONG WINAPI SCardGetReaderDeviceInstanceIdA(SCARDCONTEXT hContext, LPCSTR szReaderName,
                                            LPSTR szDeviceInstanceId, LPDWORD pcchDeviceInstanceId) {
    if (!proxy_enabled()) {
        CALL_ORIG(SCardGetReaderDeviceInstanceIdA, decltype(&SCardGetReaderDeviceInstanceIdA), hContext, szReaderName, szDeviceInstanceId, pcchDeviceInstanceId);
    }
    std::string inst;
    LONG rc = get_reader_dev_inst_remote(hContext, ansi_to_utf8(szReaderName), inst);
    if (rc != SCARD_S_SUCCESS) return rc;
    return write_str_a_out(inst, szDeviceInstanceId, pcchDeviceInstanceId);
}

static LONG get_reader_icon_remote(SCARDCONTEXT hContext, const std::string& readerUtf8, LPBYTE pbIcon, LPDWORD pcbIcon) {
    auto ctx = find_ctx(hContext);
    if (!ctx) return SCARD_E_INVALID_HANDLE;
    std::lock_guard<std::mutex> ioLk(ctx->ioMu);
    scproto::Writer w;
    w.write_u32(ctx->remoteId);
    w.write_string(readerUtf8);
    std::vector<uint8_t> resp;
    if (!sctransport::rpc_call(ctx->sock, scproto::OP_GET_READER_ICON, w, resp)) {
        return SCARD_E_COMM_DATA_LOST;
    }
    scproto::Reader r(resp.data(), resp.size());
    int32_t rc = SCARD_E_COMM_DATA_LOST;
    std::vector<uint8_t> icon;
    if (!r.read_i32(rc) || !r.read_bytes(icon)) return SCARD_E_COMM_DATA_LOST;
    if (rc != SCARD_S_SUCCESS) return rc;
    return write_bytes_out(icon, pbIcon, pcbIcon);
}

LONG WINAPI SCardGetReaderIconW(SCARDCONTEXT hContext, LPCWSTR szReaderName, LPBYTE pbIcon, LPDWORD pcbIcon) {
    if (!proxy_enabled()) {
        CALL_ORIG(SCardGetReaderIconW, decltype(&SCardGetReaderIconW), hContext, szReaderName, pbIcon, pcbIcon);
    }
    return get_reader_icon_remote(hContext, wide_to_utf8(szReaderName), pbIcon, pcbIcon);
}

LONG WINAPI SCardGetReaderIconA(SCARDCONTEXT hContext, LPCSTR szReaderName, LPBYTE pbIcon, LPDWORD pcbIcon) {
    if (!proxy_enabled()) {
        CALL_ORIG(SCardGetReaderIconA, decltype(&SCardGetReaderIconA), hContext, szReaderName, pbIcon, pcbIcon);
    }
    return get_reader_icon_remote(hContext, ansi_to_utf8(szReaderName), pbIcon, pcbIcon);
}

static LONG list_readers_by_dev_inst_remote(SCARDCONTEXT hContext, const std::string& instUtf8, std::vector<std::string>& outReaders) {
    auto ctx = find_ctx(hContext);
    if (!ctx) return SCARD_E_INVALID_HANDLE;
    std::lock_guard<std::mutex> ioLk(ctx->ioMu);
    scproto::Writer w;
    w.write_u32(ctx->remoteId);
    w.write_string(instUtf8);
    std::vector<uint8_t> resp;
    if (!sctransport::rpc_call(ctx->sock, scproto::OP_LIST_READERS_WITH_DEV_INST_ID, w, resp)) {
        return SCARD_E_COMM_DATA_LOST;
    }
    scproto::Reader r(resp.data(), resp.size());
    int32_t rc = SCARD_E_COMM_DATA_LOST;
    bool present = false;
    if (!r.read_i32(rc) || !r.read_opt_string_list(outReaders, present)) return SCARD_E_COMM_DATA_LOST;
    return rc;
}

LONG WINAPI SCardListReadersWithDeviceInstanceIdW(SCARDCONTEXT hContext, LPCWSTR szDeviceInstanceId,
                                                  LPWSTR mszReaders, LPDWORD pcchReaders) {
    if (!proxy_enabled()) {
        CALL_ORIG(SCardListReadersWithDeviceInstanceIdW, decltype(&SCardListReadersWithDeviceInstanceIdW), hContext, szDeviceInstanceId, mszReaders, pcchReaders);
    }
    std::vector<std::string> readers;
    LONG rc = list_readers_by_dev_inst_remote(hContext, wide_to_utf8(szDeviceInstanceId), readers);
    if (rc != SCARD_S_SUCCESS) return rc;
    return write_multisz_w_out(readers, mszReaders, pcchReaders);
}

LONG WINAPI SCardListReadersWithDeviceInstanceIdA(SCARDCONTEXT hContext, LPCSTR szDeviceInstanceId,
                                                  LPSTR mszReaders, LPDWORD pcchReaders) {
    if (!proxy_enabled()) {
        CALL_ORIG(SCardListReadersWithDeviceInstanceIdA, decltype(&SCardListReadersWithDeviceInstanceIdA), hContext, szDeviceInstanceId, mszReaders, pcchReaders);
    }
    std::vector<std::string> readers;
    LONG rc = list_readers_by_dev_inst_remote(hContext, ansi_to_utf8(szDeviceInstanceId), readers);
    if (rc != SCARD_S_SUCCESS) return rc;
    return write_multisz_a_out(readers, mszReaders, pcchReaders);
}

// ============================================================================
// Hybrid LocateCards: fetch remote reader ATRs + match local Calais DB / ATR masks
// ============================================================================

LONG WINAPI SCardLocateCardsByATRW(SCARDCONTEXT hContext, LPSCARD_ATRMASK rgAtrMasks, DWORD cAtrs,
                                   LPSCARD_READERSTATEW rgReaderStates, DWORD cReaders) {
    if (!proxy_enabled()) {
        CALL_ORIG(SCardLocateCardsByATRW, decltype(&SCardLocateCardsByATRW), hContext, rgAtrMasks, cAtrs, rgReaderStates, cReaders);
    }
    LONG rc = SCardGetStatusChangeW(hContext, 0, rgReaderStates, cReaders);
    if (rc != SCARD_S_SUCCESS) return rc;
    for (DWORD i = 0; i < cReaders; ++i) {
        rgReaderStates[i].dwEventState &= ~SCARD_STATE_ATRMATCH;
        if (!(rgReaderStates[i].dwEventState & SCARD_STATE_PRESENT)) continue;
        for (DWORD j = 0; j < cAtrs; ++j) {
            if (rgReaderStates[i].cbAtr != rgAtrMasks[j].cbAtr) continue;
            bool match = true;
            for (DWORD k = 0; k < rgAtrMasks[j].cbAtr; ++k) {
                if ((rgReaderStates[i].rgbAtr[k] & rgAtrMasks[j].rgbMask[k]) !=
                    (rgAtrMasks[j].rgbAtr[k] & rgAtrMasks[j].rgbMask[k])) {
                    match = false;
                    break;
                }
            }
            if (match) {
                rgReaderStates[i].dwEventState |= SCARD_STATE_ATRMATCH;
                break;
            }
        }
    }
    return SCARD_S_SUCCESS;
}

LONG WINAPI SCardLocateCardsByATRA(SCARDCONTEXT hContext, LPSCARD_ATRMASK rgAtrMasks, DWORD cAtrs,
                                   LPSCARD_READERSTATEA rgReaderStates, DWORD cReaders) {
    if (!proxy_enabled()) {
        CALL_ORIG(SCardLocateCardsByATRA, decltype(&SCardLocateCardsByATRA), hContext, rgAtrMasks, cAtrs, rgReaderStates, cReaders);
    }
    LONG rc = SCardGetStatusChangeA(hContext, 0, rgReaderStates, cReaders);
    if (rc != SCARD_S_SUCCESS) return rc;
    for (DWORD i = 0; i < cReaders; ++i) {
        rgReaderStates[i].dwEventState &= ~SCARD_STATE_ATRMATCH;
        if (!(rgReaderStates[i].dwEventState & SCARD_STATE_PRESENT)) continue;
        for (DWORD j = 0; j < cAtrs; ++j) {
            if (rgReaderStates[i].cbAtr != rgAtrMasks[j].cbAtr) continue;
            bool match = true;
            for (DWORD k = 0; k < rgAtrMasks[j].cbAtr; ++k) {
                if ((rgReaderStates[i].rgbAtr[k] & rgAtrMasks[j].rgbMask[k]) !=
                    (rgAtrMasks[j].rgbAtr[k] & rgAtrMasks[j].rgbMask[k])) {
                    match = false;
                    break;
                }
            }
            if (match) {
                rgReaderStates[i].dwEventState |= SCARD_STATE_ATRMATCH;
                break;
            }
        }
    }
    return SCARD_S_SUCCESS;
}

LONG WINAPI SCardLocateCardsW(SCARDCONTEXT hContext, LPCWSTR mszCards, LPSCARD_READERSTATEW rgReaderStates, DWORD cReaders) {
    if (!proxy_enabled()) {
        CALL_ORIG(SCardLocateCardsW, decltype(&SCardLocateCardsW), hContext, mszCards, rgReaderStates, cReaders);
    }
    LONG rc = SCardGetStatusChangeW(hContext, 0, rgReaderStates, cReaders);
    if (rc != SCARD_S_SUCCESS) return rc;
    auto wantCards = parse_multisz_w(mszCards);
    auto fnListCards = OrigWinSCard::instance().get<decltype(&SCardListCardsW)>("SCardListCardsW");
    if (!fnListCards) return SCARD_S_SUCCESS;

    for (DWORD i = 0; i < cReaders; ++i) {
        rgReaderStates[i].dwEventState &= ~SCARD_STATE_ATRMATCH;
        if (!(rgReaderStates[i].dwEventState & SCARD_STATE_PRESENT) || rgReaderStates[i].cbAtr == 0) continue;
        DWORD cch = 0;
        if (fnListCards(0, rgReaderStates[i].rgbAtr, nullptr, 0, nullptr, &cch) == SCARD_S_SUCCESS && cch > 0) {
            std::vector<wchar_t> buf(cch);
            if (fnListCards(0, rgReaderStates[i].rgbAtr, nullptr, 0, buf.data(), &cch) == SCARD_S_SUCCESS) {
                auto found = parse_multisz_w(buf.data());
                for (const auto& f : found) {
                    for (const auto& w : wantCards) {
                        if (_stricmp(f.c_str(), w.c_str()) == 0) {
                            rgReaderStates[i].dwEventState |= SCARD_STATE_ATRMATCH;
                            break;
                        }
                    }
                }
            }
        }
    }
    return SCARD_S_SUCCESS;
}

LONG WINAPI SCardLocateCardsA(SCARDCONTEXT hContext, LPCSTR mszCards, LPSCARD_READERSTATEA rgReaderStates, DWORD cReaders) {
    if (!proxy_enabled()) {
        CALL_ORIG(SCardLocateCardsA, decltype(&SCardLocateCardsA), hContext, mszCards, rgReaderStates, cReaders);
    }
    LONG rc = SCardGetStatusChangeA(hContext, 0, rgReaderStates, cReaders);
    if (rc != SCARD_S_SUCCESS) return rc;
    auto wantCards = parse_multisz_a(mszCards);
    auto fnListCards = OrigWinSCard::instance().get<decltype(&SCardListCardsW)>("SCardListCardsW");
    if (!fnListCards) return SCARD_S_SUCCESS;

    for (DWORD i = 0; i < cReaders; ++i) {
        rgReaderStates[i].dwEventState &= ~SCARD_STATE_ATRMATCH;
        if (!(rgReaderStates[i].dwEventState & SCARD_STATE_PRESENT) || rgReaderStates[i].cbAtr == 0) continue;
        DWORD cch = 0;
        if (fnListCards(0, rgReaderStates[i].rgbAtr, nullptr, 0, nullptr, &cch) == SCARD_S_SUCCESS && cch > 0) {
            std::vector<wchar_t> buf(cch);
            if (fnListCards(0, rgReaderStates[i].rgbAtr, nullptr, 0, buf.data(), &cch) == SCARD_S_SUCCESS) {
                auto found = parse_multisz_w(buf.data());
                for (const auto& f : found) {
                    for (const auto& w : wantCards) {
                        if (_stricmp(f.c_str(), w.c_str()) == 0) {
                            rgReaderStates[i].dwEventState |= SCARD_STATE_ATRMATCH;
                            break;
                        }
                    }
                }
            }
        }
    }
    return SCARD_S_SUCCESS;
}

// ============================================================================
// Memory / Events / PCI helpers / Audit
// ============================================================================

LONG WINAPI SCardFreeMemory(SCARDCONTEXT hContext, LPCVOID pvMem) {
    if (AutoAllocTracker::instance().try_free(const_cast<LPVOID>(pvMem))) {
        return SCARD_S_SUCCESS;
    }
    // Pass 0 for hContext if it's our virtual handle so orig SCardFreeMemory frees its own local heap alloc
    SCARDCONTEXT origCtx = find_ctx(hContext) ? 0 : hContext;
    CALL_ORIG(SCardFreeMemory, decltype(&SCardFreeMemory), origCtx, pvMem);
}

HANDLE WINAPI SCardAccessStartedEvent(void) {
    if (proxy_enabled()) {
        return get_proxy_started_event();
    }
    ensure_init();
    auto fn = OrigWinSCard::instance().get<decltype(&SCardAccessStartedEvent)>("SCardAccessStartedEvent");
    return fn ? fn() : nullptr;
}

void WINAPI SCardReleaseStartedEvent(void) {
    if (proxy_enabled()) return;
    ensure_init();
    auto fn = OrigWinSCard::instance().get<decltype(&SCardReleaseStartedEvent)>("SCardReleaseStartedEvent");
    if (fn) fn();
}

extern "C" {

HANDLE WINAPI SCardAccessNewReaderEvent(void) {
    if (proxy_enabled()) {
        return get_proxy_new_reader_event();
    }
    ensure_init();
    using Fn = HANDLE(WINAPI*)(void);
    auto fn = OrigWinSCard::instance().get<Fn>("SCardAccessNewReaderEvent");
    return fn ? fn() : nullptr;
}

void WINAPI SCardReleaseNewReaderEvent(void) {
    if (proxy_enabled()) return;
    ensure_init();
    using Fn = void(WINAPI*)(void);
    auto fn = OrigWinSCard::instance().get<Fn>("SCardReleaseNewReaderEvent");
    if (fn) fn();
}

void WINAPI SCardReleaseAllEvents(void) {
    if (proxy_enabled()) return;
    ensure_init();
    using Fn = void(WINAPI*)(void);
    auto fn = OrigWinSCard::instance().get<Fn>("SCardReleaseAllEvents");
    if (fn) fn();
}

LPCSCARD_IO_REQUEST WINAPI SCardPciT0(void)  { return &g_rgSCardT0Pci; }
LPCSCARD_IO_REQUEST WINAPI SCardPciT1(void)  { return &g_rgSCardT1Pci; }
LPCSCARD_IO_REQUEST WINAPI SCardPciRaw(void) { return &g_rgSCardRawPci; }

DWORD WINAPI ClassInstall32(UINT installFunc, void* devInfoSet, void* devInfoData) {
    ensure_init();
    using Fn = DWORD(WINAPI*)(UINT, void*, void*);
    auto fn = OrigWinSCard::instance().get<Fn>("ClassInstall32");
    return fn ? fn(installFunc, devInfoSet, devInfoData) : ERROR_CALL_NOT_IMPLEMENTED;
}

} // extern "C"

LONG WINAPI SCardAudit(SCARDCONTEXT hContext, DWORD dwEvent) {
    if (proxy_enabled()) return SCARD_S_SUCCESS;
    CALL_ORIG(SCardAudit, decltype(&SCardAudit), hContext, dwEvent);
}

// ============================================================================
// Local Calais Database APIs (always pass hContext=0 if virtual so VM local registry is used!)
// ============================================================================
static SCARDCONTEXT local_db_ctx(SCARDCONTEXT h) {
    return (proxy_enabled() && find_ctx(h)) ? 0 : h;
}

LONG WINAPI SCardListCardsA(SCARDCONTEXT hContext, LPCBYTE pbAtr, LPCGUID rgquidInterfaces, DWORD cguidInterfaceCount, LPSTR mszCards, LPDWORD pcchCards) {
    CALL_ORIG(SCardListCardsA, decltype(&SCardListCardsA), local_db_ctx(hContext), pbAtr, rgquidInterfaces, cguidInterfaceCount, mszCards, pcchCards);
}
LONG WINAPI SCardListCardsW(SCARDCONTEXT hContext, LPCBYTE pbAtr, LPCGUID rgquidInterfaces, DWORD cguidInterfaceCount, LPWSTR mszCards, LPDWORD pcchCards) {
    CALL_ORIG(SCardListCardsW, decltype(&SCardListCardsW), local_db_ctx(hContext), pbAtr, rgquidInterfaces, cguidInterfaceCount, mszCards, pcchCards);
}
LONG WINAPI SCardListInterfacesA(SCARDCONTEXT hContext, LPCSTR szCard, LPGUID pguidInterfaces, LPDWORD pcguidInterfaces) {
    CALL_ORIG(SCardListInterfacesA, decltype(&SCardListInterfacesA), local_db_ctx(hContext), szCard, pguidInterfaces, pcguidInterfaces);
}
LONG WINAPI SCardListInterfacesW(SCARDCONTEXT hContext, LPCWSTR szCard, LPGUID pguidInterfaces, LPDWORD pcguidInterfaces) {
    CALL_ORIG(SCardListInterfacesW, decltype(&SCardListInterfacesW), local_db_ctx(hContext), szCard, pguidInterfaces, pcguidInterfaces);
}
LONG WINAPI SCardGetProviderIdA(SCARDCONTEXT hContext, LPCSTR szCard, LPGUID pguidProviderId) {
    CALL_ORIG(SCardGetProviderIdA, decltype(&SCardGetProviderIdA), local_db_ctx(hContext), szCard, pguidProviderId);
}
LONG WINAPI SCardGetProviderIdW(SCARDCONTEXT hContext, LPCWSTR szCard, LPGUID pguidProviderId) {
    CALL_ORIG(SCardGetProviderIdW, decltype(&SCardGetProviderIdW), local_db_ctx(hContext), szCard, pguidProviderId);
}
LONG WINAPI SCardGetCardTypeProviderNameA(SCARDCONTEXT hContext, LPCSTR szCardName, DWORD dwProviderId, LPSTR szProvider, LPDWORD pcchProvider) {
    CALL_ORIG(SCardGetCardTypeProviderNameA, decltype(&SCardGetCardTypeProviderNameA), local_db_ctx(hContext), szCardName, dwProviderId, szProvider, pcchProvider);
}
LONG WINAPI SCardGetCardTypeProviderNameW(SCARDCONTEXT hContext, LPCWSTR szCardName, DWORD dwProviderId, LPWSTR szProvider, LPDWORD pcchProvider) {
    CALL_ORIG(SCardGetCardTypeProviderNameW, decltype(&SCardGetCardTypeProviderNameW), local_db_ctx(hContext), szCardName, dwProviderId, szProvider, pcchProvider);
}
LONG WINAPI SCardIntroduceCardTypeA(SCARDCONTEXT hContext, LPCSTR szCardName, LPCGUID pguidPrimaryProvider, LPCGUID rgguidInterfaces, DWORD dwInterfaceCount, LPCBYTE pbAtr, LPCBYTE pbAtrMask, DWORD cbAtrLen) {
    CALL_ORIG(SCardIntroduceCardTypeA, decltype(&SCardIntroduceCardTypeA), local_db_ctx(hContext), szCardName, pguidPrimaryProvider, rgguidInterfaces, dwInterfaceCount, pbAtr, pbAtrMask, cbAtrLen);
}
LONG WINAPI SCardIntroduceCardTypeW(SCARDCONTEXT hContext, LPCWSTR szCardName, LPCGUID pguidPrimaryProvider, LPCGUID rgguidInterfaces, DWORD dwInterfaceCount, LPCBYTE pbAtr, LPCBYTE pbAtrMask, DWORD cbAtrLen) {
    CALL_ORIG(SCardIntroduceCardTypeW, decltype(&SCardIntroduceCardTypeW), local_db_ctx(hContext), szCardName, pguidPrimaryProvider, rgguidInterfaces, dwInterfaceCount, pbAtr, pbAtrMask, cbAtrLen);
}
LONG WINAPI SCardSetCardTypeProviderNameA(SCARDCONTEXT hContext, LPCSTR szCardName, DWORD dwProviderId, LPCSTR szProvider) {
    CALL_ORIG(SCardSetCardTypeProviderNameA, decltype(&SCardSetCardTypeProviderNameA), local_db_ctx(hContext), szCardName, dwProviderId, szProvider);
}
LONG WINAPI SCardSetCardTypeProviderNameW(SCARDCONTEXT hContext, LPCWSTR szCardName, DWORD dwProviderId, LPCWSTR szProvider) {
    CALL_ORIG(SCardSetCardTypeProviderNameW, decltype(&SCardSetCardTypeProviderNameW), local_db_ctx(hContext), szCardName, dwProviderId, szProvider);
}
LONG WINAPI SCardForgetCardTypeA(SCARDCONTEXT hContext, LPCSTR szCardName) {
    CALL_ORIG(SCardForgetCardTypeA, decltype(&SCardForgetCardTypeA), local_db_ctx(hContext), szCardName);
}
LONG WINAPI SCardForgetCardTypeW(SCARDCONTEXT hContext, LPCWSTR szCardName) {
    CALL_ORIG(SCardForgetCardTypeW, decltype(&SCardForgetCardTypeW), local_db_ctx(hContext), szCardName);
}
LONG WINAPI SCardIntroduceReaderGroupA(SCARDCONTEXT hContext, LPCSTR szGroupName) {
    CALL_ORIG(SCardIntroduceReaderGroupA, decltype(&SCardIntroduceReaderGroupA), local_db_ctx(hContext), szGroupName);
}
LONG WINAPI SCardIntroduceReaderGroupW(SCARDCONTEXT hContext, LPCWSTR szGroupName) {
    CALL_ORIG(SCardIntroduceReaderGroupW, decltype(&SCardIntroduceReaderGroupW), local_db_ctx(hContext), szGroupName);
}
LONG WINAPI SCardForgetReaderGroupA(SCARDCONTEXT hContext, LPCSTR szGroupName) {
    CALL_ORIG(SCardForgetReaderGroupA, decltype(&SCardForgetReaderGroupA), local_db_ctx(hContext), szGroupName);
}
LONG WINAPI SCardForgetReaderGroupW(SCARDCONTEXT hContext, LPCWSTR szGroupName) {
    CALL_ORIG(SCardForgetReaderGroupW, decltype(&SCardForgetReaderGroupW), local_db_ctx(hContext), szGroupName);
}
LONG WINAPI SCardIntroduceReaderA(SCARDCONTEXT hContext, LPCSTR szReaderName, LPCSTR szDeviceName) {
    CALL_ORIG(SCardIntroduceReaderA, decltype(&SCardIntroduceReaderA), local_db_ctx(hContext), szReaderName, szDeviceName);
}
LONG WINAPI SCardIntroduceReaderW(SCARDCONTEXT hContext, LPCWSTR szReaderName, LPCWSTR szDeviceName) {
    CALL_ORIG(SCardIntroduceReaderW, decltype(&SCardIntroduceReaderW), local_db_ctx(hContext), szReaderName, szDeviceName);
}
LONG WINAPI SCardForgetReaderA(SCARDCONTEXT hContext, LPCSTR szReaderName) {
    CALL_ORIG(SCardForgetReaderA, decltype(&SCardForgetReaderA), local_db_ctx(hContext), szReaderName);
}
LONG WINAPI SCardForgetReaderW(SCARDCONTEXT hContext, LPCWSTR szReaderName) {
    CALL_ORIG(SCardForgetReaderW, decltype(&SCardForgetReaderW), local_db_ctx(hContext), szReaderName);
}
LONG WINAPI SCardAddReaderToGroupA(SCARDCONTEXT hContext, LPCSTR szReaderName, LPCSTR szGroupName) {
    CALL_ORIG(SCardAddReaderToGroupA, decltype(&SCardAddReaderToGroupA), local_db_ctx(hContext), szReaderName, szGroupName);
}
LONG WINAPI SCardAddReaderToGroupW(SCARDCONTEXT hContext, LPCWSTR szReaderName, LPCWSTR szGroupName) {
    CALL_ORIG(SCardAddReaderToGroupW, decltype(&SCardAddReaderToGroupW), local_db_ctx(hContext), szReaderName, szGroupName);
}
LONG WINAPI SCardRemoveReaderFromGroupA(SCARDCONTEXT hContext, LPCSTR szReaderName, LPCSTR szGroupName) {
    CALL_ORIG(SCardRemoveReaderFromGroupA, decltype(&SCardRemoveReaderFromGroupA), local_db_ctx(hContext), szReaderName, szGroupName);
}
LONG WINAPI SCardRemoveReaderFromGroupW(SCARDCONTEXT hContext, LPCWSTR szReaderName, LPCWSTR szGroupName) {
    CALL_ORIG(SCardRemoveReaderFromGroupW, decltype(&SCardRemoveReaderFromGroupW), local_db_ctx(hContext), szReaderName, szGroupName);
}
