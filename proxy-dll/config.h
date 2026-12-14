#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <cstdarg>
#include <cstdio>
#include <mutex>
#include <string>

struct ProxyConfig {
    bool enabled = true;
    std::string host = "auto";
    int port = 19876;
    int discovery_port = 19877;
    int discovery_timeout_ms = 1200;
    std::string token = "xhsm-subnet-default";
    int connect_timeout_ms = 3000;
    int log_level = 1; // 0=off, 1=error+discovery, 2=verbose
    std::wstring log_file = L"C:\\ProgramData\\xhsm\\client.log";
    std::string vm_name;
};

class ConfigStore {
public:
    static ConfigStore& instance() {
        static ConfigStore inst;
        return inst;
    }

    void init(HMODULE selfMod) {
        std::call_once(once_, [&]() { load(selfMod); });
    }

    const ProxyConfig& cfg() const { return cfg_; }

    void log(int level, const char* fmt, ...) {
        if (cfg_.log_level < level) return;
        char msg[1024];
        va_list ap;
        va_start(ap, fmt);
        vsnprintf(msg, sizeof(msg), fmt, ap);
        va_end(ap);

        SYSTEMTIME st;
        GetLocalTime(&st);
        char line[1200];
        snprintf(line, sizeof(line), "[%02d:%02d:%02d.%03d][pid=%lu][tid=%lu] %s\r\n",
                 st.wHour, st.wMinute, st.wSecond, st.wMilliseconds,
                 GetCurrentProcessId(), GetCurrentThreadId(), msg);

        if (cfg_.log_file.empty()) {
            OutputDebugStringA(line);
            return;
        }
        std::lock_guard<std::mutex> lk(log_mu_);
        HANDLE h = CreateFileW(cfg_.log_file.c_str(), FILE_APPEND_DATA,
                               FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                               OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h != INVALID_HANDLE_VALUE) {
            DWORD written = 0;
            WriteFile(h, line, static_cast<DWORD>(strlen(line)), &written, nullptr);
            CloseHandle(h);
        }
    }

private:
    static std::string wstr_to_utf8(const std::wstring& ws) {
        if (ws.empty()) return {};
        int n = WideCharToMultiByte(CP_UTF8, 0, ws.c_str(), static_cast<int>(ws.size()), nullptr, 0, nullptr, nullptr);
        std::string out(n, '\0');
        WideCharToMultiByte(CP_UTF8, 0, ws.c_str(), static_cast<int>(ws.size()), out.data(), n, nullptr, nullptr);
        return out;
    }

    static std::wstring find_ini(HMODULE selfMod) {
        // 1. Primary global config path managed by `xhsm client install`
        std::wstring globalPath = L"C:\\ProgramData\\xhsm\\client.ini";
        if (GetFileAttributesW(globalPath.c_str()) != INVALID_FILE_ATTRIBUTES) {
            return globalPath;
        }
        // 2. Side-by-side xhsm.ini next to WinSCard.dll
        wchar_t path[MAX_PATH] = {};
        if (selfMod && GetModuleFileNameW(selfMod, path, MAX_PATH) > 0) {
            std::wstring dir(path);
            auto pos = dir.find_last_of(L"\\/");
            if (pos != std::wstring::npos) {
                std::wstring candidate = dir.substr(0, pos + 1) + L"xhsm.ini";
                if (GetFileAttributesW(candidate.c_str()) != INVALID_FILE_ATTRIBUTES) {
                    return candidate;
                }
            }
        }
        return {};
    }

    void load(HMODULE selfMod) {
        wchar_t comp[MAX_COMPUTERNAME_LENGTH + 1] = {};
        DWORD compLen = MAX_COMPUTERNAME_LENGTH + 1;
        if (GetComputerNameW(comp, &compLen)) {
            cfg_.vm_name = wstr_to_utf8(comp);
        } else {
            cfg_.vm_name = "unknown-vm";
        }

        std::wstring ini = find_ini(selfMod);
        if (!ini.empty()) {
            cfg_.enabled = GetPrivateProfileIntW(L"xhsm", L"enabled", 1, ini.c_str()) != 0;
            cfg_.port = GetPrivateProfileIntW(L"xhsm", L"port", 19876, ini.c_str());
            cfg_.discovery_port = GetPrivateProfileIntW(L"xhsm", L"discovery_port", 19877, ini.c_str());
            cfg_.discovery_timeout_ms = GetPrivateProfileIntW(L"xhsm", L"discovery_timeout_ms", 1200, ini.c_str());
            cfg_.connect_timeout_ms = GetPrivateProfileIntW(L"xhsm", L"connect_timeout_ms", 3000, ini.c_str());
            cfg_.log_level = GetPrivateProfileIntW(L"xhsm", L"log_level", 1, ini.c_str());

            wchar_t buf[512] = {};
            if (GetPrivateProfileStringW(L"xhsm", L"host", L"auto", buf, 512, ini.c_str()) > 0) {
                cfg_.host = wstr_to_utf8(buf);
            }
            if (GetPrivateProfileStringW(L"xhsm", L"token", L"xhsm-subnet-default", buf, 512, ini.c_str()) > 0) {
                cfg_.token = wstr_to_utf8(buf);
            }
            if (GetPrivateProfileStringW(L"xhsm", L"log_file", L"C:\\ProgramData\\xhsm\\client.log", buf, 512, ini.c_str()) > 0) {
                cfg_.log_file = buf;
            }
        }

        // Environment variable overrides (useful for diagnostics / testing)
        char env[256] = {};
        if (GetEnvironmentVariableA("XHSM_ENABLED", env, sizeof(env)) > 0) {
            cfg_.enabled = (atoi(env) != 0);
        }
        if (GetEnvironmentVariableA("XHSM_HOST", env, sizeof(env)) > 0) {
            cfg_.host = env;
        }
        if (GetEnvironmentVariableA("XHSM_PORT", env, sizeof(env)) > 0) {
            cfg_.port = atoi(env);
        }
        if (GetEnvironmentVariableA("XHSM_DISCOVERY_PORT", env, sizeof(env)) > 0) {
            cfg_.discovery_port = atoi(env);
        }
        if (GetEnvironmentVariableA("XHSM_DISCOVERY_TIMEOUT_MS", env, sizeof(env)) > 0) {
            cfg_.discovery_timeout_ms = atoi(env);
        }
        if (GetEnvironmentVariableA("XHSM_TOKEN", env, sizeof(env)) > 0) {
            cfg_.token = env;
        }
        if (GetEnvironmentVariableA("XHSM_LOG_LEVEL", env, sizeof(env)) > 0) {
            cfg_.log_level = atoi(env);
        }
    }

    ProxyConfig cfg_;
    std::once_flag once_;
    std::mutex log_mu_;
};
