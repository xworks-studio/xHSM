#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <algorithm>
#include <cwctype>
#include <mutex>
#include <string>

class OrigWinSCard {
public:
    static OrigWinSCard& instance() {
        static OrigWinSCard inst;
        return inst;
    }

    void init(HMODULE selfMod) {
        std::call_once(once_, [&]() { load(selfMod); });
    }

    HMODULE handle() const { return mod_; }

    template <typename Fn>
    Fn get(const char* name) const {
        if (!mod_) return nullptr;
        return reinterpret_cast<Fn>(GetProcAddress(mod_, name));
    }

private:
    static std::wstring to_lower(std::wstring s) {
        std::transform(s.begin(), s.end(), s.begin(), [](wchar_t c) { return static_cast<wchar_t>(towlower(c)); });
        return s;
    }

    void load(HMODULE selfMod) {
        wchar_t selfPath[MAX_PATH] = {};
        if (selfMod) {
            GetModuleFileNameW(selfMod, selfPath, MAX_PATH);
        }
        std::wstring selfLower = to_lower(selfPath);

        // 1. Try WinSCard_orig.dll next to our DLL (System32 replacement mode)
        if (selfPath[0] != 0) {
            std::wstring dir(selfPath);
            auto pos = dir.find_last_of(L"\\/");
            if (pos != std::wstring::npos) {
                std::wstring p = dir.substr(0, pos + 1) + L"WinSCard_orig.dll";
                mod_ = LoadLibraryW(p.c_str());
                if (mod_) return;
            }
        }

        // 2. Try WinSCard_orig.dll in System directory
        wchar_t sysDir[MAX_PATH] = {};
        if (GetSystemDirectoryW(sysDir, MAX_PATH) > 0) {
            std::wstring p1 = std::wstring(sysDir) + L"\\WinSCard_orig.dll";
            mod_ = LoadLibraryW(p1.c_str());
            if (mod_) return;

            // 3. App-local mode: System32\WinSCard.dll is untouched, load it safely if not self!
            std::wstring p2 = std::wstring(sysDir) + L"\\WinSCard.dll";
            if (to_lower(p2) != selfLower) {
                mod_ = LoadLibraryW(p2.c_str());
                if (mod_) return;
            }
        }
    }

    HMODULE mod_ = nullptr;
    std::once_flag once_;
};
