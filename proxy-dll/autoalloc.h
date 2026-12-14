#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <mutex>
#include <unordered_set>

class AutoAllocTracker {
public:
    static AutoAllocTracker& instance() {
        static AutoAllocTracker inst;
        return inst;
    }

    void* alloc(size_t bytes) {
        if (bytes == 0) bytes = 1;
        void* p = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, bytes);
        if (!p) return nullptr;
        std::lock_guard<std::mutex> lk(mu_);
        ptrs_.insert(p);
        return p;
    }

    bool try_free(void* p) {
        if (!p) return false;
        {
            std::lock_guard<std::mutex> lk(mu_);
            auto it = ptrs_.find(p);
            if (it == ptrs_.end()) {
                return false;
            }
            ptrs_.erase(it);
        }
        HeapFree(GetProcessHeap(), 0, p);
        return true;
    }

private:
    std::mutex mu_;
    std::unordered_set<void*> ptrs_;
};
