#pragma once

#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace scproto {

constexpr uint16_t PROTO_MAGIC = 0x5343;
constexpr uint32_t MAX_PAYLOAD = 4 * 1024 * 1024;

enum OpCode : uint16_t {
    OP_AUTH                             = 0x0001,
    OP_ESTABLISH_CONTEXT                = 0x0002,
    OP_RELEASE_CONTEXT                  = 0x0003,
    OP_CANCEL                           = 0x0004,
    OP_IS_VALID_CONTEXT                 = 0x0005,
    OP_LIST_READERS                     = 0x0006,
    OP_LIST_READER_GROUPS               = 0x0007,
    OP_GET_STATUS_CHANGE                = 0x0008,
    OP_CONNECT                          = 0x0009,
    OP_RECONNECT                        = 0x000A,
    OP_DISCONNECT                       = 0x000B,
    OP_BEGIN_TRANSACTION                = 0x000C,
    OP_END_TRANSACTION                  = 0x000D,
    OP_TRANSMIT                         = 0x000E,
    OP_CONTROL                          = 0x000F,
    OP_STATUS                           = 0x0010,
    OP_STATE                            = 0x0011,
    OP_GET_ATTRIB                       = 0x0012,
    OP_SET_ATTRIB                       = 0x0013,
    OP_GET_TRANSMIT_COUNT               = 0x0014,
    OP_READ_CACHE                       = 0x0015,
    OP_WRITE_CACHE                      = 0x0016,
    OP_GET_DEVICE_TYPE_ID               = 0x0017,
    OP_GET_READER_DEVICE_INSTANCE_ID    = 0x0018,
    OP_GET_READER_ICON                  = 0x0019,
    OP_LIST_READERS_WITH_DEV_INST_ID    = 0x001A,
};

class Writer {
public:
    void write_u8(uint8_t v) { buf_.push_back(v); }

    void write_u16(uint16_t v) {
        buf_.push_back(static_cast<uint8_t>(v & 0xFF));
        buf_.push_back(static_cast<uint8_t>((v >> 8) & 0xFF));
    }

    void write_u32(uint32_t v) {
        buf_.push_back(static_cast<uint8_t>(v & 0xFF));
        buf_.push_back(static_cast<uint8_t>((v >> 8) & 0xFF));
        buf_.push_back(static_cast<uint8_t>((v >> 16) & 0xFF));
        buf_.push_back(static_cast<uint8_t>((v >> 24) & 0xFF));
    }

    void write_bytes(const void* data, uint32_t len) {
        write_u32(len);
        if (len > 0 && data) {
            const auto* p = static_cast<const uint8_t*>(data);
            buf_.insert(buf_.end(), p, p + len);
        }
    }

    void write_string(const std::string& s) {
        write_bytes(s.data(), static_cast<uint32_t>(s.size()));
    }

    void write_opt_string_list(const std::vector<std::string>* list) {
        if (!list) {
            write_u8(0);
            return;
        }
        write_u8(1);
        write_u32(static_cast<uint32_t>(list->size()));
        for (const auto& s : *list) {
            write_string(s);
        }
    }

    const std::vector<uint8_t>& data() const { return buf_; }

private:
    std::vector<uint8_t> buf_;
};

class Reader {
public:
    Reader(const uint8_t* data, size_t len) : data_(data), len_(len), off_(0) {}

    bool read_u8(uint8_t& out) {
        if (off_ + 1 > len_) return false;
        out = data_[off_++];
        return true;
    }

    bool read_u32(uint32_t& out) {
        if (off_ + 4 > len_) return false;
        out = static_cast<uint32_t>(data_[off_]) |
              (static_cast<uint32_t>(data_[off_ + 1]) << 8) |
              (static_cast<uint32_t>(data_[off_ + 2]) << 16) |
              (static_cast<uint32_t>(data_[off_ + 3]) << 24);
        off_ += 4;
        return true;
    }

    bool read_i32(int32_t& out) {
        uint32_t u = 0;
        if (!read_u32(u)) return false;
        out = static_cast<int32_t>(u);
        return true;
    }

    bool read_bytes(std::vector<uint8_t>& out) {
        uint32_t n = 0;
        if (!read_u32(n)) return false;
        if (n > MAX_PAYLOAD || off_ + n > len_) return false;
        out.assign(data_ + off_, data_ + off_ + n);
        off_ += n;
        return true;
    }

    bool read_string(std::string& out) {
        uint32_t n = 0;
        if (!read_u32(n)) return false;
        if (n > MAX_PAYLOAD || off_ + n > len_) return false;
        out.assign(reinterpret_cast<const char*>(data_ + off_), n);
        off_ += n;
        return true;
    }

    bool read_opt_string_list(std::vector<std::string>& out, bool& present) {
        uint8_t p = 0;
        if (!read_u8(p)) return false;
        present = (p != 0);
        out.clear();
        if (!present) return true;
        uint32_t cnt = 0;
        if (!read_u32(cnt) || cnt > 4096) return false;
        out.reserve(cnt);
        for (uint32_t i = 0; i < cnt; ++i) {
            std::string s;
            if (!read_string(s)) return false;
            out.push_back(std::move(s));
        }
        return true;
    }

private:
    const uint8_t* data_;
    size_t len_;
    size_t off_;
};

} // namespace scproto
