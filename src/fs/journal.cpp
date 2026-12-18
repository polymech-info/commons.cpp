#include "fs/journal.hpp"

#include <algorithm>
#include <cstring>
#include <map>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <fcntl.h>
#include <unistd.h>
#endif

namespace media::fs {
namespace {

constexpr char k_magic[4] = {'T', 'N', 'J', '1'};
constexpr std::uint16_t k_schema = 2;
constexpr std::uint16_t k_schema_legacy = 1;
constexpr std::size_t k_header = 8;
constexpr std::size_t k_max_payload = 8192;
constexpr std::size_t k_max_path = 4096;
constexpr std::size_t k_max_pending = 1000;
constexpr std::size_t k_max_pending_bytes = 256 * 1024;

enum class Op : std::uint8_t {
    Init = 1,
    Put = 2,
    Remove = 3,
    Begin = 4,
    Complete = 5,
    Abort = 6,
};

std::uint32_t crc32(const std::uint8_t* data, std::size_t n)
{
    std::uint32_t crc = 0xFFFFFFFFu;
    for (std::size_t i = 0; i < n; ++i) {
        crc ^= data[i];
        for (int bit = 0; bit < 8; ++bit)
            crc = (crc >> 1) ^ (0xEDB88320u & (0u - (crc & 1u)));
    }
    return ~crc;
}

void append_u8(std::string& out, std::uint8_t v) { out.push_back(static_cast<char>(v)); }

void append_u16(std::string& out, std::uint16_t v)
{
    out.push_back(static_cast<char>(v & 0xff));
    out.push_back(static_cast<char>((v >> 8) & 0xff));
}

void append_u32(std::string& out, std::uint32_t v)
{
    for (int i = 0; i < 4; ++i)
        out.push_back(static_cast<char>((v >> (8 * i)) & 0xff));
}

void append_u64(std::string& out, std::uint64_t v)
{
    for (int i = 0; i < 8; ++i)
        out.push_back(static_cast<char>((v >> (8 * i)) & 0xff));
}

void append_i64(std::string& out, std::int64_t v)
{
    append_u64(out, static_cast<std::uint64_t>(v));
}

bool read_u8(const std::uint8_t*& p, const std::uint8_t* end, std::uint8_t& v)
{
    if (p >= end)
        return false;
    v = *p++;
    return true;
}

bool read_u16(const std::uint8_t*& p, const std::uint8_t* end, std::uint16_t& v)
{
    if (end - p < 2)
        return false;
    v = static_cast<std::uint16_t>(p[0] | (p[1] << 8));
    p += 2;
    return true;
}

bool read_u32(const std::uint8_t*& p, const std::uint8_t* end, std::uint32_t& v)
{
    if (end - p < 4)
        return false;
    v = static_cast<std::uint32_t>(p[0] | (p[1] << 8) | (p[2] << 16) | (p[3] << 24));
    p += 4;
    return true;
}

bool read_u64(const std::uint8_t*& p, const std::uint8_t* end, std::uint64_t& v)
{
    if (end - p < 8)
        return false;
    v = 0;
    for (int i = 0; i < 8; ++i)
        v |= static_cast<std::uint64_t>(p[i]) << (8 * i);
    p += 8;
    return true;
}

bool read_i64(const std::uint8_t*& p, const std::uint8_t* end, std::int64_t& v)
{
    std::uint64_t u = 0;
    if (!read_u64(p, end, u))
        return false;
    v = static_cast<std::int64_t>(u);
    return true;
}

bool read_side(const std::uint8_t*& p, const std::uint8_t* end, JournalSide& side, std::uint16_t schema)
{
    std::uint8_t flags = 0;
    if (!read_u8(p, end, flags) || !read_u64(p, end, side.size) || !read_i64(p, end, side.mtime))
        return false;
    side.size_known = (flags & 1u) != 0;
    side.mtime_known = (flags & 2u) != 0;
    side.kind = static_cast<std::uint8_t>((flags >> 2) & 3u);
    side.resolution_ns = 0;
    if (schema >= k_schema) {
        std::uint32_t resolution = 0;
        if (!read_u32(p, end, resolution))
            return false;
        side.resolution_ns = resolution;
    }
    return true;
}

void append_side(std::string& out, const JournalSide& side)
{
    std::uint8_t flags = 0;
    if (side.size_known)
        flags |= 1u;
    if (side.mtime_known)
        flags |= 2u;
    flags = static_cast<std::uint8_t>(flags | ((side.kind & 3u) << 2));
    append_u8(out, flags);
    append_u64(out, side.size);
    append_i64(out, side.mtime);
    append_u32(out, side.resolution_ns);
}

std::string frame_of(std::string payload)
{
    std::string out;
    out.reserve(8 + payload.size());
    append_u32(out, static_cast<std::uint32_t>(payload.size()));
    const auto* bytes = reinterpret_cast<const std::uint8_t*>(payload.data());
    append_u32(out, crc32(bytes, payload.size()));
    out.append(payload);
    return out;
}

std::string header_bytes()
{
    std::string out;
    out.append(k_magic, 4);
    append_u16(out, k_schema);
    append_u16(out, 0);
    return out;
}

std::string init_frame(std::uint64_t seq, std::uint32_t epoch, std::string_view task)
{
    std::string payload;
    append_u8(payload, static_cast<std::uint8_t>(Op::Init));
    append_u64(payload, seq);
    append_u32(payload, epoch);
    append_u16(payload, static_cast<std::uint16_t>(task.size()));
    payload.append(task);
    return frame_of(std::move(payload));
}

struct Decoded {
    Op op = Op::Init;
    std::uint64_t seq = 0;
    std::uint32_t epoch = 0;
    std::string text;
    JournalSide src;
    JournalSide dst;
    std::string dest;
    std::uint64_t run = 0;
};

bool decode_payload(const std::uint8_t* p, const std::uint8_t* end, Decoded& out, std::uint16_t schema)
{
    std::uint8_t op = 0;
    if (!read_u8(p, end, op) || !read_u64(p, end, out.seq))
        return false;
    out.op = static_cast<Op>(op);
    if (out.op == Op::Init) {
        std::uint16_t n = 0;
        if (!read_u32(p, end, out.epoch) || !read_u16(p, end, n) || end - p < n || n > k_max_path)
            return false;
        out.text.assign(reinterpret_cast<const char*>(p), n);
        return true;
    }
    if (out.op == Op::Put) {
        std::uint16_t n = 0;
        if (!read_u16(p, end, n) || end - p < n || n == 0 || n > k_max_path)
            return false;
        out.text.assign(reinterpret_cast<const char*>(p), n);
        p += n;
        if (!read_side(p, end, out.src, schema) || !read_side(p, end, out.dst, schema))
            return false;
        if (p == end)
            return true;
        std::uint16_t dest_n = 0;
        if (!read_u16(p, end, dest_n) || end - p < dest_n || dest_n > k_max_path)
            return false;
        out.dest.assign(reinterpret_cast<const char*>(p), dest_n);
        return true;
    }
    if (out.op == Op::Remove) {
        std::uint16_t n = 0;
        if (!read_u16(p, end, n) || end - p < n || n == 0 || n > k_max_path)
            return false;
        out.text.assign(reinterpret_cast<const char*>(p), n);
        return true;
    }
    if (out.op == Op::Begin || out.op == Op::Complete || out.op == Op::Abort)
        return read_u64(p, end, out.run);
    return false;
}

bool apply_decoded(JournalState& state, const Decoded& row, std::string& err)
{
    if (row.seq != state.next_seq) {
        err = "journal sequence jumped";
        return false;
    }
    state.next_seq = row.seq + 1;
    if (row.op == Op::Init) {
        if (row.epoch == 0) {
            err = "journal epoch is empty";
            return false;
        }
        state.epoch = row.epoch;
        state.task = row.text;
        state.entries.clear();
        return true;
    }
    if (row.op == Op::Put) {
        JournalBaseline baseline;
        baseline.src = row.src;
        baseline.dst = row.dst;
        baseline.dest = row.dest;
        state.entries[row.text] = baseline;
        return true;
    }
    if (row.op == Op::Remove) {
        state.entries.erase(row.text);
        return true;
    }
    return row.op == Op::Begin || row.op == Op::Complete || row.op == Op::Abort;
}

std::string put_frame(std::uint64_t seq, std::string_view path, const JournalSide& src,
                       const JournalSide& dst, std::string_view dest)
{
    std::string payload;
    append_u8(payload, static_cast<std::uint8_t>(Op::Put));
    append_u64(payload, seq);
    append_u16(payload, static_cast<std::uint16_t>(path.size()));
    payload.append(path);
    append_side(payload, src);
    append_side(payload, dst);
    append_u16(payload, static_cast<std::uint16_t>(dest.size()));
    payload.append(dest);
    return frame_of(std::move(payload));
}

std::string text_frame(Op op, std::uint64_t seq, std::string_view path)
{
    std::string payload;
    append_u8(payload, static_cast<std::uint8_t>(op));
    append_u64(payload, seq);
    append_u16(payload, static_cast<std::uint16_t>(path.size()));
    payload.append(path);
    return frame_of(std::move(payload));
}

std::string run_frame(Op op, std::uint64_t seq, std::uint64_t run)
{
    std::string payload;
    append_u8(payload, static_cast<std::uint8_t>(op));
    append_u64(payload, seq);
    append_u64(payload, run);
    return frame_of(std::move(payload));
}

bool read_file(const std::filesystem::path& file, std::string& bytes, std::string& err)
{
    std::error_code ec;
    if (!std::filesystem::exists(file, ec)) {
        bytes.clear();
        return true;
    }
#ifdef _WIN32
    HANDLE handle = CreateFileW(
        file.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (handle == INVALID_HANDLE_VALUE) {
        err = "journal could not be read";
        return false;
    }
    LARGE_INTEGER size{};
    if (!GetFileSizeEx(handle, &size) || size.QuadPart < 0 || size.QuadPart > 512ll * 1024 * 1024) {
        CloseHandle(handle);
        err = "journal size is not usable";
        return false;
    }
    bytes.resize(static_cast<std::size_t>(size.QuadPart));
    std::size_t got = 0;
    while (got < bytes.size()) {
        DWORD chunk = 0;
        const DWORD want = static_cast<DWORD>(std::min<std::size_t>(bytes.size() - got, 1 << 20));
        if (!ReadFile(handle, bytes.data() + got, want, &chunk, nullptr)) {
            CloseHandle(handle);
            err = "journal could not be read";
            return false;
        }
        if (chunk == 0)
            break;
        got += chunk;
    }
    CloseHandle(handle);
    bytes.resize(got);
#else
    const int fd = ::open(file.c_str(), O_RDONLY);
    if (fd < 0) {
        err = "journal could not be read";
        return false;
    }
    const auto size = ::lseek(fd, 0, SEEK_END);
    if (size < 0 || size > 512ll * 1024 * 1024) {
        ::close(fd);
        err = "journal size is not usable";
        return false;
    }
    if (::lseek(fd, 0, SEEK_SET) < 0) {
        ::close(fd);
        err = "journal could not be read";
        return false;
    }
    bytes.resize(static_cast<std::size_t>(size));
    std::size_t got = 0;
    while (got < bytes.size()) {
        const ssize_t chunk = ::read(fd, bytes.data() + got, bytes.size() - got);
        if (chunk < 0) {
            ::close(fd);
            err = "journal could not be read";
            return false;
        }
        if (chunk == 0)
            break;
        got += static_cast<std::size_t>(chunk);
    }
    ::close(fd);
    bytes.resize(got);
#endif
    return true;
}

bool write_all_new(const std::filesystem::path& file, const std::string& bytes, std::string& err)
{
    std::filesystem::path tmp_path = file;
    tmp_path += ".tmp";
#ifdef _WIN32
    HANDLE handle = CreateFileW(
        tmp_path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (handle == INVALID_HANDLE_VALUE) {
        err = "journal could not be replaced";
        return false;
    }
    std::size_t sent = 0;
    while (sent < bytes.size()) {
        DWORD chunk = 0;
        const DWORD want = static_cast<DWORD>(std::min<std::size_t>(bytes.size() - sent, 1 << 20));
        if (!WriteFile(handle, bytes.data() + sent, want, &chunk, nullptr) || chunk == 0) {
            CloseHandle(handle);
            std::error_code ec;
            std::filesystem::remove(tmp_path, ec);
            err = "journal could not be replaced";
            return false;
        }
        sent += chunk;
    }
    FlushFileBuffers(handle);
    CloseHandle(handle);
    if (!MoveFileExW(tmp_path.c_str(), file.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        std::error_code ec;
        std::filesystem::remove(tmp_path, ec);
        err = "journal could not be replaced";
        return false;
    }
#else
    const int fd = ::open(tmp_path.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) {
        err = "journal could not be replaced";
        return false;
    }
    std::size_t sent = 0;
    while (sent < bytes.size()) {
        const ssize_t chunk = ::write(fd, bytes.data() + sent, bytes.size() - sent);
        if (chunk <= 0) {
            ::close(fd);
            std::error_code ec;
            std::filesystem::remove(tmp_path, ec);
            err = "journal could not be replaced";
            return false;
        }
        sent += static_cast<std::size_t>(chunk);
    }
    ::fsync(fd);
    ::close(fd);
    std::error_code ec;
    std::filesystem::rename(tmp_path, file, ec);
    if (ec) {
        std::filesystem::remove(tmp_path, ec);
        err = "journal could not be replaced";
        return false;
    }
#endif
    return true;
}

bool append_bytes(const std::filesystem::path& file, const std::string& bytes, bool durable, std::string& err)
{
    if (bytes.empty())
        return true;
#ifdef _WIN32
    HANDLE handle = CreateFileW(
        file.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (handle == INVALID_HANDLE_VALUE) {
        err = "journal could not be written";
        return false;
    }
    LARGE_INTEGER before{};
    if (!SetFilePointerEx(handle, LARGE_INTEGER{}, &before, FILE_END)) {
        CloseHandle(handle);
        err = "journal could not be written";
        return false;
    }
    std::size_t sent = 0;
    while (sent < bytes.size()) {
        DWORD chunk = 0;
        const DWORD want = static_cast<DWORD>(std::min<std::size_t>(bytes.size() - sent, 1 << 20));
        if (!WriteFile(handle, bytes.data() + sent, want, &chunk, nullptr) || chunk == 0) {
            LARGE_INTEGER back = before;
            SetFilePointerEx(handle, back, nullptr, FILE_BEGIN);
            SetEndOfFile(handle);
            CloseHandle(handle);
            err = "journal write stopped early";
            return false;
        }
        sent += chunk;
    }
    if (durable)
        FlushFileBuffers(handle);
    CloseHandle(handle);
#else
    const int fd = ::open(file.c_str(), O_WRONLY | O_CREAT | O_APPEND, 0644);
    if (fd < 0) {
        err = "journal could not be written";
        return false;
    }
    const off_t before = ::lseek(fd, 0, SEEK_END);
    std::size_t sent = 0;
    while (sent < bytes.size()) {
        const ssize_t chunk = ::write(fd, bytes.data() + sent, bytes.size() - sent);
        if (chunk <= 0) {
            if (before >= 0)
                ::ftruncate(fd, before);
            ::close(fd);
            err = "journal write stopped early";
            return false;
        }
        sent += static_cast<std::size_t>(chunk);
    }
    if (durable)
        ::fsync(fd);
    ::close(fd);
#endif
    return true;
}

bool truncate_file(const std::filesystem::path& file, std::uint64_t length, std::string& err)
{
#ifdef _WIN32
    HANDLE handle = CreateFileW(
        file.c_str(), GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (handle == INVALID_HANDLE_VALUE) {
        err = "journal could not be repaired";
        return false;
    }
    LARGE_INTEGER pos{};
    pos.QuadPart = static_cast<LONGLONG>(length);
    const bool ok = SetFilePointerEx(handle, pos, nullptr, FILE_BEGIN) && SetEndOfFile(handle);
    CloseHandle(handle);
    if (!ok) {
        err = "journal could not be repaired";
        return false;
    }
#else
    if (::truncate(file.c_str(), static_cast<off_t>(length)) != 0) {
        err = "journal could not be repaired";
        return false;
    }
#endif
    return true;
}

} // namespace

void Journal::open(std::filesystem::path file, std::string task, std::uint32_t epoch)
{
    std::lock_guard lock(mu_);
    file_ = std::move(file);
    task_ = std::move(task);
    epoch_ = epoch == 0 ? 1 : epoch;
    opened_ = true;
    next_seq_ = 1;
    dirty_ = false;
    pending_.clear();
    pending_bytes_ = 0;
    stored_records_ = 0;
    live_entries_ = 0;
}

void Journal::push_op(PendingOp op)
{
    pending_bytes_ += op.path.size() + 48;
    pending_.push_back(std::move(op));
    const auto now = std::chrono::steady_clock::now();
    if (!dirty_)
        dirty_since_ = now;
    last_change_ = now;
    dirty_ = true;
}

bool Journal::load(JournalState& state, std::string& err, bool repair)
{
    std::lock_guard lock(mu_);
    state = {};
    std::string bytes;
    if (!read_file(file_, bytes, err))
        return false;
    if (bytes.empty()) {
        state.ok = true;
        state.epoch = epoch_;
        state.task = task_;
        state.next_seq = 1;
        next_seq_ = 1;
        return true;
    }
    if (bytes.size() < k_header || std::memcmp(bytes.data(), k_magic, 4) != 0) {
        state.corrupt = true;
        err = "journal header is not this format";
        return false;
    }
    const auto* base = reinterpret_cast<const std::uint8_t*>(bytes.data());
    std::uint16_t schema = static_cast<std::uint16_t>(base[4] | (base[5] << 8));
    if (schema != k_schema && schema != k_schema_legacy) {
        state.corrupt = true;
        err = "journal schema is not supported";
        return false;
    }
    state.ok = true;
    state.schema = schema;
    state.legacy_timestamps = schema == k_schema_legacy;
    state.next_seq = 1;
    std::size_t pos = k_header;
    std::size_t good = k_header;
    std::uint64_t records = 0;
    const auto cut_tail = [&]() {
        if (!repair) {
            state.ok = false;
            state.corrupt = true;
            err = "journal record is damaged";
            return false;
        }
        return truncate_file(file_, good, err);
    };
    while (pos < bytes.size()) {
        if (bytes.size() - pos < 8) {
            if (!cut_tail())
                return false;
            break;
        }
        const auto* p = base + pos;
        const std::uint32_t len = static_cast<std::uint32_t>(p[0] | (p[1] << 8) | (p[2] << 16) | (p[3] << 24));
        const std::uint32_t sum = static_cast<std::uint32_t>(p[4] | (p[5] << 8) | (p[6] << 16) | (p[7] << 24));
        if (len == 0 || len > k_max_payload || bytes.size() - pos < 8ull + len) {
            if (!cut_tail())
                return false;
            break;
        }
        const auto* payload = p + 8;
        if (crc32(payload, len) != sum) {
            // A short last frame can look like a bad check. Only the tail is
            // repaired. A bad check with more bytes after it is corruption.
            if (pos + 8ull + len == bytes.size()) {
                if (!cut_tail())
                    return false;
                break;
            }
            state.ok = false;
            state.corrupt = true;
            err = "journal record is damaged";
            return false;
        }
        Decoded row;
        if (!decode_payload(payload, payload + len, row, schema) || !apply_decoded(state, row, err)) {
            state.ok = false;
            state.corrupt = true;
            if (err.empty())
                err = "journal record is damaged";
            return false;
        }
        pos += 8ull + len;
        good = pos;
        ++records;
    }
    next_seq_ = state.next_seq;
    epoch_ = state.epoch == 0 ? epoch_ : state.epoch;
    if (!state.task.empty())
        task_ = state.task;
    stored_records_ = records;
    live_entries_ = state.entries.size();
    state.ok = true;
    return true;
}

void Journal::put(std::string_view path, const JournalSide& src, const JournalSide& dst,
                  std::string_view dest)
{
    if (path.empty() || path.size() > k_max_path || dest.size() > k_max_path)
        return;
    std::lock_guard lock(mu_);
    if (!opened_)
        return;
    PendingOp op;
    op.kind = static_cast<std::uint8_t>(Op::Put);
    op.path = std::string(path);
    op.dest = std::string(dest);
    op.src = src;
    op.dst = dst;
    push_op(std::move(op));
}

void Journal::remove(std::string_view path)
{
    if (path.empty() || path.size() > k_max_path)
        return;
    std::lock_guard lock(mu_);
    if (!opened_)
        return;
    PendingOp op;
    op.kind = static_cast<std::uint8_t>(Op::Remove);
    op.path = std::string(path);
    push_op(std::move(op));
}

void Journal::begin(std::uint64_t run_id)
{
    std::lock_guard lock(mu_);
    if (!opened_)
        return;
    PendingOp op;
    op.kind = static_cast<std::uint8_t>(Op::Begin);
    op.run = run_id;
    push_op(std::move(op));
}

void Journal::complete(std::uint64_t run_id)
{
    std::lock_guard lock(mu_);
    if (!opened_)
        return;
    PendingOp op;
    op.kind = static_cast<std::uint8_t>(Op::Complete);
    op.run = run_id;
    push_op(std::move(op));
}

void Journal::abort(std::uint64_t run_id)
{
    std::lock_guard lock(mu_);
    if (!opened_)
        return;
    PendingOp op;
    op.kind = static_cast<std::uint8_t>(Op::Abort);
    op.run = run_id;
    push_op(std::move(op));
}

bool Journal::due(std::chrono::steady_clock::time_point now) const
{
    std::lock_guard lock(mu_);
    if (!dirty_ || pending_.empty())
        return false;
    if (pending_.size() >= k_max_pending || pending_bytes_ >= k_max_pending_bytes)
        return true;
    const auto age = now - dirty_since_;
    const auto idle = now - last_change_;
    return idle >= std::chrono::milliseconds(500) || age >= std::chrono::seconds(2);
}

bool Journal::pending() const
{
    std::lock_guard lock(mu_);
    return !pending_.empty();
}

bool Journal::flush(bool durable, std::string& err)
{
    std::lock_guard writing(write_mu_);
    return flush_unlocked(durable, err);
}

bool Journal::flush_unlocked(bool durable, std::string& err)
{
    std::vector<PendingOp> ops;
    std::filesystem::path file;
    std::uint64_t seq = 1;
    std::uint32_t epoch = 1;
    std::string task;
    {
        std::lock_guard lock(mu_);
        if (!opened_ || pending_.empty())
            return true;
        file = file_;
        ops.swap(pending_);
        pending_bytes_ = 0;
        dirty_ = false;
        seq = next_seq_;
        epoch = epoch_;
        task = task_;
    }
    auto restore = [&]() {
        std::lock_guard lock(mu_);
        pending_.insert(pending_.begin(), ops.begin(), ops.end());
        for (const auto& op : ops)
            pending_bytes_ += op.path.size() + 48;
        dirty_ = true;
        const auto now = std::chrono::steady_clock::now();
        if (dirty_since_ == std::chrono::steady_clock::time_point{})
            dirty_since_ = now;
        last_change_ = now;
    };
    std::vector<std::string> frames;
    std::map<std::string, PendingOp> folded;
    auto emit_folded = [&]() {
        for (const auto& row : folded) {
            const PendingOp& op = row.second;
            if (op.kind == static_cast<std::uint8_t>(Op::Remove))
                frames.push_back(text_frame(Op::Remove, seq++, op.path));
            else
                frames.push_back(put_frame(seq++, op.path, op.src, op.dst, op.dest));
        }
        folded.clear();
    };
    if (seq == 1)
        frames.push_back(init_frame(seq++, epoch == 0 ? 1 : epoch, task));
    for (const auto& op : ops) {
        const auto kind = static_cast<Op>(op.kind);
        if (kind == Op::Begin || kind == Op::Complete || kind == Op::Abort) {
            emit_folded();
            frames.push_back(run_frame(kind, seq++, op.run));
            continue;
        }
        folded[op.path] = op;
    }
    emit_folded();
    std::string batch;
    batch.reserve(frames.size() * 64);
    for (const auto& frame : frames)
        batch.append(frame);
    std::error_code ec;
    std::filesystem::create_directories(file.parent_path(), ec);
    std::string existing;
    if (!read_file(file, existing, err)) {
        restore();
        return false;
    }
    if (existing.empty()) {
        const std::string head = header_bytes();
        if (!append_bytes(file, head, false, err)) {
            restore();
            return false;
        }
    }
    if (!append_bytes(file, batch, durable, err)) {
        restore();
        return false;
    }
    std::lock_guard lock(mu_);
    next_seq_ = seq;
    stored_records_ += frames.size();
    return true;
}

bool Journal::reset_empty(std::string& err)
{
    std::lock_guard writing(write_mu_);
    std::lock_guard lock(mu_);
    if (!opened_) {
        err = "journal is not open";
        return false;
    }
    if (!truncate_file(file_, 0, err))
        return false;
    next_seq_ = 1;
    stored_records_ = 0;
    live_entries_ = 0;
    pending_.clear();
    pending_bytes_ = 0;
    dirty_ = false;
    return true;
}

bool Journal::discard_stored(std::string& err)
{
    std::lock_guard writing(write_mu_);
    std::lock_guard lock(mu_);
    if (!opened_) {
        err = "journal is not open";
        return false;
    }
    if (!truncate_file(file_, 0, err))
        return false;
    next_seq_ = 1;
    stored_records_ = 0;
    live_entries_ = 0;
    return true;
}

bool Journal::needs_compact() const
{
    std::lock_guard lock(mu_);
    if (live_entries_ == 0 || stored_records_ <= live_entries_ * 3)
        return false;
    std::error_code ec;
    const auto size = std::filesystem::file_size(file_, ec);
    return !ec && size > 16ull * 1024ull * 1024ull;
}

bool Journal::compact(std::string& err)
{
    std::lock_guard writing(write_mu_);
    if (!flush_unlocked(true, err))
        return false;
    JournalState state;
    std::uint64_t seq_at_load = 0;
    if (!load(state, err))
        return false;
    if (state.corrupt) {
        err = "journal is damaged";
        return false;
    }
    if (state.legacy_timestamps) {
        err = "journal timestamps are not portable";
        return false;
    }
    {
        std::lock_guard lock(mu_);
        if (!pending_.empty()) {
            err = "journal changed during compaction";
            return false;
        }
        seq_at_load = next_seq_;
    }
    std::string bytes = header_bytes();
    std::uint64_t seq = 1;
    bytes += init_frame(seq++, state.epoch == 0 ? 1 : state.epoch, state.task.empty() ? task_ : state.task);
    for (const auto& [path, baseline] : state.entries)
        bytes += put_frame(seq++, path, baseline.src, baseline.dst, baseline.dest);
    std::filesystem::path file;
    {
        std::lock_guard lock(mu_);
        if (!pending_.empty() || next_seq_ != seq_at_load) {
            err = "journal changed during compaction";
            return false;
        }
        file = file_;
    }
    std::filesystem::path tmp = file;
    tmp += ".compact";
    if (!write_all_new(tmp, bytes, err))
        return false;
    {
        std::lock_guard lock(mu_);
        if (!pending_.empty() || next_seq_ != seq_at_load) {
            std::error_code ec;
            std::filesystem::remove(tmp, ec);
            err = "journal changed during compaction";
            return false;
        }
#ifdef _WIN32
        if (!MoveFileExW(tmp.c_str(), file.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
            std::error_code ec;
            std::filesystem::remove(tmp, ec);
            err = "journal could not be replaced";
            return false;
        }
#else
        std::error_code ec;
        std::filesystem::rename(tmp, file, ec);
        if (ec) {
            std::filesystem::remove(tmp, ec);
            err = "journal could not be replaced";
            return false;
        }
#endif
        next_seq_ = seq;
        stored_records_ = 1 + state.entries.size();
        live_entries_ = state.entries.size();
    }
    return true;
}

bool Journal::self_test(const std::filesystem::path& dir, std::string& err)
{
    std::error_code ec;
    std::filesystem::create_directories(dir, ec);
    {
        const auto folded_path = dir / "fold.bin";
        std::filesystem::remove(folded_path, ec);
        Journal folded;
        folded.open(folded_path, "documents", 1);
        JournalSide side;
        side.size_known = true;
        side.mtime_known = true;
        side.size = 1;
        folded.put("docs/a.pdf", side, side);
        side.size = 2;
        folded.put("docs/a.pdf", side, side);
        folded.put("docs/b.txt", side, side);
        folded.remove("docs/b.txt");
        folded.begin(7);
        side.size = 3;
        folded.put("docs/a.pdf", side, side);
        if (!folded.flush(true, err))
            return false;
        std::string bytes;
        if (!read_file(folded_path, bytes, err))
            return false;
        int puts = 0;
        std::size_t pos = k_header;
        const auto* base = reinterpret_cast<const std::uint8_t*>(bytes.data());
        while (pos + 8 <= bytes.size()) {
            const std::uint32_t len = static_cast<std::uint32_t>(
                base[pos] | (base[pos + 1] << 8) | (base[pos + 2] << 16) | (base[pos + 3] << 24));
            if (len == 0 || pos + 8ull + len > bytes.size())
                break;
            if (base[pos + 8] == static_cast<std::uint8_t>(Op::Put))
                ++puts;
            pos += 8ull + len;
        }
        if (puts != 2) {
            err = "pending updates to one path were not coalesced";
            return false;
        }
        Journal check;
        check.open(folded_path, "documents", 1);
        JournalState folded_state;
        if (!check.load(folded_state, err) || folded_state.entries.size() != 1
            || folded_state.entries["docs/a.pdf"].dst.size != 3) {
            err = "the coalesced baseline is not the last successful value";
            return false;
        }
    }
    const auto file = dir / "journal.bin";
    std::filesystem::remove(file, ec);
    Journal journal;
    journal.open(file, "documents", 1);
    JournalSide src;
    src.size_known = true;
    src.size = 4096;
    src.mtime_known = true;
    src.mtime = 1796317000;
    src.resolution_ns = 1'000'000;
    JournalSide dst = src;
    dst.mtime = 1796317100;
    dst.resolution_ns = 100;
    journal.put("docs/a.pdf", src, dst, "archive/a.pdf");
    journal.put("docs/b.txt", src, dst);
    if (!journal.flush(true, err))
        return false;
    {
        std::string bytes;
        if (!read_file(file, bytes, err))
            return false;
        bytes.append("{\"seq\":103");
        if (!write_all_new(file, bytes, err))
            return false;
    }
    Journal replay;
    replay.open(file, "documents", 1);
    JournalState state;
    if (!replay.load(state, err))
        return false;
    if (state.corrupt || state.entries.size() != 2 || state.entries.count("docs/a.pdf") != 1) {
        err = "torn tail was not ignored";
        return false;
    }
    if (state.entries["docs/a.pdf"].dst.mtime != 1796317100 || !state.entries["docs/a.pdf"].src.size_known
        || state.legacy_timestamps
        || state.entries["docs/a.pdf"].src.resolution_ns != 1'000'000
        || state.entries["docs/a.pdf"].dst.resolution_ns != 100
        || state.entries["docs/a.pdf"].dest != "archive/a.pdf"
        || !state.entries["docs/b.txt"].dest.empty()) {
        err = "baseline fields did not replay";
        return false;
    }
    replay.remove("docs/b.txt");
    JournalSide next = dst;
    next.size = 12;
    replay.put("docs/c.txt", src, next);
    if (!replay.flush(true, err) || !replay.compact(err))
        return false;
    Journal after;
    after.open(file, "documents", 1);
    JournalState compacted;
    if (!after.load(compacted, err))
        return false;
    if (compacted.entries.size() != 2 || compacted.entries.count("docs/b.txt") != 0
        || compacted.entries["docs/c.txt"].dst.size != 12) {
        err = "compaction kept a removed path";
        return false;
    }
    {
        std::string bytes;
        if (!read_file(file, bytes, err) || bytes.size() < k_header + 16)
            return false;
        bytes[k_header + 12] = static_cast<char>(static_cast<unsigned char>(bytes[k_header + 12]) ^ 0x5au);
        bytes.push_back('Z');
        if (!write_all_new(file, bytes, err))
            return false;
    }
    Journal broken;
    broken.open(file, "documents", 1);
    JournalState damaged;
    std::string damage;
    if (broken.load(damaged, damage) || !damaged.corrupt) {
        err = "a damaged middle record was accepted";
        return false;
    }
    {
        const auto legacy_path = dir / "legacy-tnj1.bin";
        std::filesystem::remove(legacy_path, ec);
        JournalSide raw;
        raw.size_known = true;
        raw.size = 4;
        raw.mtime_known = true;
        raw.mtime = 12345;
        std::string payload;
        append_u8(payload, static_cast<std::uint8_t>(Op::Init));
        append_u64(payload, 1);
        append_u32(payload, 1);
        append_u16(payload, 4);
        payload.append("pair");
        std::string put;
        append_u8(put, static_cast<std::uint8_t>(Op::Put));
        append_u64(put, 2);
        append_u16(put, 5);
        put.append("a.jpg");
        auto append_v1 = [](std::string& out, const JournalSide& side) {
            std::uint8_t flags = 0;
            if (side.size_known)
                flags |= 1u;
            if (side.mtime_known)
                flags |= 2u;
            append_u8(out, flags);
            append_u64(out, side.size);
            append_i64(out, side.mtime);
        };
        append_v1(put, raw);
        append_v1(put, raw);
        std::string bytes;
        bytes.append(k_magic, 4);
        append_u16(bytes, k_schema_legacy);
        append_u16(bytes, 0);
        bytes.append(frame_of(std::move(payload)));
        bytes.append(frame_of(std::move(put)));
        if (!write_all_new(legacy_path, bytes, err))
            return false;
        Journal old;
        old.open(legacy_path, "pair", 1);
        JournalState old_state;
        if (!old.load(old_state, err) || !old_state.legacy_timestamps || old_state.schema != k_schema_legacy) {
            err = "a schema 1 archive was not kept as a legacy baseline";
            return false;
        }
        const auto found = old_state.entries.find("a.jpg");
        if (found == old_state.entries.end() || found->second.src.mtime != 12345
            || found->second.src.resolution_ns != 0) {
            err = "a schema 1 time was reinterpreted";
            return false;
        }
        if (old.compact(err)) {
            err = "a legacy archive was rewritten as unix time";
            return false;
        }
        err.clear();
    }
    return true;
}

} // namespace media::fs
