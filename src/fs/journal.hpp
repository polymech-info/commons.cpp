#pragma once

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <map>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

namespace media::fs {

/// One side of a synchronized file. Unknown size or time stays zero with the
/// flag clear, so zero is a real empty file and not a missing observation.
struct JournalSide {
    bool size_known = false;
    std::uint64_t size = 0;
    bool mtime_known = false;
    /// Schema 2 stores Unix nanoseconds. Schema 1 stored raw filesystem-clock
    /// ticks and must not be read as Unix time.
    std::int64_t mtime = 0;
    /// Precision of `mtime` in nanoseconds. Schema 1 leaves this 0.
    std::uint32_t resolution_ns = 0;
    /// 0 file, 1 directory, 2 link, 3 other. Older records leave this 0.
    std::uint8_t kind = 0;
};

struct JournalBaseline {
    JournalSide src;
    JournalSide dst;
    /// Resolved destination. Empty on records written before it was stored.
    std::string dest;
};

/// Replay of a journal. `entries` is the baseline. Replaying does not touch
/// the filesystem the paths name.
struct JournalState {
    bool ok = false;
    /// A record in the middle failed its check. The baseline is not safe to
    /// use for deletions. A torn tail is not corruption; it is truncated.
    bool corrupt = false;
    std::string error;
    std::uint32_t epoch = 1;
    std::string task;
    std::uint64_t next_seq = 1;
    /// 1 is the raw filesystem-clock journal. 2 stores Unix nanoseconds.
    std::uint16_t schema = 0;
    /// True when `schema` is 1. Those mtimes are not Unix nanoseconds.
    bool legacy_timestamps = false;
    std::map<std::string, JournalBaseline> entries;
};

/// Append-only binary journal. One file, one writer. Pending records are
/// batched; `flush` appends them in order and keeps anything it could not
/// write.
class Journal {
public:
    Journal() = default;
    Journal(const Journal&) = delete;
    Journal& operator=(const Journal&) = delete;

    void open(std::filesystem::path file, std::string task, std::uint32_t epoch);

    /// Read every complete record. Truncate a torn tail. A bad record that is
    /// not the tail sets `state.corrupt` and does not clear a previous baseline
    /// into an empty one for the caller to treat as "delete everything".
    /// `repair` truncates a torn tail. A dry run passes false and leaves the file alone.
    bool load(JournalState& state, std::string& err, bool repair = true);

    void put(std::string_view path, const JournalSide& src, const JournalSide& dst,
             std::string_view dest = {});
    void remove(std::string_view path);
    void begin(std::uint64_t run_id);
    void complete(std::uint64_t run_id);
    void abort(std::uint64_t run_id);

    /// True when a batch should be written: 500 ms after the last change,
    /// 2 s after the first dirty change, 1000 records, or 256 KiB.
    bool due(std::chrono::steady_clock::time_point now) const;
    bool pending() const;

    /// Append the pending batch. `durable` asks the OS to flush the file.
    /// On a short write the torn bytes are cut back and the records stay pending.
    bool flush(bool durable, std::string& err);

    /// Drop the file contents and the next sequence so the following flush
    /// writes the current schema. The caller keeps any backup of the old bytes.
    bool reset_empty(std::string& err);

    /// Truncate the file and keep records queued since it was opened.
    /// The next flush writes those records in the current schema.
    bool discard_stored(std::string& err);

    /// True when the file is large and most of its records have been replaced.
    bool needs_compact() const;

    /// Rewrite the file as init plus one put per live path. Refuses a corrupt
    /// journal. Serialized with appends.
    bool compact(std::string& err);

    static bool self_test(const std::filesystem::path& dir, std::string& err);

private:
    struct PendingOp {
        std::uint8_t kind = 0;
        std::string path;
        std::string dest;
        JournalSide src;
        JournalSide dst;
        std::uint64_t run = 0;
    };
    void push_op(PendingOp op);
    bool flush_unlocked(bool durable, std::string& err);

    mutable std::mutex mu_;
    /// Serializes appends and compaction. Record intake uses `mu_` only.
    std::mutex write_mu_;
    std::filesystem::path file_;
    std::string task_;
    std::uint32_t epoch_ = 1;
    std::uint64_t next_seq_ = 1;
    bool opened_ = false;
    bool dirty_ = false;
    std::chrono::steady_clock::time_point dirty_since_{};
    std::chrono::steady_clock::time_point last_change_{};
    std::vector<PendingOp> pending_;
    std::size_t pending_bytes_ = 0;
    std::uint64_t stored_records_ = 0;
    std::uint64_t live_entries_ = 0;
};

} // namespace media::fs
