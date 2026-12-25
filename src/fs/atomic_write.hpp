#pragma once

#include <filesystem>
#include <functional>
#include <string>
#include <string_view>

#include <nlohmann/json.hpp>

namespace media::fs {

/// Writes @p bytes to @p path through a temp file, then replaces the live file.
/// A failed write leaves the previous file in place.
bool atomic_write(const std::filesystem::path& path, std::string_view bytes, std::string& err);

/// Pretty-prints @p doc and replaces @p path. Same durability as `atomic_write`.
bool atomic_write_json(const std::filesystem::path& path, const nlohmann::json& doc, std::string& err);

/// Test and diagnostics probe installed for the current thread.
/// Lets tests count persisted writes (zero-write read assertions) and inject
/// a failure after temp write / before live replace (two-file recovery tests).
struct AtomicWriteHooks {
    /// Called after the temp file is flushed and synced, immediately before
    /// replacing @p path. Return false to abort the replace and clean up temp.
    std::function<bool(const std::filesystem::path& path, std::string& err)> before_replace;
    /// Called after @p path is replaced successfully.
    std::function<void(const std::filesystem::path& path)> on_committed;
};

class ScopedAtomicWriteProbe {
public:
    explicit ScopedAtomicWriteProbe(AtomicWriteHooks hooks);
    ~ScopedAtomicWriteProbe();

    ScopedAtomicWriteProbe(const ScopedAtomicWriteProbe&) = delete;
    ScopedAtomicWriteProbe& operator=(const ScopedAtomicWriteProbe&) = delete;

private:
    AtomicWriteHooks hooks_;
    const AtomicWriteHooks* previous_ = nullptr;
};

} // namespace media::fs
