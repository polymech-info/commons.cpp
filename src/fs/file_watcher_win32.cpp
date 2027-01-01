#include "fs/file_watcher.hpp"

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <future>
#include <mutex>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#if !defined(_WIN32)
#  error "file_watcher_win32.cpp is the ReadDirectoryChangesW backend"
#endif

// Win32 headers must live at global scope (not inside `namespace media`), or the
// API declarations get nested and `::CreateEventW` / `::CloseHandle` / … fail to
// resolve in the global namespace.
#ifndef WIN32_LEAN_AND_MEAN
#  define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#  define NOMINMAX
#endif
#include <windows.h>

namespace media {

namespace fs = std::filesystem;

class UniqueWinHandle {
public:
    UniqueWinHandle() = default;
    explicit UniqueWinHandle(HANDLE handle) : handle_(handle) {}
    UniqueWinHandle(const UniqueWinHandle&) = delete;
    UniqueWinHandle& operator=(const UniqueWinHandle&) = delete;
    UniqueWinHandle(UniqueWinHandle&& other) noexcept : handle_(other.release()) {}
    UniqueWinHandle& operator=(UniqueWinHandle&& other) noexcept
    {
        if (this != &other) {
            reset();
            handle_ = other.release();
        }
        return *this;
    }
    ~UniqueWinHandle() { reset(); }

    HANDLE get() const noexcept { return handle_; }
    explicit operator bool() const noexcept
    {
        return handle_ && handle_ != INVALID_HANDLE_VALUE;
    }

    HANDLE release() noexcept
    {
        HANDLE out = handle_;
        handle_ = nullptr;
        return out;
    }

    void reset(HANDLE next = nullptr) noexcept
    {
        if (handle_ && handle_ != INVALID_HANDLE_VALUE)
            ::CloseHandle(handle_);
        handle_ = next;
    }

private:
    HANDLE handle_ = nullptr;
};

// A generated 8.3 short name is at most 12 chars (8 + '.' + 3) and carries a
// tilde (e.g. "IMG_12~1.JPG"). ReadDirectoryChangesW reports whatever name the
// filesystem operation used, so short names can leak through on volumes with
// 8.3 generation enabled and would never match the long-name entries our
// consumers build from directory enumeration.
static bool looks_like_8dot3(const std::wstring& leaf)
{
    return !leaf.empty() && leaf.size() <= 12 && leaf.find(L'~') != std::wstring::npos;
}

static bool path_has_short_component(const fs::path& full)
{
    for (const auto& part : full) {
        if (looks_like_8dot3(part.wstring()))
            return true;
    }
    return false;
}

// Recover the long-path form for an entry that still exists on disk. Returns
// `full` unchanged when expansion is unnecessary or fails (e.g. the file is
// already gone — true for removals/old-rename names, which we don't expand).
static fs::path expand_short_name(const fs::path& full)
{
    const DWORD need = ::GetLongPathNameW(full.c_str(), nullptr, 0);
    if (need == 0)
        return full;
    std::wstring buf(need, L'\0');
    const DWORD n = ::GetLongPathNameW(full.c_str(), buf.data(), need);
    if (n == 0 || n >= need)
        return full;
    buf.resize(n);
    return fs::path(std::move(buf));
}

static fs::path make_absolute_folder(const fs::path& folder)
{
    std::error_code ec;
    fs::path abs = fs::absolute(folder, ec);
    if (ec || abs.empty())
        return folder;
    return abs.lexically_normal();
}

struct FileWatcher::Impl {
    explicit Impl(ChangeCallback cb) : cb_(std::move(cb))
    {
        // Manual-reset so the worker stays signalled until we explicitly reset
        // it between watches; created once for the watcher's lifetime.
        stop_event_.reset(::CreateEventW(nullptr, TRUE, FALSE, nullptr));
    }

    ~Impl()
    {
        StopLocked();
    }

    void Emit(std::vector<FileChange> changes)
    {
        if (changes.empty() || !cb_)
            return;
        try {
            cb_(std::move(changes));
        } catch (...) {
            // A consumer exception must not tear down the process.
        }
    }

    void EmitOverflow()
    {
        std::vector<FileChange> overflow;
        overflow.push_back({ FileChangeKind::OverflowRescan, {} });
        Emit(std::move(overflow));
    }

    void EmitWatchLost(const fs::path& folder)
    {
        std::vector<FileChange> lost;
        lost.push_back({ FileChangeKind::WatchLost, folder });
        Emit(std::move(lost));
    }

    static void CancelAndDrain(HANDLE dir, OVERLAPPED& ov)
    {
        ::CancelIoEx(dir, &ov);
        DWORD ignored = 0;
        ::GetOverlappedResult(dir, &ov, &ignored, TRUE);
    }

    static bool ParseChanges(const BYTE* buffer,
                             DWORD transferred,
                             const fs::path& folder,
                             std::vector<FileChange>& changes)
    {
        if (!buffer || transferred == 0)
            return false;

        const BYTE* const begin = buffer;
        const BYTE* const end = buffer + transferred;
        const BYTE* cursor = begin;
        const std::size_t header = offsetof(FILE_NOTIFY_INFORMATION, FileName);

        while (cursor < end) {
            if ((reinterpret_cast<uintptr_t>(cursor) % alignof(DWORD)) != 0)
                return false;

            const auto remaining = static_cast<std::size_t>(end - cursor);
            if (remaining < header)
                return false;

            const auto* fni = reinterpret_cast<const FILE_NOTIFY_INFORMATION*>(cursor);
            if (fni->FileNameLength % sizeof(wchar_t) != 0)
                return false;
            if (fni->FileNameLength > remaining - header)
                return false;

            std::wstring name(fni->FileName, fni->FileNameLength / sizeof(wchar_t));

            FileChangeKind kind = FileChangeKind::Modified;
            bool keep = true;
            switch (fni->Action) {
                case FILE_ACTION_ADDED:            kind = FileChangeKind::Added;      break;
                case FILE_ACTION_REMOVED:          kind = FileChangeKind::Removed;    break;
                case FILE_ACTION_MODIFIED:         kind = FileChangeKind::Modified;   break;
                case FILE_ACTION_RENAMED_OLD_NAME: kind = FileChangeKind::RenamedOld; break;
                case FILE_ACTION_RENAMED_NEW_NAME: kind = FileChangeKind::RenamedNew; break;
                default:                           keep = false;                      break;
            }
            if (keep && !name.empty()) {
                fs::path full = folder / name;
                const bool exists_now = (kind == FileChangeKind::Added
                                      || kind == FileChangeKind::Modified
                                      || kind == FileChangeKind::RenamedNew);
                if (exists_now && path_has_short_component(full))
                    full = expand_short_name(full);
                changes.push_back({ kind, std::move(full) });
            }

            if (fni->NextEntryOffset == 0)
                return true;
            if (fni->NextEntryOffset < header + fni->FileNameLength)
                return false;
            if (fni->NextEntryOffset > remaining)
                return false;
            cursor += fni->NextEntryOffset;
        }
        return false;
    }

    // Open the directory and spin up the worker. Caller holds lifecycle_mtx_.
    bool Start(const fs::path& folder, bool recursive)
    {
        if (!stop_event_)
            return false;

        UniqueWinHandle dir(::CreateFileW(
            folder.c_str(),
            FILE_LIST_DIRECTORY,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            nullptr,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED,
            nullptr));
        if (!dir)
            return false;

        std::promise<bool> ready;
        auto started = ready.get_future();

        ::ResetEvent(stop_event_.get());
        stopping_.store(false, std::memory_order_release);
        running_.store(true, std::memory_order_release);
        HANDLE raw_dir = dir.release();
        try {
            // The worker takes ownership of `dir` (closes it on exit).
            thread_ = std::thread(&Impl::Run, this, raw_dir, folder, recursive, std::move(ready));
        } catch (...) {
            running_.store(false, std::memory_order_release);
            ::CloseHandle(raw_dir);
            return false;
        }

        const bool ok = started.get();
        if (!ok) {
            if (stop_event_)
                ::SetEvent(stop_event_.get());
            if (thread_.joinable())
                thread_.join();
            running_.store(false, std::memory_order_release);
            if (stop_event_)
                ::ResetEvent(stop_event_.get());
            return false;
        }
        return true;
    }

    void StopLocked()
    {
        stopping_.store(true, std::memory_order_release);
        if (stop_event_)
            ::SetEvent(stop_event_.get());
        if (thread_.joinable())
            thread_.join();
        running_.store(false, std::memory_order_release);
        if (stop_event_)
            ::ResetEvent(stop_event_.get());
        stopping_.store(false, std::memory_order_release);
    }

    bool interruptible_backoff(int streak)
    {
        const DWORD wait_ms = streak > 8 ? 20u : 5u;
        if (!stop_event_)
            return stopping_.load(std::memory_order_acquire);
        const DWORD wr = ::WaitForSingleObject(stop_event_.get(), wait_ms);
        return wr == WAIT_OBJECT_0 || stopping_.load(std::memory_order_acquire);
    }

    // Worker thread. Owns `dir`.
    void Run(HANDLE raw_dir, fs::path folder, bool recursive, std::promise<bool> ready)
    {
        UniqueWinHandle dir(raw_dir);
        UniqueWinHandle io_event;
        bool signaled = false;
        auto signal_ready = [&](bool ok) {
            if (signaled)
                return;
            signaled = true;
            try {
                ready.set_value(ok);
            } catch (...) {
            }
        };

        try {
            // 64 KB is the documented max that works across local + network volumes.
            // operator new gives storage aligned for any scalar, so the DWORD-aligned
            // FILE_NOTIFY_INFORMATION reinterpretation below is safe.
            std::vector<BYTE> buffer(64 * 1024);

            io_event.reset(::CreateEventW(nullptr, TRUE, FALSE, nullptr)); // manual reset
            if (!io_event) {
                running_.store(false, std::memory_order_release);
                signal_ready(false);
                return;
            }

            const DWORD filter = FILE_NOTIFY_CHANGE_FILE_NAME
                               | FILE_NOTIFY_CHANGE_DIR_NAME
                               | FILE_NOTIFY_CHANGE_LAST_WRITE
                               | FILE_NOTIFY_CHANGE_SIZE;

            int overflow_streak = 0;
            bool unexpected_exit = false;

            for (;;) {
                if (stopping_.load(std::memory_order_acquire))
                    break;

                OVERLAPPED ov{};
                ov.hEvent = io_event.get();
                ::ResetEvent(io_event.get());

                const BOOL submitted = ::ReadDirectoryChangesW(
                    dir.get(), buffer.data(), static_cast<DWORD>(buffer.size()),
                    recursive ? TRUE : FALSE, filter, nullptr, &ov, nullptr);

                bool accepted = submitted == TRUE;
                if (!submitted) {
                    const DWORD err = ::GetLastError();
                    if (err == ERROR_IO_PENDING) {
                        accepted = true;
                    } else if (err == ERROR_NOTIFY_ENUM_DIR) {
                        if (signaled)
                            EmitOverflow();
                        ++overflow_streak;
                        if (overflow_streak > 32) {
                            if (!signaled) {
                                running_.store(false, std::memory_order_release);
                                signal_ready(false);
                                return;
                            }
                            unexpected_exit = true;
                            break;
                        }
                        if (interruptible_backoff(overflow_streak))
                            break;
                        continue;
                    } else {
                        if (!signaled) {
                            running_.store(false, std::memory_order_release);
                            signal_ready(false);
                            return;
                        }
                        unexpected_exit = true;
                        break;
                    }
                }

                if (!accepted)
                    continue;

                overflow_streak = 0;
                signal_ready(true);

                HANDLE waits[2] = { stop_event_.get(), io_event.get() };
                const DWORD wr = ::WaitForMultipleObjects(2, waits, FALSE, INFINITE);
                if (wr == WAIT_OBJECT_0) {
                    CancelAndDrain(dir.get(), ov);
                    break;
                }
                if (wr != WAIT_OBJECT_0 + 1) {
                    CancelAndDrain(dir.get(), ov);
                    unexpected_exit = true;
                    break;
                }

                DWORD transferred = 0;
                if (!::GetOverlappedResult(dir.get(), &ov, &transferred, FALSE)) {
                    const DWORD error = ::GetLastError();
                    if (error == ERROR_NOTIFY_ENUM_DIR) {
                        EmitOverflow();
                        continue;
                    }
                    if (error == ERROR_OPERATION_ABORTED
                        && stopping_.load(std::memory_order_acquire))
                        break;
                    unexpected_exit = true;
                    break;
                }

                if (transferred == 0) {
                    EmitOverflow();
                    continue;
                }

                std::vector<FileChange> changes;
                if (!ParseChanges(buffer.data(), transferred, folder, changes)) {
                    EmitOverflow();
                    continue;
                }

                if (!changes.empty() && running_.load(std::memory_order_acquire))
                    Emit(std::move(changes));
            }

            running_.store(false, std::memory_order_release);
            if (unexpected_exit && !stopping_.load(std::memory_order_acquire))
                EmitWatchLost(folder);
        } catch (...) {
            running_.store(false, std::memory_order_release);
            if (!signaled)
                signal_ready(false);
            else if (!stopping_.load(std::memory_order_acquire))
                EmitWatchLost(folder);
        }
    }

    ChangeCallback     cb_;
    UniqueWinHandle    stop_event_;
    std::thread        thread_;
    std::atomic_bool   running_{false};
    std::atomic_bool   stopping_{false};

    std::mutex         lifecycle_mtx_;
    mutable std::mutex state_mtx_;
    fs::path           folder_;
    bool               recursive_ = false;
};

FileWatcher::FileWatcher(ChangeCallback on_change)
    : impl_(std::make_unique<Impl>(std::move(on_change)))
{
}

FileWatcher::~FileWatcher() = default;

bool FileWatcher::Watch(const fs::path& folder, bool recursive)
{
    std::lock_guard<std::mutex> life(impl_->lifecycle_mtx_);

    const fs::path abs = make_absolute_folder(folder);
    {
        std::lock_guard<std::mutex> lk(impl_->state_mtx_);
        if (impl_->running_.load(std::memory_order_acquire)
            && impl_->folder_ == abs
            && impl_->recursive_ == recursive)
            return true; // already watching exactly this — cheap no-op
    }

    impl_->StopLocked();

    std::error_code ec;
    if (!fs::is_directory(abs, ec) || ec)
        return false;

    if (!impl_->Start(abs, recursive))
        return false;

    std::lock_guard<std::mutex> lk(impl_->state_mtx_);
    impl_->folder_    = abs;
    impl_->recursive_ = recursive;
    return true;
}

void FileWatcher::Stop()
{
    std::lock_guard<std::mutex> life(impl_->lifecycle_mtx_);
    impl_->StopLocked();
    std::lock_guard<std::mutex> lk(impl_->state_mtx_);
    impl_->folder_.clear();
}

bool FileWatcher::IsWatching() const noexcept
{
    return impl_->running_.load(std::memory_order_acquire);
}

fs::path FileWatcher::WatchedFolder() const
{
    std::lock_guard<std::mutex> lk(impl_->state_mtx_);
    return impl_->folder_;
}

} // namespace media
