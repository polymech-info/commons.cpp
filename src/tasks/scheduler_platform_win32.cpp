// Copyright PolyMech / pm-image. Internal use only.

#include "tasks/scheduler_platform.hpp"
#include "fs/path_sanitizer.hpp"
#include "tasks/scheduler_paths.hpp"

#if !defined(_WIN32)
#  error "scheduler_platform_win32.cpp is the Windows lock"
#endif

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>

#include <cstdint>
#include <cstdio>
#include <string>
#include <string_view>

namespace pm::tasks {
namespace {

std::uint64_t fnv1a64(std::string_view text)
{
    std::uint64_t hash = 14695981039346656037ull;
    for (unsigned char c : text) {
        hash ^= c;
        hash *= 1099511628211ull;
    }
    return hash;
}

std::string config_key(const std::filesystem::path& config_dir)
{
    std::error_code ec;
    auto canon = std::filesystem::weakly_canonical(config_dir, ec);
    if (ec || canon.empty())
        canon = config_dir;
    return media::path::path_to_utf8(canon);
}

std::wstring widen_utf8(const std::string& utf8)
{
    if (utf8.empty())
        return {};
    const int n = ::MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), nullptr, 0);
    if (n <= 0)
        return {};
    std::wstring out(static_cast<std::size_t>(n), L'\0');
    ::MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), out.data(), n);
    return out;
}

bool create_parent_dir(const std::filesystem::path& path)
{
    std::error_code ec;
    if (path.has_parent_path())
        std::filesystem::create_directories(path.parent_path(), ec);
    return true;
}

} // namespace

std::filesystem::path default_scheduler_leader_lock_path(const std::filesystem::path& config_dir)
{
    return scheduler_leader_lock_path(config_dir);
}

std::string scheduler_leader_lock_name(const std::filesystem::path& config_dir)
{
    char buf[80];
    std::snprintf(buf, sizeof(buf), "Local\\pm-image-scheduler-%016llx",
                  static_cast<unsigned long long>(fnv1a64(config_key(config_dir))));
    return buf;
}

bool try_exclusive_file_lock(const std::filesystem::path& path, PlatformLock& out)
{
    release_exclusive_file_lock(out);
    create_parent_dir(path);
    const std::wstring wpath = path.wstring();
    HANDLE handle = ::CreateFileW(
        wpath.c_str(),
        GENERIC_READ | GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr,
        OPEN_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        nullptr);
    if (handle == INVALID_HANDLE_VALUE)
        return false;
    OVERLAPPED ov{};
    if (!::LockFileEx(handle, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &ov)) {
        ::CloseHandle(handle);
        return false;
    }
    out.native = reinterpret_cast<std::uint64_t>(handle);
    out.path = path;
    out.held = true;
    return true;
}

void release_exclusive_file_lock(PlatformLock& lock)
{
    if (!lock.held || lock.native == 0) {
        lock = {};
        return;
    }
    auto* handle = reinterpret_cast<HANDLE>(lock.native);
    OVERLAPPED ov{};
    ::UnlockFileEx(handle, 0, 1, 0, &ov);
    ::CloseHandle(handle);
    lock = {};
}

bool try_scheduler_leader_lock(const std::filesystem::path& config_dir, LeaderLock& out)
{
    release_scheduler_leader_lock(out);
    const std::wstring name = widen_utf8(scheduler_leader_lock_name(config_dir));
    HANDLE mutex = ::CreateMutexW(nullptr, TRUE, name.empty() ? nullptr : name.c_str());
    if (!mutex)
        return false;
    if (::GetLastError() == ERROR_ALREADY_EXISTS) {
        ::CloseHandle(mutex);
        return false;
    }
    out.session.native = reinterpret_cast<std::uint64_t>(mutex);
    out.session.held = true;
    out.session.path = config_dir;
    if (!try_exclusive_file_lock(default_scheduler_leader_lock_path(config_dir), out.file)) {
        release_scheduler_leader_lock(out);
        return false;
    }
    return true;
}

void release_scheduler_leader_lock(LeaderLock& lock)
{
    release_exclusive_file_lock(lock.file);
    if (lock.session.held && lock.session.native != 0) {
        auto* mutex = reinterpret_cast<HANDLE>(lock.session.native);
        ::ReleaseMutex(mutex);
        ::CloseHandle(mutex);
    }
    lock.session = {};
}

std::int64_t current_process_id()
{
    return static_cast<std::int64_t>(::GetCurrentProcessId());
}

bool process_id_alive(std::int64_t pid)
{
    if (pid <= 0)
        return false;
    HANDLE handle = ::OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION,
                                  FALSE, static_cast<DWORD>(pid));
    if (!handle)
        return false;
    DWORD code = STILL_ACTIVE;
    const BOOL ok = ::GetExitCodeProcess(handle, &code);
    ::CloseHandle(handle);
    return ok && code == STILL_ACTIVE;
}

} // namespace pm::tasks
