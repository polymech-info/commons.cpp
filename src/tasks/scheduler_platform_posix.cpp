// Copyright PolyMech / pm-image. Internal use only.

#include "tasks/scheduler_platform.hpp"
#include "fs/path_sanitizer.hpp"
#include "tasks/scheduler_paths.hpp"

#if defined(_WIN32)
#  error "scheduler_platform_posix.cpp is the non-Windows lock"
#endif

#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <fcntl.h>
#include <signal.h>
#include <string>
#include <string_view>
#include <unistd.h>

#if defined(__APPLE__) || defined(__linux__)
#include <sys/file.h>
#endif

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
    std::snprintf(buf, sizeof(buf), "pm-image-scheduler-%016llx",
                  static_cast<unsigned long long>(fnv1a64(config_key(config_dir))));
    return buf;
}

bool try_exclusive_file_lock(const std::filesystem::path& path, PlatformLock& out)
{
    release_exclusive_file_lock(out);
    create_parent_dir(path);
    const int fd = ::open(path.c_str(), O_RDWR | O_CREAT, 0644);
    if (fd < 0)
        return false;
#if defined(LOCK_EX) && defined(LOCK_NB)
    if (::flock(fd, LOCK_EX | LOCK_NB) != 0) {
        ::close(fd);
        return false;
    }
#else
    struct flock fl{};
    fl.l_type = F_WRLCK;
    fl.l_whence = SEEK_SET;
    fl.l_start = 0;
    fl.l_len = 1;
    if (::fcntl(fd, F_SETLK, &fl) != 0) {
        ::close(fd);
        return false;
    }
#endif
    out.native = static_cast<std::uint64_t>(fd + 1);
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
    const int fd = static_cast<int>(lock.native) - 1;
#if defined(LOCK_UN)
    ::flock(fd, LOCK_UN);
#endif
    ::close(fd);
    lock = {};
}

bool try_scheduler_leader_lock(const std::filesystem::path& config_dir, LeaderLock& out)
{
    release_scheduler_leader_lock(out);
    if (!try_exclusive_file_lock(default_scheduler_leader_lock_path(config_dir), out.file))
        return false;
    return true;
}

void release_scheduler_leader_lock(LeaderLock& lock)
{
    release_exclusive_file_lock(lock.file);
    lock.session = {};
}

std::int64_t current_process_id()
{
    return static_cast<std::int64_t>(::getpid());
}

bool process_id_alive(std::int64_t pid)
{
    if (pid <= 0)
        return false;
    if (::kill(static_cast<pid_t>(pid), 0) == 0)
        return true;
    return errno == EPERM;
}

} // namespace pm::tasks
