// Copyright PolyMech / pm-image. Internal use only.
//
// Narrow OS lock interface. Public header has no Windows types.
#pragma once

#include <cstdint>
#include <filesystem>
#include <string>

namespace pm::tasks {

struct PlatformLock {
    std::uint64_t         native = 0;
    std::filesystem::path path;
    bool                  held = false;
};

struct LeaderLock {
    PlatformLock file;
    PlatformLock session;
    bool held() const { return file.held || session.held; }
};

bool try_exclusive_file_lock(const std::filesystem::path& path, PlatformLock& out);
void release_exclusive_file_lock(PlatformLock& lock);

bool try_scheduler_leader_lock(const std::filesystem::path& config_dir, LeaderLock& out);
void release_scheduler_leader_lock(LeaderLock& lock);

std::int64_t current_process_id();
bool process_id_alive(std::int64_t pid);

std::string scheduler_leader_lock_name(const std::filesystem::path& config_dir);
std::filesystem::path default_scheduler_leader_lock_path(const std::filesystem::path& config_dir);

} // namespace pm::tasks
