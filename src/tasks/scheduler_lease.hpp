// Copyright PolyMech / pm-image. Internal use only.
//
// Cross-process command lease backed by an OS file lock.
#pragma once

#include "tasks/scheduler_platform.hpp"

#include <filesystem>
#include <string>
#include <string_view>

namespace pm::tasks {

std::filesystem::path command_lease_path(const std::filesystem::path& config_dir,
                                         std::string_view command_id);

class CommandLease {
public:
    CommandLease() = default;
    CommandLease(const CommandLease&) = delete;
    CommandLease& operator=(const CommandLease&) = delete;
    CommandLease(CommandLease&& other) noexcept;
    CommandLease& operator=(CommandLease&& other) noexcept;
    ~CommandLease();

    bool try_acquire(const std::filesystem::path& config_dir, std::string_view command_id);
    void release();
    bool held() const { return lock_.held; }
    const std::filesystem::path& path() const { return lock_.path; }

private:
    PlatformLock lock_{};
};

} // namespace pm::tasks
