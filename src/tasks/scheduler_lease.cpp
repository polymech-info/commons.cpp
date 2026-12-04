// Copyright PolyMech / pm-image. Internal use only.

#include "tasks/scheduler_lease.hpp"

#include "tasks/scheduler_paths.hpp"

namespace pm::tasks {

std::filesystem::path command_lease_path(const std::filesystem::path& config_dir,
                                         std::string_view command_id)
{
    return scheduler_command_lease_path(config_dir, command_id);
}

CommandLease::CommandLease(CommandLease&& other) noexcept
    : lock_(other.lock_)
{
    other.lock_ = {};
}

CommandLease& CommandLease::operator=(CommandLease&& other) noexcept
{
    if (this != &other) {
        release();
        lock_ = other.lock_;
        other.lock_ = {};
    }
    return *this;
}

CommandLease::~CommandLease()
{
    release();
}

bool CommandLease::try_acquire(const std::filesystem::path& config_dir, std::string_view command_id)
{
    release();
    return try_exclusive_file_lock(command_lease_path(config_dir, command_id), lock_);
}

void CommandLease::release()
{
    release_exclusive_file_lock(lock_);
}

} // namespace pm::tasks
