// Copyright PolyMech / pm-image. Internal use only.
//
// Scheduler files under <config_dir>/run-ipc/scheduler. No settings or branding.
#pragma once

#include <filesystem>
#include <string>
#include <string_view>

namespace pm::tasks {

inline std::filesystem::path scheduler_dir(const std::filesystem::path& config_dir)
{
    return config_dir / "run-ipc" / "scheduler";
}

inline std::string scheduler_id_filename(std::string_view id)
{
    std::string out;
    out.reserve(id.size());
    for (unsigned char c : id) {
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
            || c == '.' || c == '-')
            out.push_back(static_cast<char>(c));
        else
            out.push_back('_');
    }
    if (out.empty())
        out = "command";
    return out;
}

inline std::filesystem::path scheduler_state_path(const std::filesystem::path& config_dir)
{
    return scheduler_dir(config_dir) / "state.json";
}

inline std::filesystem::path scheduler_leader_lock_path(const std::filesystem::path& config_dir)
{
    return scheduler_dir(config_dir) / "leader.lock";
}

inline std::filesystem::path scheduler_claim_path(const std::filesystem::path& config_dir)
{
    return scheduler_dir(config_dir) / "claim.json";
}

inline std::filesystem::path scheduler_command_lease_path(const std::filesystem::path& config_dir,
                                                          std::string_view command_id)
{
    return scheduler_dir(config_dir) / "leases" / (scheduler_id_filename(command_id) + ".lock");
}

} // namespace pm::tasks
