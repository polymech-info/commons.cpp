// Copyright PolyMech / pm-image. Internal use only.

#include "tasks/scheduler_claim.hpp"
#include "fs/path_sanitizer.hpp"

#include "tasks/scheduler_paths.hpp"
#include "tasks/scheduler_platform.hpp"

#include <fstream>
#include <system_error>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#endif

namespace pm::tasks {
namespace fs = std::filesystem;

nlohmann::json scheduler_claim_to_json(const SchedulerLeaderClaim& claim)
{
    return {
        {"pid", claim.pid},
        {"kind", claim.kind},
        {"priority", claim.priority},
        {"updatedAt", claim.updated_at_ms},
    };
}

bool scheduler_claim_from_json(const nlohmann::json& json, SchedulerLeaderClaim& out)
{
    if (!json.is_object())
        return false;
    SchedulerLeaderClaim claim;
    claim.pid = json.value("pid", std::int64_t{0});
    claim.kind = json.value("kind", std::string{});
    claim.priority = json.value("priority", 0);
    claim.updated_at_ms = json.value("updatedAt", std::int64_t{0});
    out = std::move(claim);
    return true;
}

bool read_scheduler_claim(const std::filesystem::path& config_dir, SchedulerLeaderClaim& out)
{
    const auto path = scheduler_claim_path(config_dir);
    std::error_code ec;
    if (!fs::exists(path, ec))
        return false;
    try {
        std::ifstream in(path, std::ios::binary);
        if (!in)
            return false;
        nlohmann::json json;
        in >> json;
        return scheduler_claim_from_json(json, out);
    } catch (...) {
        return false;
    }
}

bool write_scheduler_claim(const std::filesystem::path& config_dir, const SchedulerLeaderClaim& claim)
{
    const auto path = scheduler_claim_path(config_dir);
    try {
        if (path.has_parent_path()) {
            std::error_code ec;
            fs::create_directories(path.parent_path(), ec);
        }
        const fs::path tmp = path.native() + media::path::path_from_utf8(".tmp").native();
        {
            std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
            if (!out)
                return false;
            out << scheduler_claim_to_json(claim).dump(2);
            out.flush();
            if (!out)
                return false;
        }
#if defined(_WIN32)
        // Replace the published file in one directory update. copy_file lets a
        // reader observe a truncated claim and treat a live higher-priority
        // holder as absent.
        if (!MoveFileExW(tmp.c_str(), path.c_str(),
                         MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
            std::error_code ec;
            fs::remove(tmp, ec);
            return false;
        }
        return true;
#else
        std::error_code ec;
        fs::rename(tmp, path, ec);
        if (ec) {
            fs::remove(path, ec);
            fs::rename(tmp, path, ec);
            if (ec) {
                fs::remove(tmp, ec);
                return false;
            }
        }
        return true;
#endif
    } catch (...) {
        return false;
    }
}

bool scheduler_claim_is_foreign_live(const SchedulerLeaderClaim& claim,
                                     std::int64_t now_ms,
                                     std::int64_t self_pid)
{
    if (claim.pid <= 0 || claim.priority <= 0)
        return false;
    if (self_pid > 0 && claim.pid == self_pid)
        return false;
    if (!process_id_alive(claim.pid))
        return false;
    if (claim.updated_at_ms <= 0)
        return false;
    const std::int64_t age = now_ms - claim.updated_at_ms;
    return age <= kSchedulerClaimFreshMs;
}

void heartbeat_scheduler_claim(const std::filesystem::path& config_dir,
                               const SchedulerLeaderClaim& self,
                               std::int64_t now_ms)
{
    if (self.priority <= 0 || self.pid <= 0)
        return;
    SchedulerLeaderClaim existing;
    if (read_scheduler_claim(config_dir, existing)
        && scheduler_claim_is_foreign_live(existing, now_ms, self.pid)
        && existing.priority > self.priority)
        return;
    SchedulerLeaderClaim next = self;
    next.updated_at_ms = now_ms;
    write_scheduler_claim(config_dir, next);
}

void clear_own_scheduler_claim(const std::filesystem::path& config_dir, std::int64_t self_pid)
{
    SchedulerLeaderClaim existing;
    if (!read_scheduler_claim(config_dir, existing))
        return;
    if (self_pid <= 0 || existing.pid != self_pid)
        return;
    std::error_code ec;
    fs::remove(scheduler_claim_path(config_dir), ec);
}

bool higher_priority_claim_live(const std::filesystem::path& config_dir,
                                int self_priority,
                                std::int64_t self_pid,
                                std::int64_t now_ms)
{
    SchedulerLeaderClaim existing;
    if (!read_scheduler_claim(config_dir, existing))
        return false;
    return scheduler_claim_is_foreign_live(existing, now_ms, self_pid)
        && existing.priority > self_priority;
}

} // namespace pm::tasks
