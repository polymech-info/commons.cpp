// Copyright PolyMech / pm-image. Internal use only.
//
// Cooperative leadership claim. The OS lock is still the writer authority;
// this file only tells a lower-priority holder to yield.
#pragma once

#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>

#include <nlohmann/json.hpp>

namespace pm::tasks {

inline constexpr int kSchedulerPriorityInspect = 0;
inline constexpr int kSchedulerPriorityBackground = 10;
inline constexpr int kSchedulerPriorityUi = 100;
inline constexpr std::int64_t kSchedulerClaimFreshMs = 2000;

struct SchedulerLeaderClaim {
    std::int64_t pid = 0;
    std::string  kind;
    int          priority = 0;
    std::int64_t updated_at_ms = 0;
};

nlohmann::json scheduler_claim_to_json(const SchedulerLeaderClaim& claim);
bool scheduler_claim_from_json(const nlohmann::json& json, SchedulerLeaderClaim& out);

bool read_scheduler_claim(const std::filesystem::path& config_dir, SchedulerLeaderClaim& out);
bool write_scheduler_claim(const std::filesystem::path& config_dir, const SchedulerLeaderClaim& claim);
void heartbeat_scheduler_claim(const std::filesystem::path& config_dir,
                               const SchedulerLeaderClaim& self,
                               std::int64_t now_ms);
void clear_own_scheduler_claim(const std::filesystem::path& config_dir, std::int64_t self_pid);

bool scheduler_claim_is_foreign_live(const SchedulerLeaderClaim& claim,
                                     std::int64_t now_ms,
                                     std::int64_t self_pid);
bool higher_priority_claim_live(const std::filesystem::path& config_dir,
                                int self_priority,
                                std::int64_t self_pid,
                                std::int64_t now_ms);

} // namespace pm::tasks
