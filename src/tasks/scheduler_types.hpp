// Copyright PolyMech / pm-image. Internal use only.
//
// Portable scheduler value types. No Windows headers or process-global state.
#pragma once

#include <cstdint>
#include <map>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

namespace pm::tasks {

enum class ScheduleKind {
    Once,
    Interval,
    Daily,
    Weekly,
    Monthly,
    Cron,
};

enum class TargetKind {
    Command,
    Pipeline,
};

enum class Leadership {
    Leader,
    ReadOnly,
};

struct ScheduleTarget {
    TargetKind  kind = TargetKind::Command;
    std::string id;
};

struct ScheduleDefinition {
    std::string    schedule_id;
    std::string    trigger_id;
    bool           enabled = true;
    ScheduleKind   kind = ScheduleKind::Interval;
    int            interval_seconds = 0;
    std::int64_t   once_at_ms = 0;
    int            hour = 0;
    int            minute = 0;
    int            second = 0;
    std::vector<int> weekdays;
    int            day_of_month = 0;
    std::string    timezone = "utc";
    std::string    overlap_policy = "skip";
    ScheduleTarget target;
    std::string    definition_hash;
};

struct TriggerOccurrence {
    std::string    occurrence_id;
    std::string    trigger_id;
    std::string    trigger_kind = "schedule";
    std::string    schedule_id;
    std::int64_t   planned_at_ms = 0;
    std::string    correlation_id;
    std::string    causation_id;
    ScheduleTarget target;
    std::string    definition_hash;
    int            attempt = 1;
    int            hop_count = 0;
};

struct ScheduleRuntimeRow {
    std::string  schedule_id;
    std::int64_t last_planned_at = 0;
    std::int64_t last_emitted_at = 0;
    std::int64_t next_run_at = 0;
    int          run_count = 0;
    std::string  last_occurrence_id;
};

struct SchedulerState {
    int version = 1;
    int generation = 0;
    bool paused = false;
    std::map<std::string, ScheduleRuntimeRow> schedules;
};

struct CompileResult {
    std::vector<ScheduleDefinition> definitions;
    std::vector<std::string>        warnings;
    std::string                     error;
    bool ok() const { return error.empty(); }
};

const char* schedule_kind_id(ScheduleKind kind);
bool parse_schedule_kind(std::string_view text, ScheduleKind& out);
const char* target_kind_id(TargetKind kind);

nlohmann::json occurrence_to_json(const TriggerOccurrence& occ);
nlohmann::json definition_to_json(const ScheduleDefinition& def);
nlohmann::json state_to_json(const SchedulerState& state);
bool state_from_json(const nlohmann::json& json, SchedulerState& out, std::string& err);

bool parse_iso8601_ms(std::string_view text, std::int64_t& out_ms);
bool parse_clock_hms(std::string_view text, int& hour, int& minute, int& second);
std::string format_iso8601_ms(std::int64_t ms);
std::string make_occurrence_id(std::string_view ns,
                               std::string_view schedule_id,
                               std::int64_t planned_at_ms);
std::string definition_hash_of(const ScheduleDefinition& def);

} // namespace pm::tasks
