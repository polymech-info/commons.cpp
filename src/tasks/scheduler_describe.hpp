// Copyright PolyMech / pm-image. Internal use only.
//
// Human-readable command summaries for scheduler CLI/IPC status.
#pragma once

#include "tasks/scheduler_types.hpp"

#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

namespace pm::tasks {

nlohmann::json find_command_item(const nlohmann::json& doc, std::string_view command_id);
nlohmann::json command_item_summary(const nlohmann::json& item);
nlohmann::json definition_status_json(const ScheduleDefinition& def, const nlohmann::json& doc);
nlohmann::json occurrence_status_json(const TriggerOccurrence& occ, const nlohmann::json& doc);
nlohmann::json dispatch_status_json(const nlohmann::json& dispatch, const nlohmann::json& doc);
nlohmann::json scheduler_state_status_json(const SchedulerState& state,
                                           const std::vector<ScheduleDefinition>& definitions,
                                           const nlohmann::json& doc);

} // namespace pm::tasks
