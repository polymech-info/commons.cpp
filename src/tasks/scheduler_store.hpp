// Copyright PolyMech / pm-image. Internal use only.
#pragma once

#include "tasks/scheduler_engine.hpp"

#include <filesystem>
#include <string>

namespace pm::tasks {

class FileScheduleStateStore final : public ScheduleStateStore {
public:
    explicit FileScheduleStateStore(std::filesystem::path path);

    SchedulerState load() override;
    void save(const SchedulerState& state) override;

    const std::filesystem::path& path() const { return path_; }
    const std::string& last_error() const { return last_error_; }

private:
    std::filesystem::path path_;
    std::string last_error_;
};

std::filesystem::path default_scheduler_state_path(const std::filesystem::path& config_dir);

} // namespace pm::tasks
