// Copyright PolyMech / pm-image. Internal use only.
//
// Constructible scheduler core. Hosts inject clock, store, sink, and namespace.
#pragma once

#include "tasks/scheduler_types.hpp"

#include <mutex>
#include <string>
#include <string_view>
#include <vector>

namespace pm::tasks {

class Clock {
public:
    virtual ~Clock() = default;
    virtual std::int64_t now_ms() const = 0;
};

class SystemClock final : public Clock {
public:
    std::int64_t now_ms() const override;
};

class FixedClock final : public Clock {
public:
    explicit FixedClock(std::int64_t now_ms = 0) : now_ms_(now_ms) {}
    void set_now_ms(std::int64_t now_ms) { now_ms_ = now_ms; }
    std::int64_t now_ms() const override { return now_ms_; }

private:
    std::int64_t now_ms_ = 0;
};

class ScheduleStateStore {
public:
    virtual ~ScheduleStateStore() = default;
    virtual SchedulerState load() = 0;
    virtual void save(const SchedulerState& state) = 0;
};

class MemoryScheduleStateStore final : public ScheduleStateStore {
public:
    SchedulerState load() override { return state_; }
    void save(const SchedulerState& state) override { state_ = state; }

private:
    SchedulerState state_;
};

class OccurrenceSink {
public:
    virtual ~OccurrenceSink() = default;
    virtual void emit(const TriggerOccurrence& occurrence) = 0;
};

class CollectingOccurrenceSink final : public OccurrenceSink {
public:
    void emit(const TriggerOccurrence& occurrence) override { items.push_back(occurrence); }
    std::vector<TriggerOccurrence> items;
};

struct SchedulerEngineOptions {
    std::string ns = "default";
    Leadership  leadership = Leadership::Leader;
};

class SchedulerEngine {
public:
    SchedulerEngine(Clock& clock,
                    ScheduleStateStore& store,
                    OccurrenceSink& sink,
                    SchedulerEngineOptions options = {});

    SchedulerEngine(const SchedulerEngine&) = delete;
    SchedulerEngine& operator=(const SchedulerEngine&) = delete;

    void set_definitions(std::vector<ScheduleDefinition> definitions);
    const std::vector<ScheduleDefinition>& definitions() const { return definitions_; }

    std::vector<TriggerOccurrence> preview_next(std::int64_t after_ms, int count) const;
    int tick(std::int64_t now_ms);
    int run_now(std::string_view schedule_id, std::int64_t now_ms);
    SchedulerState snapshot() const;

private:
    std::int64_t next_planned_at(const ScheduleDefinition& def,
                                 const ScheduleRuntimeRow& row,
                                 std::int64_t now_ms) const;
    TriggerOccurrence make_occurrence(const ScheduleDefinition& def, std::int64_t planned_at_ms) const;

    Clock& clock_;
    ScheduleStateStore& store_;
    OccurrenceSink& sink_;
    SchedulerEngineOptions options_;
    std::vector<ScheduleDefinition> definitions_;
    mutable std::mutex mu_;
};

CompileResult compile_schedules_from_command_document(const nlohmann::json& doc);
CompileResult compile_schedules_from_command_json(const std::string& raw);

} // namespace pm::tasks
