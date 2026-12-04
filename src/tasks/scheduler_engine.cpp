// Copyright PolyMech / pm-image. Internal use only.

#include "tasks/scheduler_engine.hpp"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdio>
#include <ctime>
#include <functional>
#include <iomanip>
#include <sstream>
#include <utility>
#include "string/string_utils.hpp"

namespace pm::tasks {
namespace {


std::string json_string(const nlohmann::json& obj, const char* key)
{
    if (!obj.is_object() || !obj.contains(key) || !obj[key].is_string())
        return {};
    return obj[key].get<std::string>();
}

std::uint64_t fnv1a64(std::string_view text)
{
    std::uint64_t hash = 14695981039346656037ull;
    for (unsigned char c : text) {
        hash ^= c;
        hash *= 1099511628211ull;
    }
    return hash;
}

std::string hex64(std::uint64_t value)
{
    char buf[17];
    std::snprintf(buf, sizeof(buf), "%016llx", static_cast<unsigned long long>(value));
    return buf;
}

void walk_command_items(const nlohmann::json& items,
                        const std::function<void(const nlohmann::json&)>& fn)
{
    if (!items.is_array())
        return;
    for (const auto& item : items) {
        if (!item.is_object())
            continue;
        fn(item);
        walk_command_items(item.value("items", nlohmann::json::array()), fn);
    }
}

} // namespace

const char* schedule_kind_id(ScheduleKind kind)
{
    switch (kind) {
    case ScheduleKind::Once: return "once";
    case ScheduleKind::Interval: return "interval";
    case ScheduleKind::Daily: return "daily";
    case ScheduleKind::Weekly: return "weekly";
    case ScheduleKind::Monthly: return "monthly";
    case ScheduleKind::Cron: return "cron";
    }
    return "interval";
}

bool parse_schedule_kind(std::string_view text, ScheduleKind& out)
{
    const std::string key = media::strutil::lower_ascii(std::string(text));
    if (key == "once") { out = ScheduleKind::Once; return true; }
    if (key == "interval") { out = ScheduleKind::Interval; return true; }
    if (key == "daily") { out = ScheduleKind::Daily; return true; }
    if (key == "weekly") { out = ScheduleKind::Weekly; return true; }
    if (key == "monthly") { out = ScheduleKind::Monthly; return true; }
    if (key == "cron") { out = ScheduleKind::Cron; return true; }
    return false;
}

const char* target_kind_id(TargetKind kind)
{
    return kind == TargetKind::Pipeline ? "pipeline" : "command";
}

nlohmann::json occurrence_to_json(const TriggerOccurrence& occ)
{
    return {
        {"occurrenceId", occ.occurrence_id},
        {"triggerId", occ.trigger_id},
        {"triggerKind", occ.trigger_kind},
        {"scheduleId", occ.schedule_id},
        {"plannedAt", occ.planned_at_ms},
        {"plannedAtIso", format_iso8601_ms(occ.planned_at_ms)},
        {"correlationId", occ.correlation_id},
        {"causationId", occ.causation_id},
        {"target", {
            {"kind", target_kind_id(occ.target.kind)},
            {"id", occ.target.id},
        }},
        {"definitionHash", occ.definition_hash},
        {"attempt", occ.attempt},
        {"hopCount", occ.hop_count},
    };
}

nlohmann::json definition_to_json(const ScheduleDefinition& def)
{
    return {
        {"scheduleId", def.schedule_id},
        {"triggerId", def.trigger_id},
        {"enabled", def.enabled},
        {"kind", schedule_kind_id(def.kind)},
        {"intervalSeconds", def.interval_seconds},
        {"onceAt", def.once_at_ms},
        {"hour", def.hour},
        {"minute", def.minute},
        {"second", def.second},
        {"weekdays", def.weekdays},
        {"dayOfMonth", def.day_of_month},
        {"overlapPolicy", def.overlap_policy},
        {"timezone", def.timezone},
        {"target", {
            {"kind", target_kind_id(def.target.kind)},
            {"id", def.target.id},
        }},
        {"definitionHash", def.definition_hash},
    };
}

nlohmann::json state_to_json(const SchedulerState& state)
{
    nlohmann::json rows = nlohmann::json::object();
    for (const auto& [id, row] : state.schedules) {
        rows[id] = {
            {"scheduleId", row.schedule_id},
            {"lastPlannedAt", row.last_planned_at},
            {"lastEmittedAt", row.last_emitted_at},
            {"nextRunAt", row.next_run_at},
            {"runCount", row.run_count},
            {"lastOccurrenceId", row.last_occurrence_id},
        };
    }
    return {
        {"version", state.version},
        {"generation", state.generation},
        {"paused", state.paused},
        {"schedules", rows},
    };
}

bool state_from_json(const nlohmann::json& json, SchedulerState& out, std::string& err)
{
    if (!json.is_object()) {
        err = "scheduler state is not an object";
        return false;
    }
    SchedulerState state;
    state.version = json.value("version", 1);
    state.generation = json.value("generation", 0);
    state.paused = json.value("paused", false);
    const auto schedules = json.value("schedules", nlohmann::json::object());
    if (schedules.is_object()) {
        for (auto it = schedules.begin(); it != schedules.end(); ++it) {
            if (!it.value().is_object())
                continue;
            ScheduleRuntimeRow row;
            row.schedule_id = it.value().value("scheduleId", it.key());
            row.last_planned_at = it.value().value("lastPlannedAt", std::int64_t{0});
            row.last_emitted_at = it.value().value("lastEmittedAt", std::int64_t{0});
            row.next_run_at = it.value().value("nextRunAt", std::int64_t{0});
            row.run_count = it.value().value("runCount", 0);
            row.last_occurrence_id = it.value().value("lastOccurrenceId", std::string{});
            state.schedules.emplace(it.key(), std::move(row));
        }
    }
    out = std::move(state);
    return true;
}

bool parse_clock_hms(std::string_view text, int& hour, int& minute, int& second)
{
    hour = 0;
    minute = 0;
    second = 0;
    if (text.empty())
        return false;
    int h = 0, m = 0, s = 0;
    const int n = std::sscanf(std::string(text).c_str(), "%d:%d:%d", &h, &m, &s);
    if (n < 2)
        return false;
    if (n == 2)
        s = 0;
    if (h < 0 || h > 23 || m < 0 || m > 59 || s < 0 || s > 59)
        return false;
    hour = h;
    minute = m;
    second = s;
    return true;
}

std::tm unix_ms_to_utc(std::int64_t ms)
{
    const std::time_t sec = static_cast<std::time_t>(ms / 1000);
    std::tm tm{};
#if defined(_WIN32)
    gmtime_s(&tm, &sec);
#else
    gmtime_r(&sec, &tm);
#endif
    return tm;
}

std::int64_t utc_tm_to_ms(std::tm tm)
{
#if defined(_WIN32)
    const time_t sec = _mkgmtime(&tm);
#else
    const time_t sec = timegm(&tm);
#endif
    if (sec < 0)
        return 0;
    return static_cast<std::int64_t>(sec) * 1000;
}

int iso_weekday_from_utc_ms(std::int64_t ms)
{
    const std::tm tm = unix_ms_to_utc(ms);
    return tm.tm_wday == 0 ? 7 : tm.tm_wday;
}

bool weekday_allowed(const std::vector<int>& weekdays, int iso_day)
{
    if (weekdays.empty())
        return true;
    for (int day : weekdays) {
        if (day == iso_day)
            return true;
    }
    return false;
}

std::int64_t next_wall_clock_utc(std::int64_t now_ms,
                                 int hour,
                                 int minute,
                                 int second,
                                 const std::vector<int>& weekdays,
                                 std::int64_t last_planned_at)
{
    std::tm tm = unix_ms_to_utc(now_ms);
    tm.tm_hour = hour;
    tm.tm_min = minute;
    tm.tm_sec = second;
    std::int64_t candidate = utc_tm_to_ms(tm);
    if (candidate < now_ms)
        candidate += 86400000;
    for (int i = 0; i < 14; ++i) {
        const bool after_last = last_planned_at <= 0 || candidate > last_planned_at;
        if (after_last && weekday_allowed(weekdays, iso_weekday_from_utc_ms(candidate)))
            return candidate;
        candidate += 86400000;
    }
    return 0;
}

bool is_leap_year(int year)
{
    return (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
}

int last_day_of_month(int year, int month)
{
    static const int days[] = {0, 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    if (month < 1 || month > 12)
        return 0;
    if (month == 2 && is_leap_year(year))
        return 29;
    return days[month];
}

std::int64_t next_monthly_utc(std::int64_t now_ms,
                              int day_of_month,
                              int hour,
                              int minute,
                              int second,
                              std::int64_t last_planned_at)
{
    if (day_of_month < 1 || day_of_month > 31)
        return 0;
    const std::tm now = unix_ms_to_utc(now_ms);
    int year = now.tm_year + 1900;
    int month = now.tm_mon + 1;
    auto make = [&](int y, int m) {
        std::tm tm{};
        tm.tm_year = y - 1900;
        tm.tm_mon = m - 1;
        tm.tm_mday = std::min(day_of_month, last_day_of_month(y, m));
        tm.tm_hour = hour;
        tm.tm_min = minute;
        tm.tm_sec = second;
        return utc_tm_to_ms(tm);
    };
    std::int64_t candidate = make(year, month);
    if (candidate < now_ms || (last_planned_at > 0 && candidate <= last_planned_at)) {
        ++month;
        if (month > 12) {
            month = 1;
            ++year;
        }
        candidate = make(year, month);
    }
    return candidate;
}

bool parse_iso8601_ms(std::string_view text, std::int64_t& out_ms)
{
    if (text.empty())
        return false;
    std::string s(text);
    if (!s.empty() && (s.back() == 'Z' || s.back() == 'z'))
        s.pop_back();
    int ms = 0;
    const auto dot = s.find('.');
    if (dot != std::string::npos) {
        std::string frac = s.substr(dot + 1);
        s = s.substr(0, dot);
        while (frac.size() < 3)
            frac.push_back('0');
        frac = frac.substr(0, 3);
        try {
            ms = std::stoi(frac);
        } catch (...) {
            return false;
        }
    }
    std::tm tm{};
    std::istringstream in(s);
    in >> std::get_time(&tm, "%Y-%m-%dT%H:%M:%S");
    if (in.fail())
        return false;
#if defined(_WIN32)
    const time_t sec = _mkgmtime(&tm);
#else
    const time_t sec = timegm(&tm);
#endif
    if (sec < 0)
        return false;
    out_ms = static_cast<std::int64_t>(sec) * 1000 + ms;
    return true;
}

std::string format_iso8601_ms(std::int64_t ms)
{
    const std::time_t sec = static_cast<std::time_t>(ms / 1000);
    const int frac = static_cast<int>(ms % 1000);
    std::tm tm{};
#if defined(_WIN32)
    gmtime_s(&tm, &sec);
#else
    gmtime_r(&sec, &tm);
#endif
    std::ostringstream out;
    out << std::put_time(&tm, "%Y-%m-%dT%H:%M:%S");
    if (frac != 0)
        out << '.' << std::setw(3) << std::setfill('0') << frac;
    out << 'Z';
    return out.str();
}

std::string make_occurrence_id(std::string_view ns,
                               std::string_view schedule_id,
                               std::int64_t planned_at_ms)
{
    return std::string(ns) + ":" + std::string(schedule_id) + ":" + std::to_string(planned_at_ms);
}

std::string definition_hash_of(const ScheduleDefinition& def)
{
    std::ostringstream src;
    src << def.schedule_id << '|' << schedule_kind_id(def.kind) << '|'
        << def.interval_seconds << '|' << def.once_at_ms << '|'
        << def.hour << ':' << def.minute << ':' << def.second << '|'
        << def.day_of_month << '|';
    for (int day : def.weekdays)
        src << day << ',';
    src << '|' << target_kind_id(def.target.kind) << '|' << def.target.id;
    return hex64(fnv1a64(src.str()));
}

std::int64_t SystemClock::now_ms() const
{
    return std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

SchedulerEngine::SchedulerEngine(Clock& clock,
                                 ScheduleStateStore& store,
                                 OccurrenceSink& sink,
                                 SchedulerEngineOptions options)
    : clock_(clock)
    , store_(store)
    , sink_(sink)
    , options_(std::move(options))
{
}

void SchedulerEngine::set_definitions(std::vector<ScheduleDefinition> definitions)
{
    std::lock_guard<std::mutex> lock(mu_);
    for (auto& def : definitions) {
        if (def.trigger_id.empty())
            def.trigger_id = def.schedule_id;
        if (def.definition_hash.empty())
            def.definition_hash = definition_hash_of(def);
    }
    definitions_ = std::move(definitions);
}

std::int64_t SchedulerEngine::next_planned_at(const ScheduleDefinition& def,
                                              const ScheduleRuntimeRow& row,
                                              std::int64_t now_ms) const
{
    switch (def.kind) {
    case ScheduleKind::Once:
        if (row.run_count > 0 || def.once_at_ms <= 0)
            return 0;
        return def.once_at_ms;
    case ScheduleKind::Interval: {
        if (def.interval_seconds < 1)
            return 0;
        const std::int64_t step = static_cast<std::int64_t>(def.interval_seconds) * 1000;
        if (row.last_planned_at <= 0)
            return now_ms;
        const std::int64_t candidate = row.last_planned_at + step;
        if (candidate > now_ms)
            return candidate;
        // Collapse missed slots to the latest due instant. One emit per wake;
        // the following next_run_at is then last + step (in the future).
        const std::int64_t n = (now_ms - row.last_planned_at) / step;
        return row.last_planned_at + n * step;
    }
    case ScheduleKind::Daily:
        return next_wall_clock_utc(now_ms, def.hour, def.minute, def.second, {}, row.last_planned_at);
    case ScheduleKind::Weekly:
        if (def.weekdays.empty())
            return 0;
        return next_wall_clock_utc(now_ms, def.hour, def.minute, def.second, def.weekdays, row.last_planned_at);
    case ScheduleKind::Monthly:
        return next_monthly_utc(now_ms, def.day_of_month, def.hour, def.minute, def.second, row.last_planned_at);
    default:
        return 0;
    }
}

TriggerOccurrence SchedulerEngine::make_occurrence(const ScheduleDefinition& def,
                                                   std::int64_t planned_at_ms) const
{
    TriggerOccurrence occ;
    occ.schedule_id = def.schedule_id;
    occ.trigger_id = def.trigger_id.empty() ? def.schedule_id : def.trigger_id;
    occ.trigger_kind = "schedule";
    occ.planned_at_ms = planned_at_ms;
    occ.occurrence_id = make_occurrence_id(options_.ns, def.schedule_id, planned_at_ms);
    occ.correlation_id = occ.occurrence_id;
    occ.target = def.target;
    occ.definition_hash = def.definition_hash.empty() ? definition_hash_of(def) : def.definition_hash;
    occ.attempt = 1;
    occ.hop_count = 0;
    return occ;
}

std::vector<TriggerOccurrence> SchedulerEngine::preview_next(std::int64_t after_ms, int count) const
{
    std::lock_guard<std::mutex> lock(mu_);
    SchedulerState state = const_cast<ScheduleStateStore&>(store_).load();
    std::vector<TriggerOccurrence> out;
    if (count < 1)
        return out;
    for (int i = 0; i < count; ++i) {
        const TriggerOccurrence* best = nullptr;
        TriggerOccurrence candidate;
        std::int64_t best_at = 0;
        for (const auto& def : definitions_) {
            if (!def.enabled)
                continue;
            auto it = state.schedules.find(def.schedule_id);
            ScheduleRuntimeRow row;
            if (it != state.schedules.end())
                row = it->second;
            std::int64_t planned = next_planned_at(def, row, after_ms);
            if (planned <= 0)
                continue;
            if (planned < after_ms) {
                if (def.kind != ScheduleKind::Interval || def.interval_seconds < 1)
                    continue;
                planned += static_cast<std::int64_t>(def.interval_seconds) * 1000;
                if (planned < after_ms)
                    continue;
            }
            if (best && planned >= best_at)
                continue;
            candidate = make_occurrence(def, planned);
            best = &candidate;
            best_at = planned;
        }
        if (!best)
            break;
        out.push_back(*best);
        ScheduleRuntimeRow& row = state.schedules[best->schedule_id];
        row.schedule_id = best->schedule_id;
        row.last_planned_at = best->planned_at_ms;
        row.next_run_at = best->planned_at_ms;
        row.run_count += 1;
        row.last_occurrence_id = best->occurrence_id;
    }
    return out;
}

int SchedulerEngine::tick(std::int64_t now_ms)
{
    std::lock_guard<std::mutex> lock(mu_);
    if (now_ms <= 0)
        now_ms = clock_.now_ms();
    if (options_.leadership != Leadership::Leader)
        return 0;

    SchedulerState state = store_.load();
    if (state.paused)
        return 0;
    int emitted = 0;
    for (const auto& def : definitions_) {
        if (!def.enabled)
            continue;
        ScheduleRuntimeRow& row = state.schedules[def.schedule_id];
        if (row.schedule_id.empty())
            row.schedule_id = def.schedule_id;
        const std::int64_t planned = next_planned_at(def, row, now_ms);
        if (planned <= 0 || planned > now_ms)
            continue;
        const TriggerOccurrence occ = make_occurrence(def, planned);
        if (!row.last_occurrence_id.empty() && row.last_occurrence_id == occ.occurrence_id)
            continue;
        sink_.emit(occ);
        row.last_planned_at = planned;
        row.last_emitted_at = now_ms;
        row.last_occurrence_id = occ.occurrence_id;
        row.run_count += 1;
        row.next_run_at = next_planned_at(def, row, now_ms);
        ++emitted;
    }
    if (emitted > 0) {
        state.paused = store_.load().paused;
        ++state.generation;
        store_.save(state);
    }
    return emitted;
}

int SchedulerEngine::run_now(std::string_view schedule_id, std::int64_t now_ms)
{
    std::lock_guard<std::mutex> lock(mu_);
    if (now_ms <= 0)
        now_ms = clock_.now_ms();
    if (options_.leadership != Leadership::Leader)
        return 0;

    const ScheduleDefinition* def = nullptr;
    for (const auto& item : definitions_) {
        if (item.schedule_id == schedule_id) {
            def = &item;
            break;
        }
    }
    if (!def || !def->enabled)
        return 0;

    SchedulerState state = store_.load();
    ScheduleRuntimeRow& row = state.schedules[def->schedule_id];
    if (row.schedule_id.empty())
        row.schedule_id = def->schedule_id;
    const TriggerOccurrence occ = make_occurrence(*def, now_ms);
    sink_.emit(occ);
    row.last_planned_at = now_ms;
    row.last_emitted_at = now_ms;
    row.last_occurrence_id = occ.occurrence_id;
    row.run_count += 1;
    row.next_run_at = next_planned_at(*def, row, now_ms);
    state.paused = store_.load().paused;
    ++state.generation;
    store_.save(state);
    return 1;
}

SchedulerState SchedulerEngine::snapshot() const
{
    std::lock_guard<std::mutex> lock(mu_);
    return const_cast<ScheduleStateStore&>(store_).load();
}

CompileResult compile_schedules_from_command_document(const nlohmann::json& doc)
{
    CompileResult result;
    if (!doc.is_object()) {
        result.error = "command document is not an object";
        return result;
    }
    const auto groups = doc.value("ribbon", nlohmann::json::object()).value("groups", nlohmann::json::array());
    if (!groups.is_array()) {
        result.error = "commands.json: ribbon.groups is missing";
        return result;
    }

    walk_command_items([&]() {
        nlohmann::json items = nlohmann::json::array();
        for (const auto& group : groups) {
            if (!group.is_object())
                continue;
            const auto group_items = group.value("items", nlohmann::json::array());
            if (group_items.is_array()) {
                for (const auto& item : group_items)
                    items.push_back(item);
            }
        }
        return items;
    }(), [&](const nlohmann::json& item) {
        if (item.value("enabled", true) == false)
            return;
        const std::string command_id = json_string(item, "id");
        if (command_id.empty())
            return;
        const auto triggers = item.value("triggers", nlohmann::json::object());
        if (!triggers.is_object())
            return;
        const auto schedules = triggers.value("schedules", nlohmann::json::array());
        if (!schedules.is_array())
            return;
        for (const auto& spec : schedules) {
            if (!spec.is_object())
                continue;
            ScheduleDefinition def;
            def.schedule_id = json_string(spec, "id");
            if (def.schedule_id.empty()) {
                result.warnings.push_back(command_id + ": schedule missing id");
                continue;
            }
            def.enabled = spec.value("enabled", true);
            def.trigger_id = def.schedule_id;
            def.timezone = spec.value("timezone", std::string{"utc"});
            def.target.kind = TargetKind::Command;
            def.target.id = command_id;
            ScheduleKind kind = ScheduleKind::Interval;
            if (!parse_schedule_kind(json_string(spec, "kind"), kind)) {
                result.warnings.push_back(def.schedule_id + ": unsupported schedule kind");
                continue;
            }
            def.kind = kind;
            if (kind == ScheduleKind::Interval) {
                def.interval_seconds = spec.value("intervalSeconds", 0);
                if (def.interval_seconds < 1) {
                    result.warnings.push_back(def.schedule_id + ": intervalSeconds must be >= 1");
                    continue;
                }
            } else if (kind == ScheduleKind::Once) {
                std::string at = json_string(spec, "at");
                if (at.empty())
                    at = json_string(spec, "time");
                if (!parse_iso8601_ms(at, def.once_at_ms)) {
                    result.warnings.push_back(def.schedule_id + ": once schedule needs an ISO-8601 at/time");
                    continue;
                }
            } else if (kind == ScheduleKind::Daily || kind == ScheduleKind::Weekly || kind == ScheduleKind::Monthly) {
                if (!parse_clock_hms(json_string(spec, "time"), def.hour, def.minute, def.second)) {
                    result.warnings.push_back(def.schedule_id + ": daily/weekly/monthly schedule needs time HH:MM");
                    continue;
                }
                if (kind == ScheduleKind::Weekly) {
                    const auto days = spec.value("weekdays", nlohmann::json::array());
                    if (!days.is_array() || days.empty()) {
                        result.warnings.push_back(def.schedule_id + ": weekly schedule needs weekdays");
                        continue;
                    }
                    for (const auto& day : days) {
                        if (!day.is_number_integer())
                            continue;
                        const int iso = day.get<int>();
                        if (iso < 1 || iso > 7)
                            continue;
                        def.weekdays.push_back(iso);
                    }
                    if (def.weekdays.empty()) {
                        result.warnings.push_back(def.schedule_id + ": weekly schedule weekdays are invalid");
                        continue;
                    }
                } else if (kind == ScheduleKind::Monthly) {
                    def.day_of_month = spec.value("day", spec.value("dayOfMonth", 0));
                    if (def.day_of_month < 1 || def.day_of_month > 31) {
                        result.warnings.push_back(def.schedule_id + ": monthly schedule needs day 1-31");
                        continue;
                    }
                }
            } else {
                result.warnings.push_back(def.schedule_id + ": unsupported schedule kind (cron is not compiled yet)");
                continue;
            }
            def.overlap_policy = spec.value("overlapPolicy", std::string{"skip"});
            if (def.overlap_policy.empty())
                def.overlap_policy = "skip";
            def.definition_hash = definition_hash_of(def);
            result.definitions.push_back(std::move(def));
        }
    });
    return result;
}

CompileResult compile_schedules_from_command_json(const std::string& raw)
{
    CompileResult result;
    if (raw.empty()) {
        result.error = "commands.json is empty or missing";
        return result;
    }
    try {
        return compile_schedules_from_command_document(nlohmann::json::parse(raw));
    } catch (const std::exception& e) {
        result.error = std::string("commands.json parse failed: ") + e.what();
        return result;
    }
}

} // namespace pm::tasks
