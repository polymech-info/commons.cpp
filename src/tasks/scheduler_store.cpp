// Copyright PolyMech / pm-image. Internal use only.

#include "tasks/scheduler_store.hpp"
#include "fs/path_sanitizer.hpp"

#include "tasks/scheduler_paths.hpp"

#include <fstream>
#include <system_error>

namespace pm::tasks {
namespace fs = std::filesystem;

FileScheduleStateStore::FileScheduleStateStore(fs::path path)
    : path_(std::move(path))
{
}

SchedulerState FileScheduleStateStore::load()
{
    last_error_.clear();
    SchedulerState state;
    std::error_code ec;
    if (!fs::exists(path_, ec))
        return state;
    try {
        std::ifstream in(path_, std::ios::binary);
        if (!in) {
            last_error_ = "cannot open " + media::path::path_to_utf8(path_);
            return state;
        }
        nlohmann::json json;
        in >> json;
        if (!state_from_json(json, state, last_error_))
            return {};
        return state;
    } catch (const std::exception& e) {
        last_error_ = e.what();
        return {};
    }
}

void FileScheduleStateStore::save(const SchedulerState& state)
{
    last_error_.clear();
    try {
        if (path_.has_parent_path()) {
            std::error_code ec;
            fs::create_directories(path_.parent_path(), ec);
        }
        const fs::path tmp = path_.native() + media::path::path_from_utf8(".tmp").native();
        {
            std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
            if (!out) {
                last_error_ = "cannot open " + media::path::path_to_utf8(tmp);
                return;
            }
            out << state_to_json(state).dump(2);
        }
        std::error_code ec;
        fs::rename(tmp, path_, ec);
        if (ec) {
            fs::copy_file(tmp, path_, fs::copy_options::overwrite_existing, ec);
            fs::remove(tmp, ec);
            if (ec)
                last_error_ = ec.message();
        }
    } catch (const std::exception& e) {
        last_error_ = e.what();
    }
}

fs::path default_scheduler_state_path(const fs::path& config_dir)
{
    return scheduler_state_path(config_dir);
}

} // namespace pm::tasks
