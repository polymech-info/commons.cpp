// Copyright PolyMech / pm-image. Internal use only.

#include "tasks/scheduler_describe.hpp"

#include "commands/command_variables.hpp"

#include <functional>
#include <set>
#include <sstream>
#include <string>

namespace pm::tasks {
namespace {

std::string json_string(const nlohmann::json& obj, const char* key)
{
    if (!obj.is_object() || !obj.contains(key) || !obj[key].is_string())
        return {};
    return obj[key].get<std::string>();
}

std::vector<std::string> json_string_array(const nlohmann::json& obj, const char* key)
{
    std::vector<std::string> out;
    if (!obj.is_object() || !obj.contains(key) || !obj[key].is_array())
        return out;
    for (const auto& item : obj[key]) {
        if (item.is_string())
            out.push_back(item.get<std::string>());
    }
    return out;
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

std::string join_tokens(const std::vector<std::string>& tokens)
{
    std::ostringstream os;
    for (size_t i = 0; i < tokens.size(); ++i) {
        if (i)
            os << ' ';
        os << tokens[i];
    }
    return os.str();
}

std::string flag_name(std::string_view token)
{
    if (token.size() < 3 || token[0] != '-' || token[1] != '-')
        return {};
    const auto eq = token.find('=');
    return std::string(token.substr(2, (eq == std::string_view::npos ? token.size() : eq) - 2));
}

bool is_xblox_runtime_flag(const std::string& name)
{
    static const std::set<std::string> kReserved{
        "src", "commands", "event-mode", "dry-run", "simulate", "md", "md-numbered",
        "md-filter", "mermaid", "mermaid-type", "mermaid-direction", "mermaid-color",
        "expand-parameters", "diagram", "styles", "theme", "diagram-type", "diagram-png",
        "diagram-dst", "show-arrows", "show-links", "show-disabled", "show-variables",
        "show-groups", "humanize-node-names", "show-variable-delimiters",
        "variable-link-style", "variable-input-style", "link-style", "show-parameters",
        "show-parameters-grouped", "show-parameter-values", "no-wait",
        "max-loop-iterations", "loop", "no-loop", "loop-interval-ms", "loop-reset",
        "loop-limit", "quiet", "profile", "arg", "help",
    };
    return kReserved.count(name) > 0;
}

nlohmann::json named_args(const std::vector<std::string>& args, bool context_only)
{
    nlohmann::json out = nlohmann::json::object();
    for (size_t i = 0; i < args.size(); ++i) {
        const std::string name = flag_name(args[i]);
        if (name.empty())
            continue;
        if (context_only && is_xblox_runtime_flag(name))
            continue;
        std::string value = "true";
        const auto eq = args[i].find('=');
        if (eq != std::string::npos)
            value = args[i].substr(eq + 1);
        else if (i + 1 < args.size() && (args[i + 1].empty() || args[i + 1][0] != '-')) {
            value = args[i + 1];
            ++i;
        }
        out[name] = value;
    }
    return out;
}

std::string xblox_script_path(const std::vector<std::string>& args)
{
    for (size_t i = 0; i + 1 < args.size(); ++i) {
        if (args[i] == "--src")
            return args[i + 1];
        if (args[i].rfind("--src=", 0) == 0)
            return args[i].substr(6);
    }
    return {};
}

std::string format_context(const nlohmann::json& context)
{
    if (!context.is_object() || context.empty())
        return {};
    std::ostringstream os;
    bool first = true;
    for (auto it = context.begin(); it != context.end(); ++it) {
        if (!first)
            os << ", ";
        first = false;
        os << it.key() << '=' << (it.value().is_string() ? it.value().get<std::string>() : it.value().dump());
    }
    return os.str();
}

} // namespace

nlohmann::json find_command_item(const nlohmann::json& doc, std::string_view command_id)
{
    nlohmann::json found;
    if (!doc.is_object() || command_id.empty())
        return found;
    const auto groups = doc.value("ribbon", nlohmann::json::object()).value("groups", nlohmann::json::array());
    walk_command_items([&]() {
        nlohmann::json items = nlohmann::json::array();
        if (!groups.is_array())
            return items;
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
        if (!found.is_null() && found.is_object() && !found.empty())
            return;
        if (json_string(item, "id") == command_id)
            found = item;
    });
    return found;
}

nlohmann::json command_item_summary(const nlohmann::json& item)
{
    if (!item.is_object() || item.empty())
        return {{"found", false}};

    nlohmann::json resolved = item;
    {
        media::commands::VariableContext ctx;
        ctx.cwd = json_string(item, "cwd");
        std::string err;
        media::commands::resolve_custom_command_item_variables(resolved, ctx, &err);
    }

    nlohmann::json out = {
        {"found", true},
        {"id", json_string(item, "id")},
        {"label", json_string(item, "label")},
        {"description", json_string(item, "description")},
        {"tooltip", json_string(item, "tooltip")},
        {"enabled", item.value("enabled", true)},
        {"cwd", json_string(resolved, "cwd")},
    };

    const auto args = json_string_array(resolved, "args");
    const std::string cli = json_string(resolved, "cliCommand");
    const std::string app = json_string(resolved, "appCommand");
    const std::string url = json_string(resolved, "url");
    const std::string path = json_string(resolved, "path");
    const auto ext = resolved.value("externalCommand", nlohmann::json::object());
    const bool is_xblox = cli == "xblox" && !args.empty() && args[0] == "run";

    std::string kind;
    std::string summary;
    if (ext.is_object() && !ext.empty()) {
        kind = "external";
        const std::string mode = json_string(ext, "mode");
        const std::string shell = json_string(ext, "shellLine");
        const std::string command = json_string(ext, "command");
        const auto ext_args = json_string_array(ext, "args");
        out["externalCommand"] = {
            {"mode", mode},
            {"command", command},
            {"args", ext_args},
            {"shellLine", shell},
            {"cwd", json_string(ext, "cwd")},
        };
        if (mode == "shell" || !shell.empty())
            summary = "External shell: " + shell;
        else
            summary = "External " + join_tokens([&]() {
                std::vector<std::string> tokens;
                if (!command.empty())
                    tokens.push_back(command);
                tokens.insert(tokens.end(), ext_args.begin(), ext_args.end());
                return tokens;
            }());
        if (out["cwd"].get<std::string>().empty())
            out["cwd"] = json_string(ext, "cwd");
    } else if (is_xblox) {
        kind = "xblox";
        const auto script = xblox_script_path(args);
        const auto context = named_args(args, true);
        out["cliCommand"] = cli;
        out["args"] = args;
        out["xbloxPath"] = script;
        out["xbloxContext"] = context;
        summary = "XBlox " + (script.empty() ? std::string("(no --src)") : script);
        const auto ctx = format_context(context);
        if (!ctx.empty())
            summary += " (" + ctx + ")";
    } else if (!cli.empty()) {
        kind = "cli";
        out["cliCommand"] = cli;
        out["args"] = args;
        out["cliArgs"] = named_args(args, false);
        summary = "CLI " + cli;
        const auto joined = join_tokens(args);
        if (!joined.empty())
            summary += " " + joined;
    } else if (!app.empty()) {
        kind = "app";
        out["appCommand"] = app;
        out["args"] = args;
        summary = "App " + app;
        const auto joined = join_tokens(args);
        if (!joined.empty())
            summary += " " + joined;
    } else if (!url.empty()) {
        kind = "url";
        out["url"] = url;
        summary = "Open URL " + url;
    } else if (!path.empty()) {
        kind = "path";
        out["path"] = path;
        summary = "Open path " + path;
    } else {
        kind = "unknown";
        summary = "No action configured";
    }

    if (resolved.contains("source") && resolved["source"].is_object())
        out["source"] = resolved["source"];
    if (resolved.contains("userData") && resolved["userData"].is_object())
        out["userData"] = resolved["userData"];

    if (json_string(item, "label").empty() && !summary.empty())
        out["label"] = summary;

    out["kind"] = kind;
    out["summary"] = summary;
    out["dispatchable"] = kind == "external" || kind == "cli" || kind == "xblox";
    return out;
}

nlohmann::json definition_status_json(const ScheduleDefinition& def, const nlohmann::json& doc)
{
    nlohmann::json out = definition_to_json(def);
    const auto command = command_item_summary(find_command_item(doc, def.target.id));
    out["command"] = command;
    out["label"] = command.value("label", std::string{});
    out["commandKind"] = command.value("kind", std::string{});
    out["summary"] = command.value("summary", std::string{});
    return out;
}

nlohmann::json occurrence_status_json(const TriggerOccurrence& occ, const nlohmann::json& doc)
{
    nlohmann::json out = occurrence_to_json(occ);
    const auto command = command_item_summary(find_command_item(doc, occ.target.id));
    out["command"] = command;
    out["label"] = command.value("label", std::string{});
    out["commandKind"] = command.value("kind", std::string{});
    out["summary"] = command.value("summary", std::string{});
    return out;
}

nlohmann::json dispatch_status_json(const nlohmann::json& dispatch, const nlohmann::json& doc)
{
    nlohmann::json out = dispatch.is_object() ? dispatch : nlohmann::json::object();
    const auto command_id = out.value("commandId", std::string{});
    const auto command = command_item_summary(find_command_item(doc, command_id));
    out["command"] = command;
    out["label"] = command.value("label", std::string{});
    out["summary"] = command.value("summary", std::string{});
    return out;
}

nlohmann::json scheduler_state_status_json(const SchedulerState& state,
                                           const std::vector<ScheduleDefinition>& definitions,
                                           const nlohmann::json& doc)
{
    nlohmann::json out = state_to_json(state);
    auto& rows = out["schedules"];
    if (!rows.is_object())
        return out;
    for (auto it = rows.begin(); it != rows.end(); ++it) {
        if (!it.value().is_object())
            continue;
        std::string command_id;
        for (const auto& def : definitions) {
            if (def.schedule_id == it.key()) {
                command_id = def.target.id;
                break;
            }
        }
        const auto command = command_item_summary(find_command_item(doc, command_id));
        it.value()["commandId"] = command_id;
        it.value()["command"] = command;
        it.value()["label"] = command.value("label", std::string{});
        it.value()["summary"] = command.value("summary", std::string{});
        const auto next = it.value().value("nextRunAt", std::int64_t{0});
        if (next > 0)
            it.value()["nextRunAtIso"] = format_iso8601_ms(next);
        const auto last = it.value().value("lastEmittedAt", std::int64_t{0});
        if (last > 0)
            it.value()["lastEmittedAtIso"] = format_iso8601_ms(last);
    }
    return out;
}

} // namespace pm::tasks
