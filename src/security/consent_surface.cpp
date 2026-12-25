#include "security/consent_surface.hpp"

#include "logging/pm_log.hpp"
#include "process/cli_cancel.hpp"
#include "security/ConsentDelegate.hpp"
#include "security/ConsentDelegateRegistry.hpp"
#include "security/types.hpp"
#include "settings/chat_settings_schema.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <condition_variable>
#include <memory>
#include <mutex>
#include <optional>
#include <unordered_map>
#include <vector>

#if defined(PM_CLI_CONSENT_UI) && PM_CLI_CONSENT_UI
#include "security/CliConsentDelegate.hpp"
#include "settings/settings_store.hpp"
#include "win/settings_store.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <io.h>
#include <stdio.h>
#include <windows.h>
#endif

namespace pm::security {
namespace {

thread_local std::uint64_t t_bound_turn_ticket = 0;

CapabilityGrant stream_consent_grant(const ToolRequest& req, GrantLifetime lt, std::vector<std::string> scopes)
{
    CapabilityGrant g;
    const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                        std::chrono::system_clock::now().time_since_epoch())
                        .count();
    g.id = "grant-consent-" + std::to_string(ms);
    g.subject = std::string(to_string(req.actor));
    g.profile = req.profile;
    g.policyVersion = "builtin-1";
    g.tool = req.tool;
    g.action = req.action;
    g.readOnly = (req.action == Action::Read);
    g.lifetime = lt;
    g.workspaceId = req.workspaceId;
    if (g.workspaceId.empty() && !req.workspaceRoot.empty())
        g.workspaceId = req.workspaceRoot.generic_string();
    if (lt == GrantLifetime::Session)
        g.sessionId = req.sessionId;
    if (lt == GrantLifetime::Task)
        g.taskId = req.taskId;
    if (!scopes.empty()) {
        g.resourceScopes = std::move(scopes);
    } else if (req.target) {
        if (!req.target->path.empty())
            g.resourceScopes = {req.target->path.generic_string()};
        else if (!req.target->uri.empty())
            g.resourceScopes = {req.target->uri};
    }
    if (g.resourceScopes.empty())
        g.resourceScopes = {"any:"};
    g.reason = "granted via consent";
    return g;
}

std::string lower_copy(std::string s)
{
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

/// Internal sentinel party used to route `present()` exclusively to the turn
/// that raised the question (never to another concurrent turn's stream).
Party turn_route_party(std::uint64_t ticket)
{
    return Party::requester("__turn:" + std::to_string(ticket));
}

} // namespace

std::string normalize_consent_ui_token(std::string raw)
{
    raw = lower_copy(std::move(raw));
    const auto b = raw.find_first_not_of(" \t\r\n");
    if (b == std::string::npos)
        return {};
    const auto e = raw.find_last_not_of(" \t\r\n");
    raw = raw.substr(b, e - b + 1);
    if (raw == "yolo")
        return "auto-allow";
    return raw;
}

std::string resolve_consent_ui_mode(std::string requested,
                                    const std::string& preset_consent_ui,
                                    const std::string& fallback_when_empty)
{
    std::string mode = normalize_consent_ui_token(std::move(requested));
    if (mode.empty() || mode == "auto" || mode == "preset") {
        const std::string from_preset =
            media::settings_schema::normalize_chat_preset_consent_ui(preset_consent_ui);
        if (!from_preset.empty())
            return from_preset;
        return mode.empty() ? fallback_when_empty : mode;
    }
    return mode;
}

class StreamConsentHost::TurnSurface final : public QuestionSurface<StreamConsentAsk> {
public:
    TurnSurface(std::uint64_t ticket, StreamConsentEmit emit, StreamConsentHost* owner)
        : ticket_(ticket), route_party_(turn_route_party(ticket)), emit_(std::move(emit)), owner_(owner)
    {
    }

    [[nodiscard]] bool serves(const Party& party) const override
    {
        return party == route_party_;
    }

    void present(const Pending<StreamConsentAsk>& pending) override
    {
        if (pending.ask.turn_ticket != ticket_)
            return;
        if (owner_) {
            std::lock_guard lock(owner_->mu_);
            owner_->req_to_qid_[pending.ask.req_id] = pending.id;
            owner_->qid_to_turn_[pending.id] = ticket_;
        }
        {
            std::lock_guard lock(mu_);
            presented_[pending.id] = pending.ask.req_id;
        }
        const bool ok = emit_ && emit_("consent", pending.ask.payload_json);
        if (!ok) {
            logger::warn("[consent-stream] emit failed req_id=" + pending.ask.req_id);
            if (owner_)
                owner_->questions_.withdraw(pending.id);
        }
    }

    void withdraw(QuestionId id) override
    {
        std::string req_id;
        {
            std::lock_guard lock(mu_);
            const auto it = presented_.find(id);
            if (it == presented_.end())
                return;
            req_id = std::move(it->second);
            presented_.erase(it);
        }
        if (emit_ && !req_id.empty())
            emit_("consent.dismiss", nlohmann::json{{"reqId", req_id}}.dump());
    }

private:
    std::uint64_t ticket_ = 0;
    Party route_party_;
    StreamConsentEmit emit_;
    StreamConsentHost* owner_ = nullptr;
    std::mutex mu_;
    std::unordered_map<QuestionId, std::string> presented_;
};

StreamConsentHost::StreamConsentHost() = default;

StreamConsentHost::~StreamConsentHost()
{
    std::vector<std::uint64_t> tickets;
    {
        std::lock_guard lock(mu_);
        for (const auto& t : turns_)
            tickets.push_back(t.ticket);
    }
    for (const auto ticket : tickets)
        unbind_turn(ticket);
}

std::uint64_t StreamConsentHost::bind_turn(StreamConsentEmit emit, std::vector<Party> may_answer)
{
    if (may_answer.empty())
        may_answer.push_back(Party::owner());

    TurnSurface* raw_surface = nullptr;
    std::uint64_t ticket = 0;
    {
        std::lock_guard lock(mu_);
        ticket = ++next_ticket_;
        TurnSlot slot;
        slot.ticket = ticket;
        slot.may_answer = std::move(may_answer);
        slot.surface = std::make_unique<TurnSurface>(ticket, std::move(emit), this);
        raw_surface = slot.surface.get();
        turns_.push_back(std::move(slot));
    }
    questions_.add_surface(raw_surface);
    t_bound_turn_ticket = ticket;
    return ticket;
}

void StreamConsentHost::unbind_turn(std::uint64_t ticket)
{
    if (ticket == 0)
        return;
    cancel_turn(ticket);
    std::unique_ptr<TurnSurface> retired;
    {
        std::lock_guard lock(mu_);
        for (auto it = turns_.begin(); it != turns_.end(); ++it) {
            if (it->ticket != ticket)
                continue;
            retired = std::move(it->surface);
            turns_.erase(it);
            break;
        }
    }
    if (retired)
        questions_.remove_surface(retired.get());
    if (t_bound_turn_ticket == ticket)
        t_bound_turn_ticket = 0;
}

AnswerResult StreamConsentHost::answer_json(const std::string& reply_json, const Party& from)
{
    const nlohmann::json reply = nlohmann::json::parse(reply_json, nullptr, false);
    if (!reply.is_object())
        return AnswerResult::rejected(QuestionError::NotFound);
    const std::string req_id = reply.value("reqId", std::string{});
    if (req_id.empty())
        return AnswerResult::rejected(QuestionError::NotFound);

    QuestionId qid = 0;
    {
        std::lock_guard lock(mu_);
        const auto it = req_to_qid_.find(req_id);
        if (it == req_to_qid_.end()) {
            logger::warn("[consent-stream] resolve missed req_id=" + req_id);
            return AnswerResult::rejected(QuestionError::NotFound);
        }
        qid = it->second;
    }

    const AnswerResult res = questions_.answer(qid, from, reply_json);
    if (res.ok) {
        logger::info("[consent-stream] resolved req_id=" + req_id
                     + " decision=" + reply.value("decision", std::string("?")));
    } else if (res.error == QuestionError::Forbidden) {
        logger::warn("[consent-stream] refused unauthorized answer req_id=" + req_id
                     + " party=" + from.id);
    }
    return res;
}

void StreamConsentHost::cancel_turn(std::uint64_t ticket)
{
    std::vector<QuestionId> ids;
    {
        std::lock_guard lock(mu_);
        for (const auto& [qid, turn] : qid_to_turn_) {
            if (turn == ticket)
                ids.push_back(qid);
        }
    }
    questions_.withdraw_many(ids);
}

void StreamConsentHost::cancel_party(const Party& party)
{
    const auto open = questions_.pending();
    std::vector<QuestionId> ids;
    for (const auto& item : open) {
        const auto& allowed = item.terms.may_answer;
        if (std::find(allowed.begin(), allowed.end(), party) != allowed.end())
            ids.push_back(item.id);
    }
    questions_.withdraw_many(ids);
}

std::string StreamConsentHost::wait_for_answer(const std::string& req_id,
                                               const std::string& request_json)
{
    std::uint64_t ticket = 0;
    std::vector<Party> may_answer;
    {
        std::lock_guard lock(mu_);
        const std::uint64_t preferred = t_bound_turn_ticket;
        const TurnSlot* chosen = nullptr;
        if (preferred != 0) {
            for (const auto& slot : turns_) {
                if (slot.ticket == preferred) {
                    chosen = &slot;
                    break;
                }
            }
        }
        if (!chosen && !turns_.empty())
            chosen = &turns_.back();
        if (chosen) {
            ticket = chosen->ticket;
            may_answer = chosen->may_answer;
        }
    }

    if (ticket == 0) {
        logger::warn("[consent-stream] no bound turn for req_id=" + req_id);
        return nlohmann::json{{"reqId", req_id}, {"decision", "deny"}}.dump();
    }

    // Add internal turn-routing party so `TurnSurface::serves` selects ONLY this turn.
    // Note: an external caller never knows/passes `"__turn:<n>"` as their Party.
    QuestionTerms terms;
    terms.may_answer = std::move(may_answer);
    terms.may_answer.push_back(turn_route_party(ticket));

    struct WaitState {
        std::mutex mu;
        std::condition_variable cv;
        bool finished = false;
        std::optional<std::string> reply;
    };
    auto wait = std::make_shared<WaitState>();

    StreamConsentAsk ask_val;
    ask_val.req_id = req_id;
    ask_val.payload_json = request_json;
    ask_val.turn_ticket = ticket;

    logger::info("[consent-stream] waiting req_id=" + req_id + " turn=" + std::to_string(ticket));

    const QuestionId qid = questions_.ask(
        std::move(ask_val), std::move(terms), [wait](std::optional<std::string> ans) {
            {
                std::lock_guard lock(wait->mu);
                wait->reply = std::move(ans);
                wait->finished = true;
            }
            wait->cv.notify_all();
        });

    if (qid != 0) {
        std::lock_guard lock(mu_);
        req_to_qid_[req_id] = qid;
        qid_to_turn_[qid] = ticket;
    }

    std::unique_lock lock(wait->mu);
    while (!wait->finished) {
        if (wait->cv.wait_for(lock, std::chrono::milliseconds(100), [&] { return wait->finished; }))
            break;
        const bool timed_out = media::cli::turn_deadline_reached();
        const bool client_gone = !media::cli::turn_client_connected();
        if (media::cli::cancel_requested() || timed_out || client_gone) {
            logger::warn(std::string("[consent-stream] ")
                         + (timed_out ? "deadline" : client_gone ? "client_closed" : "cancelled")
                         + " req_id=" + req_id);
            lock.unlock();
            questions_.withdraw(qid);
            lock.lock();
            break;
        }
    }
    const std::optional<std::string> raw = wait->reply;
    lock.unlock();

    if (qid != 0) {
        std::lock_guard g(mu_);
        const auto it = req_to_qid_.find(req_id);
        if (it != req_to_qid_.end() && it->second == qid)
            req_to_qid_.erase(it);
        qid_to_turn_.erase(qid);
    }

    if (raw.has_value())
        return *raw;
    return nlohmann::json{{"reqId", req_id}, {"decision", "deny"}, {"cancelled", true}}.dump();
}

std::size_t StreamConsentHost::pending_count() const
{
    return questions_.pending().size();
}

StreamConsentHost& default_stream_consent_host()
{
    static StreamConsentHost instance;
    return instance;
}

std::uint64_t bind_stream_consent_emit(StreamConsentEmit emit, std::vector<Party> may_answer)
{
    return default_stream_consent_host().bind_turn(std::move(emit), std::move(may_answer));
}

void restore_stream_consent_emit(std::uint64_t ticket)
{
    default_stream_consent_host().unbind_turn(ticket);
}

bool resolve_stream_consent(const std::string& reply_json, const Party& from)
{
    return default_stream_consent_host().answer_json(reply_json, from).ok;
}

AnswerResult resolve_stream_consent_checked(const std::string& reply_json, const Party& from)
{
    return default_stream_consent_host().answer_json(reply_json, from);
}

void cancel_stream_consent()
{
    default_stream_consent_host().cancel_party(Party::owner());
}

void cancel_stream_consent_for(const Party& party)
{
    default_stream_consent_host().cancel_party(party);
}

void cancel_stream_consent_turn(std::uint64_t ticket)
{
    default_stream_consent_host().cancel_turn(ticket);
}

namespace {

nlohmann::json consent_request_json(const std::string& req_id, const ConsentRequest& cr)
{
    nlohmann::json j;
    j["reqId"] = req_id;
    j["title"] = cr.title;
    j["risk"] = std::string(to_string(cr.risk));
    j["tool"] = cr.request.tool.toolId;
    j["action"] = std::string(to_string(cr.request.action));
    if (cr.request.target) {
        if (!cr.request.target->uri.empty())
            j["resource"] = cr.request.target->uri;
        else if (!cr.request.target->path.empty())
            j["resource"] = cr.request.target->path.string();
    }
    if (!cr.userGoal.empty())
        j["userGoal"] = cr.userGoal;
    if (!cr.whyNeeded.empty())
        j["whyNeeded"] = cr.whyNeeded;
    if (!cr.possibleRisk.empty())
        j["possibleRisk"] = cr.possibleRisk;
    j["resourcePreview"] = cr.resourcePreview;
    j["choices"] = cr.choices;
    j["sandboxBackends"] = cr.sandboxBackends;
    j["aiAutoAvailable"] = cr.aiAutoAvailable;
    if (!cr.suggestedScope.empty())
        j["suggestedScope"] = cr.suggestedScope;
    j["profile"] = std::string(to_string(cr.request.profile));
    return j;
}

ConsentResult consent_result_from_json(const ConsentRequest& cr, const nlohmann::json& j)
{
    ConsentResult result;
    const std::string decision = j.value("decision", std::string("deny"));
    if (decision == "allow") {
        result.kind = DecisionKind::Allow;
        result.aiDelegated = j.value("aiDelegated", false);
        const bool ai_review_applied = j.value("aiReviewApplied", false);
        const std::string lifetime = j.value("lifetime", std::string("session"));
        GrantLifetime lt = GrantLifetime::Session;
        if (lifetime == "once")
            lt = GrantLifetime::Once;
        else if (lifetime == "task")
            lt = GrantLifetime::Task;
        else if (lifetime == "permanent")
            lt = GrantLifetime::Permanent;
        std::vector<std::string> scopes;
        if (j.contains("scopes") && j["scopes"].is_array()) {
            for (const auto& s : j["scopes"]) {
                if (s.is_string() && !s.get<std::string>().empty())
                    scopes.push_back(s.get<std::string>());
            }
        } else {
            const std::string scope = j.value("scope", std::string{});
            if (!scope.empty())
                scopes.push_back(scope);
        }
        if (scopes.empty() && !cr.suggestedScope.empty())
            scopes.push_back(cr.suggestedScope);
        CapabilityGrant grant = stream_consent_grant(cr.request, lt, std::move(scopes));
        grant.aiDelegated = result.aiDelegated;
        grant.approvedBy = result.aiDelegated
            ? "ai:stream"
            : (ai_review_applied ? "human+ai:stream" : "human");
        std::string sandbox_backend = j.value("sandboxBackend", std::string{});
        if (!sandbox_backend.empty()) {
            for (const auto& name : cr.sandboxBackends) {
                if (name == sandbox_backend) {
                    grant.sandboxBackend = sandbox_backend;
                    break;
                }
            }
        }
        if (!cr.request.workspaceId.empty() && grant.workspaceId.empty())
            grant.workspaceId = cr.request.workspaceId;
        result.grant = std::move(grant);
    } else if (decision == "settings") {
        result.kind = DecisionKind::Deny;
        result.openSettings = true;
    } else {
        result.kind = DecisionKind::Deny;
    }
    return result;
}

class StreamConsentDelegate final : public ConsentDelegate {
public:
    explicit StreamConsentDelegate(StreamConsentHost* host)
        : host_(host ? host : &default_stream_consent_host())
    {
    }

    ConsentResult requestConsent(const ConsentRequest& req) override
    {
        const std::string req_id = "c" + std::to_string(++seq_);
        const std::string raw =
            host_->wait_for_answer(req_id, consent_request_json(req_id, req).dump());
        const nlohmann::json reply = nlohmann::json::parse(raw, nullptr, false);
        if (!reply.is_object())
            return ConsentResult{};
        return consent_result_from_json(req, reply);
    }

private:
    StreamConsentHost* host_ = nullptr;
    std::atomic<std::uint64_t> seq_{0};
};

} // namespace

StreamConsentScope::StreamConsentScope(StreamConsentHost* host)
{
    previous_ = active_consent_delegate();
    delegate_ = std::make_unique<StreamConsentDelegate>(host);
    set_active_consent_delegate(delegate_.get());
}

StreamConsentScope::~StreamConsentScope()
{
    if (delegate_)
        clear_active_consent_delegate(delegate_.get());
    if (previous_ && previous_ != delegate_.get())
        set_active_consent_delegate(previous_);
}

#if defined(PM_CLI_CONSENT_UI) && PM_CLI_CONSENT_UI

namespace {

bool handle_can_prompt(HANDLE h)
{
    if (h == nullptr || h == INVALID_HANDLE_VALUE)
        return false;
    DWORD mode = 0;
    if (::GetConsoleMode(h, &mode))
        return true;
    const DWORD ft = ::GetFileType(h);
    return ft == FILE_TYPE_CHAR || ft == FILE_TYPE_PIPE || ft == FILE_TYPE_DISK;
}

bool consent_stdin_attached()
{
    if (handle_can_prompt(::GetStdHandle(STD_INPUT_HANDLE)))
        return true;
    const int fd = _fileno(stdin);
    if (fd < 0)
        return false;
    const intptr_t os = _get_osfhandle(fd);
    if (os == -1)
        return false;
    return handle_can_prompt(reinterpret_cast<HANDLE>(os));
}

bool consent_desktop_interactive()
{
    HDESK d = ::OpenInputDesktop(0, FALSE, DESKTOP_READOBJECTS);
    if (d) {
        ::CloseDesktop(d);
        return true;
    }
    return false;
}

bool consent_theme_is_dark(media::settings::Theme t)
{
    switch (t) {
    case media::settings::Theme::Light:
        return false;
    case media::settings::Theme::Dark:
        return true;
    case media::settings::Theme::System:
    default:
        break;
    }
    HKEY key = nullptr;
    bool dark = false;
    if (::RegOpenKeyExW(HKEY_CURRENT_USER,
            L"Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize",
            0, KEY_READ, &key) == ERROR_SUCCESS) {
        DWORD value = 1, sz = sizeof(value), type = 0;
        if (::RegQueryValueExW(key, L"AppsUseLightTheme", nullptr, &type,
                reinterpret_cast<BYTE*>(&value), &sz) == ERROR_SUCCESS &&
            type == REG_DWORD)
            dark = (value == 0);
        ::RegCloseKey(key);
    }
    return dark;
}

} // namespace

ConsentSurfaceScope::ConsentSurfaceScope(const std::string& consent_ui_raw,
                                         const std::string& consent_owner,
                                         ReviewFn review_fn,
                                         bool replace_existing)
{
    previous_ = active_consent_delegate();
    if (!replace_existing && previous_) {
        resolved_ = "host";
        logger::debug("[consent] surface = host (existing delegate kept)");
        return;
    }

    std::string mode = normalize_consent_ui_token(consent_ui_raw);
    if (mode.empty())
        mode = "auto";

    if (mode == "owner") {
        logger::warn(std::string("[consent] --consent-ui owner not implemented yet"
                                 " (owner=") + (consent_owner.empty() ? "(none)" : consent_owner)
                     + "); falling back to auto");
        mode = "auto";
    }
    if (mode == "auto") {
        if (consent_desktop_interactive())
            mode = "win32";
        else if (consent_stdin_attached())
            mode = "cli";
        else
            mode = "auto-deny";
    }

    if (mode == "win32") {
        ui::ConsentUiOptions ui;
        {
            media::settings::AppearanceSettings app;
            std::string appErr;
            media::settings::load_appearance(app, appErr);
            ui.language = app.display_language.empty() ? "en" : app.display_language;
            ui.dark     = consent_theme_is_dark(app.theme);
        }
        ui.aiAutoAvailable = static_cast<bool>(review_fn);
        ui.makeGrant = [](const ToolRequest& r,
                          GrantLifetime lt,
                          std::vector<std::string> scopes) {
            return build_consent_grant(r, lt, std::move(scopes));
        };
        if (review_fn)
            ui.runAiReview = std::move(review_fn);
        try {
            ui.settingsPath = media::settings::get_config_dir().generic_string();
        } catch (...) {
        }
        delegate_ = std::make_unique<ui::Win32ConsentDelegate>(std::move(ui));
    } else if (mode == "auto-deny") {
        delegate_ = std::make_unique<DenyAllConsentDelegate>();
    } else if (mode == "auto-allow") {
        delegate_ = std::make_unique<AllowAllConsentDelegate>(GrantLifetime::Session);
    } else if (mode == "stream") {
        delegate_ = std::make_unique<StreamConsentDelegate>(&default_stream_consent_host());
    } else if (mode == "cli") {
        // Leave the registry empty so the agent factory installs its json_mode delegate.
    }

    resolved_ = mode;
    if (delegate_)
        set_active_consent_delegate(delegate_.get());
    logger::debug(std::string("[consent] surface = ") + resolved_);
}

ConsentSurfaceScope::~ConsentSurfaceScope()
{
    if (delegate_)
        clear_active_consent_delegate(delegate_.get());
    if (previous_ && previous_ != delegate_.get())
        set_active_consent_delegate(previous_);
}

#endif // PM_CLI_CONSENT_UI

} // namespace pm::security
