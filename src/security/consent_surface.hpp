#pragma once
//
// Shared consent-surface installer for CLI `llm agent` and headless xblox
// `llmAgent` turns. Selects cli | win32 | stream | auto-deny | auto-allow and installs
// the matching ConsentDelegate into ConsentDelegateRegistry for the RAII
// lifetime. Win32 dialog code is gated on PM_CLI_CONSENT_UI (compiled into
// the exe and tanit-chat-plugin, not pm-media).
//
// Stream tool consent is backed by `pm::security::Questions` inside
// `StreamConsentHost` (v4.md §4.12, D12): each turn owns its own surface,
// only named parties may answer, and cancel withdraws only the caller's own
// questions.
//

#include "security/ConsentDelegate.hpp"
#include "security/questions.hpp"

#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

#if defined(PM_CLI_CONSENT_UI) && PM_CLI_CONSENT_UI
#include "security/ui/win/ConsentDlg.hpp"
#endif

namespace pm::security {

/// Lowercase / trim a `--consent-ui` token. `yolo` → `auto-allow`.
std::string normalize_consent_ui_token(std::string raw);

/// Resolve the surface token used at launch.
/// Empty / `auto` / `preset` fall through to @p preset_consent_ui when set,
/// otherwise @p fallback_when_empty (`win32` for `llm agent` and xblox).
std::string resolve_consent_ui_mode(std::string requested,
                                    const std::string& preset_consent_ui,
                                    const std::string& fallback_when_empty = "auto");

/// Side-panel consent. `payload_json` is the card body. The emit must flush
/// before it returns; requestConsent then blocks until resolve or cancel.
using StreamConsentEmit = std::function<bool(const std::string& type, const std::string& payload_json)>;

struct StreamConsentAsk {
    std::string req_id;
    std::string payload_json;
    std::uint64_t turn_ticket = 0;
};

/// Owns stream tool-consent `Questions` and per-turn surfaces (v4.md §4.12, D12).
/// An agent host may own its own instance; the free functions below delegate
/// to `default_stream_consent_host()`.
class StreamConsentHost {
public:
    StreamConsentHost();
    ~StreamConsentHost();

    StreamConsentHost(const StreamConsentHost&) = delete;
    StreamConsentHost& operator=(const StreamConsentHost&) = delete;

    /// Bind a turn's SSE emit callback and the parties allowed to answer its cards.
    /// Defaults to `{Party::owner()}` (owner-only unless `tools.call` sets `consent: requester`).
    std::uint64_t bind_turn(StreamConsentEmit emit,
                            std::vector<Party> may_answer = {Party::owner()});

    /// Withdraw all pending questions for @p ticket and unbind its surface.
    void unbind_turn(std::uint64_t ticket);

    /// Answer a pending card by `reqId` from @p from. Refuses parties not in `may_answer`.
    AnswerResult answer_json(const std::string& reply_json, const Party& from);

    /// Withdraw only the pending questions belonging to @p ticket.
    void cancel_turn(std::uint64_t ticket);

    /// Withdraw only the pending questions that @p party is authorized to answer.
    void cancel_party(const Party& party);

    /// Ask a question on the active turn's surface and block until answered,
    /// withdrawn, or the turn deadline/cancel fires.
    std::string wait_for_answer(const std::string& req_id, const std::string& request_json);

    [[nodiscard]] std::size_t pending_count() const;

private:
    class TurnSurface;

    struct TurnSlot {
        std::uint64_t ticket = 0;
        std::vector<Party> may_answer;
        std::unique_ptr<TurnSurface> surface;
    };

    mutable std::mutex mu_;
    std::uint64_t next_ticket_ = 0;
    std::vector<TurnSlot> turns_;
    std::unordered_map<std::string, QuestionId> req_to_qid_;
    std::unordered_map<QuestionId, std::uint64_t> qid_to_turn_;
    Questions<StreamConsentAsk, std::string> questions_;
};

/// Default process-scoped host (folded into the agent host / `Node`).
[[nodiscard]] StreamConsentHost& default_stream_consent_host();

/// Push @p emit until restore_stream_consent_emit(ticket). Ticket 0 is unused.
std::uint64_t bind_stream_consent_emit(StreamConsentEmit emit,
                                       std::vector<Party> may_answer = {Party::owner()});
void restore_stream_consent_emit(std::uint64_t ticket);
bool resolve_stream_consent(const std::string& reply_json, const Party& from = Party::owner());
AnswerResult resolve_stream_consent_checked(const std::string& reply_json,
                                            const Party& from = Party::owner());
void cancel_stream_consent();
void cancel_stream_consent_for(const Party& party);
void cancel_stream_consent_turn(std::uint64_t ticket);

/// Install the stream consent delegate for one HTTP turn. Restores the
/// previous registry slot on teardown. Safe when FEATURE_SECURITY_AGENT is
/// off: the agent never asks, and the routes still resolve a waiter.
class StreamConsentScope {
public:
    explicit StreamConsentScope(StreamConsentHost* host = nullptr);
    ~StreamConsentScope();

    StreamConsentScope(const StreamConsentScope&) = delete;
    StreamConsentScope& operator=(const StreamConsentScope&) = delete;

private:
    std::unique_ptr<ConsentDelegate> delegate_;
    ConsentDelegate* previous_ = nullptr;
};

#if defined(PM_CLI_CONSENT_UI) && PM_CLI_CONSENT_UI

/// Install the consent surface selected by @p consent_ui_raw for the lifetime
/// of this object. Restores any previous registry slot on teardown.
class ConsentSurfaceScope {
public:
    using ReviewFn =
        std::function<ui::AiConsentReview(const ConsentRequest&)>;

    /// @p replace_existing  When false and a delegate is already registered
    ///                      (e.g. Chat WebView), leave it in place.
    ConsentSurfaceScope(const std::string& consent_ui_raw,
                        const std::string& consent_owner = {},
                        ReviewFn review_fn = {},
                        bool replace_existing = true);
    ~ConsentSurfaceScope();

    ConsentSurfaceScope(const ConsentSurfaceScope&)            = delete;
    ConsentSurfaceScope& operator=(const ConsentSurfaceScope&) = delete;

    const std::string& resolved() const { return resolved_; }

private:
    std::unique_ptr<ConsentDelegate> delegate_;
    ConsentDelegate*                 previous_ = nullptr;
    std::string                      resolved_;
};

#endif // PM_CLI_CONSENT_UI

} // namespace pm::security
