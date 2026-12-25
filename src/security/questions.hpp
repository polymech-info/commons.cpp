#pragma once

// Portable, lock-safe question mechanism (v4.md §4.12).
//
// Knows nothing about peers, tools, grants, JSON, or platform UI.
// Callbacks (`present`, `withdraw`, `done`) always run outside the internal
// mutex, so a surface may call `answer()` synchronously from `present()`.

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <functional>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace pm::security {

using QuestionId = std::uint64_t;
using QuestionClock = std::chrono::steady_clock;

struct Party {
    enum class Kind { Owner, Requester } kind = Kind::Owner;
    /// Empty for Owner; peer id (or peer id + turn id) for Requester.
    std::string id;

    [[nodiscard]] static Party owner() { return Party{Kind::Owner, {}}; }
    [[nodiscard]] static Party requester(std::string party_id)
    {
        return Party{Kind::Requester, std::move(party_id)};
    }

    bool operator==(const Party&) const = default;
};

struct QuestionTerms {
    /// Non-empty equal keys coalesce into one open question.
    std::string key;
    /// Parties allowed to answer. Empty means nobody can answer.
    std::vector<Party> may_answer;
    /// Optional steady-clock deadline. Default (epoch) means no automatic expiry.
    QuestionClock::time_point deadline{};
};

template <class Ask>
struct Pending {
    QuestionId id = 0;
    Ask ask;
    QuestionTerms terms;
};

template <class Ask>
class QuestionSurface {
public:
    virtual ~QuestionSurface() = default;
    [[nodiscard]] virtual bool serves(const Party&) const = 0;
    virtual void present(const Pending<Ask>&) = 0;
    virtual void withdraw(QuestionId) = 0;
};

enum class QuestionError {
    NotFound,
    Forbidden,
};

struct AnswerResult {
    bool ok = false;
    QuestionError error = QuestionError::NotFound;

    [[nodiscard]] static AnswerResult accepted() noexcept { return AnswerResult{true, QuestionError::NotFound}; }
    [[nodiscard]] static AnswerResult rejected(QuestionError e) noexcept { return AnswerResult{false, e}; }
    explicit operator bool() const noexcept { return ok; }
};

template <class Ask, class Answer>
class Questions {
public:
    using DoneCallback = std::function<void(std::optional<Answer>)>;

    void add_surface(QuestionSurface<Ask>* surface)
    {
        if (!surface)
            return;
        std::lock_guard lock(mutex_);
        if (std::find(surfaces_.begin(), surfaces_.end(), surface) == surfaces_.end())
            surfaces_.push_back(surface);
    }

    void remove_surface(QuestionSurface<Ask>* surface)
    {
        if (!surface)
            return;
        std::lock_guard lock(mutex_);
        surfaces_.erase(std::remove(surfaces_.begin(), surfaces_.end(), surface), surfaces_.end());
        for (auto& entry : open_) {
            entry.presented.erase(std::remove(entry.presented.begin(), entry.presented.end(), surface),
                                  entry.presented.end());
        }
    }

    QuestionId ask(Ask ask_value, QuestionTerms terms, DoneCallback done)
    {
        std::vector<QuestionSurface<Ask>*> targets;
        Pending<Ask> snapshot;
        {
            std::lock_guard lock(mutex_);
            if (!terms.key.empty()) {
                for (auto& entry : open_) {
                    if (entry.pending.terms.key == terms.key) {
                        if (done)
                            entry.waiters.push_back(std::move(done));
                        return entry.pending.id;
                    }
                }
            }

            for (auto* surface : surfaces_) {
                if (!surface)
                    continue;
                const bool serves_any = std::any_of(
                    terms.may_answer.begin(), terms.may_answer.end(),
                    [surface](const Party& p) { return surface->serves(p); });
                if (serves_any)
                    targets.push_back(surface);
            }

            if (!targets.empty()) {
                const QuestionId id = ++next_id_;
                Entry entry;
                entry.pending = Pending<Ask>{id, std::move(ask_value), std::move(terms)};
                if (done)
                    entry.waiters.push_back(std::move(done));
                entry.presented = targets;
                snapshot = entry.pending;
                open_.push_back(std::move(entry));
            }
        }

        if (targets.empty()) {
            if (done)
                done(std::nullopt);
            return 0;
        }

        for (auto* surface : targets)
            surface->present(snapshot);
        return snapshot.id;
    }

    AnswerResult answer(QuestionId id, const Party& from, Answer value)
    {
        std::vector<DoneCallback> waiters;
        std::vector<QuestionSurface<Ask>*> surfaces;
        {
            std::lock_guard lock(mutex_);
            auto it = find_open_unlocked(id);
            if (it == open_.end())
                return AnswerResult::rejected(QuestionError::NotFound);

            const auto& allowed = it->pending.terms.may_answer;
            if (std::find(allowed.begin(), allowed.end(), from) == allowed.end())
                return AnswerResult::rejected(QuestionError::Forbidden);

            waiters = std::move(it->waiters);
            surfaces = std::move(it->presented);
            open_.erase(it);
        }

        for (auto* surface : surfaces)
            surface->withdraw(id);
        for (auto& cb : waiters)
            cb(value);
        return AnswerResult::accepted();
    }

    void withdraw(QuestionId id)
    {
        std::vector<DoneCallback> waiters;
        std::vector<QuestionSurface<Ask>*> surfaces;
        {
            std::lock_guard lock(mutex_);
            auto it = find_open_unlocked(id);
            if (it == open_.end())
                return;
            waiters = std::move(it->waiters);
            surfaces = std::move(it->presented);
            open_.erase(it);
        }

        for (auto* surface : surfaces)
            surface->withdraw(id);
        for (auto& cb : waiters)
            cb(std::nullopt);
    }

    void withdraw_many(std::span<const QuestionId> ids)
    {
        for (const QuestionId id : ids)
            withdraw(id);
    }

    void expire(QuestionClock::time_point now)
    {
        struct Expired {
            QuestionId id = 0;
            std::vector<DoneCallback> waiters;
            std::vector<QuestionSurface<Ask>*> surfaces;
        };
        std::vector<Expired> expired;
        {
            std::lock_guard lock(mutex_);
            for (auto it = open_.begin(); it != open_.end();) {
                const auto dl = it->pending.terms.deadline;
                if (dl != QuestionClock::time_point{} && now >= dl) {
                    expired.push_back(Expired{
                        it->pending.id,
                        std::move(it->waiters),
                        std::move(it->presented),
                    });
                    it = open_.erase(it);
                } else {
                    ++it;
                }
            }
        }

        for (auto& item : expired) {
            for (auto* surface : item.surfaces)
                surface->withdraw(item.id);
            for (auto& cb : item.waiters)
                cb(std::nullopt);
        }
    }

    [[nodiscard]] std::vector<Pending<Ask>> pending() const
    {
        std::lock_guard lock(mutex_);
        std::vector<Pending<Ask>> out;
        out.reserve(open_.size());
        for (const auto& entry : open_)
            out.push_back(entry.pending);
        return out;
    }

private:
    struct Entry {
        Pending<Ask> pending;
        std::vector<DoneCallback> waiters;
        std::vector<QuestionSurface<Ask>*> presented;
    };

    typename std::vector<Entry>::iterator find_open_unlocked(QuestionId id)
    {
        return std::find_if(open_.begin(), open_.end(),
                            [id](const Entry& e) { return e.pending.id == id; });
    }

    mutable std::mutex mutex_;
    QuestionId next_id_ = 0;
    std::vector<QuestionSurface<Ask>*> surfaces_;
    std::vector<Entry> open_;
};

} // namespace pm::security
