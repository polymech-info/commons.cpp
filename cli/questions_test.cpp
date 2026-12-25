#include "security/questions.hpp"

#include <chrono>
#include <iostream>
#include <optional>
#include <string>
#include <vector>

namespace {

int g_failures = 0;

void check(bool cond, const char* expr, int line)
{
    if (!cond) {
        std::cerr << "FAIL line " << line << ": " << expr << "\n";
        ++g_failures;
    }
}

#define CHECK(expr) check(static_cast<bool>(expr), #expr, __LINE__)

struct FakeSurface final : pm::security::QuestionSurface<std::string> {
    pm::security::Party served = pm::security::Party::owner();
    int presents = 0;
    int withdraws = 0;
    std::function<void(const pm::security::Pending<std::string>&)> on_present;
    bool serves(const pm::security::Party& p) const override { return p == served; }
    void present(const pm::security::Pending<std::string>& p) override
    {
        ++presents;
        if (on_present)
            on_present(p);
    }
    void withdraw(pm::security::QuestionId) override { ++withdraws; }
};

} // namespace

int main()
{
    using namespace pm::security;

    // Q1: deadline
    {
        Questions<std::string, int> q;
        FakeSurface s;
        q.add_surface(&s);
        const auto t0 = QuestionClock::now();
        bool called = false;
        std::optional<int> got = 99;
        q.ask("a", QuestionTerms{"k1", {Party::owner()}, t0 + std::chrono::seconds(5)},
              [&](std::optional<int> v) { called = true; got = v; });
        q.expire(t0 + std::chrono::seconds(4));
        CHECK(!called && s.withdraws == 0);
        q.expire(t0 + std::chrono::seconds(5));
        CHECK(called && !got.has_value() && s.withdraws == 1 && q.pending().empty());
    }

    // Q2: coalesce
    {
        Questions<std::string, int> q;
        FakeSurface s;
        q.add_surface(&s);
        std::vector<std::optional<int>> results;
        const auto id1 = q.ask("same", QuestionTerms{"dup", {Party::owner()}, {}},
                               [&](std::optional<int> v) { results.push_back(v); });
        const auto id2 = q.ask("same", QuestionTerms{"dup", {Party::owner()}, {}},
                               [&](std::optional<int> v) { results.push_back(v); });
        const auto id3 = q.ask("same", QuestionTerms{"dup", {Party::owner()}, {}},
                               [&](std::optional<int> v) { results.push_back(v); });
        CHECK(id1 != 0 && id1 == id2 && id2 == id3 && s.presents == 1);
        CHECK(q.answer(id1, Party::owner(), 42).ok);
        CHECK(results.size() == 3 && *results[0] == 42 && *results[1] == 42 && *results[2] == 42);
    }

    // Q3: no surface
    {
        Questions<std::string, int> q;
        FakeSurface other;
        other.served = Party::requester("peer-b");
        q.add_surface(&other);
        bool called = false;
        std::optional<int> got = 7;
        const auto id = q.ask("orphan", QuestionTerms{"", {Party::owner()}, {}},
                              [&](std::optional<int> v) { called = true; got = v; });
        CHECK(id == 0 && called && !got.has_value() && other.presents == 0);
    }

    // Q4: named party + isolated withdraw
    {
        Questions<std::string, int> q;
        FakeSurface s1;
        s1.served = Party::requester("peer-a");
        FakeSurface s2;
        s2.served = Party::requester("peer-b");
        q.add_surface(&s1);
        q.add_surface(&s2);
        std::optional<int> got_a = 99;
        std::optional<int> got_b = 99;
        const auto qa = q.ask("for-a", QuestionTerms{"", {Party::requester("peer-a")}, {}},
                              [&](std::optional<int> v) { got_a = v; });
        const auto qb = q.ask("for-b", QuestionTerms{"", {Party::requester("peer-b")}, {}},
                              [&](std::optional<int> v) { got_b = v; });
        const auto bad = q.answer(qa, Party::requester("peer-b"), 1);
        CHECK(!bad.ok && bad.error == QuestionError::Forbidden && q.pending().size() == 2);
        q.withdraw(qb);
        CHECK(!got_b.has_value() && q.pending().size() == 1);
        CHECK(q.answer(qa, Party::requester("peer-a"), 5).ok && got_a && *got_a == 5);
    }

    // Q5: first answer wins
    {
        Questions<std::string, int> q;
        FakeSurface s1;
        FakeSurface s2;
        q.add_surface(&s1);
        q.add_surface(&s2);
        std::optional<int> got;
        const auto id = q.ask("race", QuestionTerms{"", {Party::owner()}, {}},
                              [&](std::optional<int> v) { got = v; });
        CHECK(s1.presents == 1 && s2.presents == 1);
        CHECK(q.answer(id, Party::owner(), 11).ok);
        const auto second = q.answer(id, Party::owner(), 22);
        CHECK(!second.ok && second.error == QuestionError::NotFound && s2.withdraws == 1
              && got && *got == 11);
    }

    // Q6: re-entrant synchronous answer inside present()
    {
        Questions<std::string, int> q;
        FakeSurface s;
        s.on_present = [&](const Pending<std::string>& p) {
            q.answer(p.id, Party::owner(), 77);
        };
        q.add_surface(&s);
        std::optional<int> got;
        q.ask("sync", QuestionTerms{"", {Party::owner()}, {}},
              [&](std::optional<int> v) { got = v; });
        CHECK(got && *got == 77 && q.pending().empty());
    }

    if (g_failures > 0) {
        std::cerr << g_failures << " check(s) failed\n";
        return 1;
    }
    std::cout << "ok: pm-commons-questions-test (Q1-Q6)\n";
    return 0;
}
