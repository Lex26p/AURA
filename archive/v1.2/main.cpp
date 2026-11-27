#include "workflow.hpp"
#include "development.hpp"
#include "channel.hpp"
#define NOMINMAX
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <algorithm>
#include <set>
#include <climits>
#include <iostream>
#include <sstream>
#include <stdexcept>

namespace {
using namespace aura;
using Args = std::vector<std::filesystem::path>;

void require(bool condition, const std::string& reason) {
    if (!condition) throw std::runtime_error(reason);
}

void arity(const Args& a, std::size_t n) {
    require(a.size() == n, "wrong argument count (run aura.exe --help)");
}

const char usage[] =
    "AURA V1.2: aura.exe PROJECT COMMAND [arguments]\n"
    "  init MODEL CONTRACT | verify MODEL CONTRACT | inspect REV | head\n"
    "  start RUN REV | status RUN | step RUN REV POSITION EVENT | replay RUN [EXPECTED]\n"
    "  task TASK BASE CONTRACT Q E | challenge BAD_CANDIDATE\n"
    "  propose CANDIDATE PATCH | check CANDIDATE | admit CANDIDATE REV\n"
    "  brief TASK | compare LEFT_REV RIGHT_REV EVENTS\n"
    "  boundary-review BASE NEWREV MODEL CONTRACT\n"
    "  boundary-approve BASE NEWREV MODEL CONTRACT APPROVAL\n"
    "  ai-open SESSION TASK PROVIDER [GOAL] | ai-serve SESSION\n"
    "  ai-history SESSION | ai-replay SESSION | ai-admit SESSION CANDIDATE NEWREV\n"
    "Provider client: aura.exe --ai ENDPOINT GET|STATUS|PROPOSE ...|CHECK CANDIDATE\n";

template<class Map>
auto& find_item(Map& map, const std::string& name, const char* type) {
    auto it = map.find(name);
    if (it == map.end()) throw std::runtime_error(std::string("unknown ") + type + ": " + name);
    return it->second;
}

std::vector<int> numeric_file(const std::filesystem::path& path) {
    Bytes bytes = read_input(path);
    std::istringstream in(std::string(bytes.begin(), bytes.end()));
    std::vector<int> values;
    std::string word;
    while (in >> word) values.push_back(number(word, 255));
    return values;
}

// Old-format strategy-only revisions can be compared within their original project lineage.
// Projects imported from other roots have no attested shared meaning.
std::string legacy_root(const Project& p, std::string name) {
    std::set<std::string> seen;
    for (;;) {
        require(seen.insert(name).second, "cycle in revision history");
        const auto& r = find_item(p.revisions, name, "revision");
        require(decode_model(r.model).format == 1, "incompatible boundary semantics: mixed legacy lineage");
        if (r.parent.empty()) return name;
        name = r.parent;
    }
}

void compare(const Project& p, const std::string& left, const std::string& right,
             const std::filesystem::path& inputs) {
    const auto a = decode_model(find_item(p.revisions,left,"revision").model);
    const auto b = decode_model(find_item(p.revisions,right,"revision").model);
    require(a.format == b.format && boundary_identity(a) == boundary_identity(b),
            "incompatible boundary semantics");
    if (a.format == 1)
        require(legacy_root(p, left) == legacy_root(p, right), "incompatible boundary semantics: unrelated legacy roots");
    require(a.Q == b.Q && a.E == b.E && a.O == b.O && a.initial == b.initial,
            "incompatible observation boundary or initial state");
    const auto events = numeric_file(inputs);
    int qa = a.initial, qb = b.initial;
    std::size_t differences = 0, first = 0;
    std::ostringstream result;
    result << (a.format == 1 ? "comparison=legacy-lineage meanings=undeclared" : "comparison=declared-boundary") << '\n';
    for (std::size_t i = 0; i < events.size(); ++i) {
        const auto x = step(a, qa, events[i]);
        const auto y = step(b, qb, events[i]);
        qa = x.next;
        qb = y.next;
        bool different = x.o != y.o || qa != qb;
        if (different && ++differences == 1) first = i + 1;
        result << "position=" << i + 1 << " left=" << x.o << ',' << qa
               << " right=" << y.o << ',' << qb << " different=" << different << '\n';
    }
    result << "differences=" << differences << " first=" << first << " final=" << qa << ',' << qb << '\n';
    std::cout << result.str();
}

int run_command(const std::string& command, const Args& a, Project& p, Store& store) {
    if (command == "step") arity(a, 4);
    else if (command == "start") arity(a, 2);
    else if (command == "replay") require(a.size() == 1 || a.size() == 2, "expected RUN [EXPECTED]");
    else arity(a, 1);
    const std::string name = identifier(a[0].string());
    if (command == "start") {
        const std::string rev = identifier(a[1].string());
        const auto& r = find_item(p.revisions, rev, "revision");
        require(p.runs.emplace(name, Run{rev, decode_model(r.model).initial, {}}).second, "run already exists");
        store.save(p);
        std::cout << "started run=" << name << " revision=" << rev << '\n';
        return 0;
    }
    Run& run = find_item(p.runs, name, "run");
    const auto m = decode_model(p.revisions.at(run.revision).model);
    if (command == "status") {
        const int q = run.records.empty() ? run.initial : run.records.back().next;
        std::cout << "revision=" << run.revision << " position=" << run.records.size()
                  << " state=" << q << " profile=1\n";
    } else if (command == "step") {
        const auto pos = static_cast<unsigned>(number(a[2].string(), INT_MAX));
        const int e = number(a[3].string(), 255);
        const auto prior = run.records.size();
        const Record r = advance(run, identifier(a[1].string()), m, pos, e);
        if (prior != run.records.size()) store.save(p);
        std::cout << "position=" << pos << " event=" << r.e << " output=" << r.o << " state=" << r.next << '\n';
    } else {
        if (a.size() == 2) {
            const auto values = numeric_file(a[1]);
            require(values.size() % 3 == 0, "incomplete expected trace");
            std::vector<Record> expected;
            for (std::size_t i = 0; i < values.size(); i += 3)
                expected.push_back({values[i], values[i + 1], values[i + 2]});
            replay(run, m, expected);
        } else replay(run, m, run.records);
        std::cout << "match count=" << run.records.size() << " revision=" << run.revision << " profile=1\n";
    }
    return 0;
}

std::string request_text(const Project& p, const std::string& task_name, const std::string& rejection) {
    const auto& task = find_item(p.tasks, task_name, "task");
    const auto& base = p.revisions.at(task.base);
    const auto m = decode_model(base.model);
    const auto c = decode_contract(task.contract, m);
    std::ostringstream out;
    out << "AURA V1 development request\nTask " << task_name << " base " << task.base
        << " profile=1 source-model=" << digest(base.model) << "\nAllowed key q=" << task.q
        << " event=" << task.e << "\nBase model rows S(q,e,o,next):\n" << describe_model(m)
        << "Owner-approved target contract C(q,e,o,next):\n" << describe_contract(c);
    if (!rejection.empty()) out << "Rejected candidate and shortest witness:\n" << rejection << '\n';
    out << "Return only the updated strategy proposal relative to the base.\n";
    if (m.format == 1) out << "AURA-PATCH 1\ntask <task> base <base>\n";
    else out << "AURA-PATCH 2\ntask " << task_name << " base " << task.base
             << " boundary " << digest(boundary_identity(m)) << '\n';
    out << "replace <q> <e> <old-o> <old-next> <new-o> <new-next>\n";
    return out.str();
}

int boundary_change(const std::string& command, const Args& a, Project& p, Store& store) {
    const bool approve = command == "boundary-approve";
    arity(a, approve ? 5 : 4);
    const std::string base = identifier(a[0].string()), target = identifier(a[1].string());
    require(p.head == base, "stale base");
    require(!p.revisions.count(target), "immutable revision already exists");
    const auto& current = p.revisions.at(base);
    const Bytes model = read_input(a[2]), contract = read_input(a[3]);
    const std::string plan = review_boundary(base, current, model, contract) + "target=" + target + "\n";
    const auto token = digest(Bytes(plan.begin(), plan.end()));
    if (approve) require(a[4].string() == token, "approval does not match reviewed change");

    // The review token records the owner's choice. Only Validation can certify C.
    const auto v = judge(model, contract);
    const auto report = describe_verdict(v, model, contract);
    if (!v.ok) {
        std::cout << plan << report << '\n';
        return 2;
    }
    if (!approve) {
        std::cout << plan << report << "\napproval=" << token << '\n';
        return 0;
    }
    p.revisions.emplace(target, Revision{base,model,contract});
    p.reports.emplace("revision/" + target, report + " revision=" + target);
    p.reports.emplace("boundary/" + target, "approval=" + token + "\n" + plan);
    p.head = target;
    store.save(p);
    std::cout << "accepted revision=" << target << " parent=" << base << " approval=" << token << '\n' << report << '\n';
    return 0;
}

int review(const std::string& command, const Args& a, Project& p, Store& store) {
    arity(a, command == "admit" ? 2 : 1);
    const std::string name = identifier(a[0].string());
    const auto& candidate = find_item(p.candidates, name, "candidate");
    const auto& task = p.tasks.at(candidate.task);
    if (command == "admit") {
        require(!development_candidate(p, name), "use owner ai-admit for a development candidate");
        require(p.head == task.base, "stale base");
    }
    const Verdict v = judge(candidate.model, task.contract);
    const std::string report = checked_report(p, name, v);
    const std::string key = "candidate/" + name;
    if (command == "challenge") {
        require(!v.ok && find_item(p.reports, key, "checker report") == report, "expected checked counterexample");
        std::cout << request_text(p, candidate.task, report);
    } else if (command == "check") {
        p.reports[key] = report;
        store.save(p);
        std::cout << report << '\n';
        return v.ok ? 0 : 2;
    } else {
        require(v.ok, "candidate violates target contract: " + report);
        require(find_item(p.reports, key, "checker report") == report, "verdict does not match candidate");
        const std::string target = identifier(a[1].string());
        require(p.revisions.emplace(target, Revision{task.base,candidate.model,task.contract}).second,
                "immutable revision already exists");
        p.head = target;
        p.reports.emplace("revision/" + target, report + " revision=" + target);
        store.save(p);
        std::cout << "accepted revision=" << target << " parent=" << task.base << '\n' << report << '\n';
    }
    return 0;
}

int dispatch(const std::filesystem::path& path, const std::string& command, const Args& a) {
    if (command == "verify" || command == "init") {
        arity(a, 2);
        Bytes m = read_input(a[0]), c = read_input(a[1]);
        const auto verdict = judge(m, c);
        const auto report = describe_verdict(verdict, m, c);
        if (command == "verify" || !verdict.ok) {
            std::cout << report << '\n';
            return verdict.ok ? 0 : 2;
        }
        Store store(path);
        require(!store.exists(), "project already initialized");
        Project p;
        p.head = "R1";
        p.revisions.emplace("R1", Revision{"",m,c});
        p.reports.emplace("revision/R1", report + " revision=R1");
        store.save(p);
        std::cout << "accepted revision=R1\n" << report << '\n';
        return 0;
    }
    if (command == "ai-serve") {
        arity(a, 1);
        // The broker opens a short project transaction per request.
        return serve_development(path, identifier(a[0].string()));
    }
    Store store(path);
    Project p = store.load();
    if (command == "ai-open") {
        require(a.size() == 3 || a.size() == 4, "expected SESSION TASK PROVIDER [GOAL]");
        const auto session = identifier(a[0].string()), task = identifier(a[1].string());
        const auto provider = identifier(a[2].string());
        const auto goal = a.size() == 4 ? a[3].u8string() : "Make the scoped change satisfy the approved target contract.";
        open_development(p, session, task, provider, goal);
        store.save(p);
        std::cout << "session=" << session << " task=" << task << " provider=" << provider << '\n';
        return 0;
    }
    if (command == "ai-history" || command == "ai-replay") {
        arity(a, 1);
        const auto session = identifier(a[0].string());
        const auto result = command == "ai-history" ? development_history(p, session) : replay_development(p, session);
        std::cout << result << '\n';
        return result.rfind("ERROR", 0) == 0 ? 1 : 0;
    }
    if (command == "ai-admit") {
        arity(a, 3);
        const auto result = accept_development(p, identifier(a[0].string()), identifier(a[1].string()),
                                               identifier(a[2].string()));
        store.save(p);
        std::cout << result << '\n';
        return result.rfind("ERROR", 0) == 0 ? 1 : 0;
    }
    if (command == "boundary-review" || command == "boundary-approve")
        return boundary_change(command, a, p, store);
    if (command == "brief") {
        arity(a, 1);
        std::cout << request_text(p, identifier(a[0].string()), "");
    } else if (command == "head") {
        arity(a, 0);
        std::cout << "head=" << p.head << '\n';
    } else if (command == "inspect") {
        arity(a, 1);
        const std::string name = identifier(a[0].string());
        const auto& r = find_item(p.revisions, name, "revision");
        const auto m = decode_model(r.model);
        if (m.format == 1) std::cout << "model-format=1 meanings=undeclared\n";
        std::cout << "profile=1 revision=" << name << " parent=" << (r.parent.empty() ? "-" : r.parent)
                  << " initial=" << m.initial << '\n' << describe_model(m)
                  << describe_contract(decode_contract(r.contract, m)) << p.reports.at("revision/" + name) << '\n';
        const auto origin = p.reports.find("origin/" + name);
        if (origin != p.reports.end()) std::cout << origin->second << '\n';
        const auto approval = p.reports.find("boundary/" + name);
        if (approval != p.reports.end()) std::cout << approval->second;
    } else if (command == "task") {
        arity(a, 5);
        const std::string task = identifier(a[0].string()), base = identifier(a[1].string());
        require(base == p.head, "stale base");
        const auto m = decode_model(p.revisions.at(base).model);
        Bytes c = read_input(a[2]);
        (void)decode_contract(c, m);
        const int q = number(a[3].string(), 255), e = number(a[4].string(), 255);
        require(std::binary_search(m.Q.begin(), m.Q.end(), q) && std::binary_search(m.E.begin(), m.E.end(), e),
                "task scope outside boundary");
        require(p.tasks.emplace(task, Task{base,c,q,e}).second, "task already exists");
        store.save(p);
        std::cout << "task=" << task << " base=" << base << " contract=" << digest(c) << '\n';
    } else if (command == "propose") {
        arity(a, 2);
        const std::string name = identifier(a[0].string());
        Candidate candidate = apply_proposal(p, read_input(a[1]));
        require(p.candidates.emplace(name,std::move(candidate)).second, "immutable candidate already exists");
        store.save(p);
        std::cout << "candidate=" << name << '\n';
    } else if (command == "start" || command == "step" || command == "status" || command == "replay") {
        return run_command(command, a, p, store);
    } else if (command == "check" || command == "admit" || command == "challenge") {
        return review(command, a, p, store);
    } else if (command == "compare") {
        arity(a, 3);
        compare(p, identifier(a[0].string()), identifier(a[1].string()), a[2]);
    } else throw std::runtime_error("unknown command");
    return 0;
}
} // namespace

int wmain(int argc, wchar_t* argv[]) {
    // Pipes carry UTF-8 bytes. An attached Windows console also needs the matching code page.
    struct ConsoleEncoding {
        UINT prior = 0;
        ConsoleEncoding() {
            DWORD mode;
            if (GetConsoleMode(GetStdHandle(STD_OUTPUT_HANDLE), &mode)) {
                prior = GetConsoleOutputCP();
                SetConsoleOutputCP(CP_UTF8);
            }
        }
        ~ConsoleEncoding() { if (prior) { std::cout.flush(); SetConsoleOutputCP(prior); } }
    } encoding;
    try {
        if (argc == 2 && std::wstring(argv[1]) == L"--help") { std::cout << usage; return 0; }
        if (argc >= 2 && std::wstring(argv[1]) == L"--ai") {
            require(argc >= 4, "expected --ai ENDPOINT REQUEST");
            std::string request;
            for (int i = 3; i < argc; ++i) {
                if (i > 3) request += ' ';
                request += std::filesystem::path(argv[i]).u8string();
            }
            return call_development(std::filesystem::path(argv[2]).string(), request);
        }
        if (argc < 3) { std::cerr << usage; return 1; }
        Args args;
        for (int i = 3; i < argc; ++i) args.emplace_back(argv[i]);
        return dispatch(argv[1], std::filesystem::path(argv[2]).string(), args);
    } catch (const std::exception& e) {
        std::cerr << "error: " << e.what() << '\n';
        return 1;
    }
}
