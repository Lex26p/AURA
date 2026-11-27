#include "development.hpp"

#define NOMINMAX
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include <algorithm>
#include <climits>
#include <set>
#include <sstream>
#include <stdexcept>

namespace aura {
namespace {
using Text = std::string;

void require(bool ok, const Text& why) {
    if (!ok) throw std::runtime_error(why);
}

const Text& field(const Project& p, const Text& key) {
    const auto found = p.reports.find(key);
    require(found != p.reports.end(), "missing development record");
    return found->second;
}

Text prefix(const Text& session) { return "dev/session/" + identifier(session) + "/"; }

struct Session {
    Text name, path, task, provider, goal;
};

Session session_data(const Project& p, const Text& name) {
    const auto path = prefix(name);
    require(p.reports.count(path + "task") != 0, "unknown development session");
    return {name, path, field(p,path+"task"), field(p,path+"provider"), field(p,path+"goal")};
}

Text optional_field(const Project& p, const Text& key) {
    const auto found = p.reports.find(key);
    return found == p.reports.end() ? "none" : found->second;
}

Text event_path(const Session& s, int seq) {
    return s.path + "event/" + std::to_string(seq) + "/";
}

int event_count(const Project& p, const Session& s) {
    return number(field(p,s.path+"count"), INT_MAX - 1);
}

// Each part is an independent length-prefixed value in the project image.
// The owner and the validation outcome are supplied by the trusted dispatcher.
void append_event(Project& p, const Session& s, const Text& actor, const Text& previous_head,
                  const Text& request, const Text& response) {
    const int seq = event_count(p,s) + 1;
    const Text path = event_path(s, seq);
    p.reports.emplace(path+"actor",actor);
    p.reports.emplace(path+"head",previous_head);
    p.reports.emplace(path+"request",request);
    p.reports.emplace(path+"response",response);
    p.reports.at(s.path+"count") = std::to_string(seq);
}

std::vector<Text> words(const Text& line) {
    require(line.size() <= 4096, "request exceeds 4096 bytes");
    for (unsigned char byte : line)
        require(byte >= 0x20 && byte <= 0x7e, "request must be a single printable ASCII line");
    std::istringstream in(line);
    std::vector<Text> values;
    Text word;
    while (in >> word) values.push_back(word);
    require(!values.empty(), "empty request");
    return values;
}

void check_goal(const Text& goal) {
    require(!goal.empty() && goal.size() <= 512, "goal must contain 1..512 UTF-8 bytes");
    wchar_t decoded[512];
    const auto count = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, goal.data(),
                                           static_cast<int>(goal.size()), decoded, 512);
    require(count > 0, "invalid UTF-8 goal");
    bool visible = false;
    for (int i = 0; i < count; ++i) {
        auto ch = decoded[i];
        require(ch >= 0x20 && !(ch >= 0x7f && ch <= 0x9f) && ch != 0x2028 && ch != 0x2029,
                "goal must be a single line");
        if (ch != L' ') visible = true;
    }
    require(visible, "empty goal");
}

Text context(const Project& p,const Session& s) {
    const Task& task = p.tasks.at(s.task);
    const auto& base = p.revisions.at(task.base);
    const auto model = decode_model(base.model);
    const auto boundary = digest(boundary_identity(model));
    std::ostringstream out;
    out << "TASK session=" << s.name << " task=" << s.task << " base=" << task.base
        << " provider=" << s.provider << "\ngoal=" << s.goal
        << "\nprofile=1 model-format=" << model.format << "\nsource-model=" << digest(base.model)
        << "\nboundary=" << boundary << "\nbase-contract=" << digest(base.contract)
        << "\ntarget-contract=" << digest(task.contract) << "\nscope q=" << task.q << " event=" << task.e
        << "\n[B/S]\n" << describe_model(model);
    if (model.format == 1) out << "meanings=undeclared\n";
    out << "[base C]\n" << describe_contract(decode_contract(base.contract,model))
        << "[target C]\n" << describe_contract(decode_contract(task.contract,model))
        << "PROPOSE <new-request-id> " << boundary << " <q> <event> <old-o> <old-next> <new-o> <new-next>\n"
        << "Validation runs automatically. After a refusal use its witness and a fresh request ID. "
           "CHECK <candidate> verifies again. STATUS reads session state.";
    return out.str();
}

Text own_key(const Text& candidate) { return "dev/candidate/" + candidate; }

bool local_candidate(const Project& p, const Session& s, const Text& candidate) {
    const auto owner = p.reports.find(own_key(candidate));
    return owner != p.reports.end() && owner->second == s.name;
}

Text candidate_name(const Project& p,const Session& s,const Text& id) {
    const Text seed = s.name + "\n" + id;
    const Text stem = "ai-" + digest(Bytes(seed.begin(),seed.end())).substr(0,40);
    Text name = stem;
    for (unsigned suffix = 1; p.candidates.count(name); ++suffix)
        name = stem + "-" + std::to_string(suffix);
    return name;
}

Candidate materialize(const Project& p, const Session& s, const std::vector<Text>& w) {
    require(w.size() == 9, "expected PROPOSE id boundary q e old-o old-next new-o new-next");
    const auto& task = p.tasks.at(s.task);
    require(p.head == task.base, "stale base");
    const auto m = decode_model(p.revisions.at(task.base).model);
    require(w[2] == digest(boundary_identity(m)), "proposal boundary digest mismatch");
    std::ostringstream patch;
    patch << "AURA-PATCH " << m.format << "\ntask " << s.task << " base " << task.base;
    if (m.format == 2) patch << " boundary " << w[2];
    patch << "\nreplace";
    for (std::size_t i = 3; i < w.size(); ++i) patch << ' ' << number(w[i],255);
    const auto bytes = patch.str();
    return apply_proposal(p,Bytes(bytes.begin(),bytes.end()));
}

Text checked_response(const Project& p, const Text& name, const Verdict& v) {
    return Text("VERDICT status=") + (v.ok ? "valid" : "invalid") + " candidate=" + name +
           "\n" + checked_report(p,name,v);
}

Text check_owned(Project& p, const Session& s, const Text& name) {
    require(local_candidate(p,s,name), "candidate does not belong to session");
    const auto& candidate = p.candidates.at(name);
    const auto v = judge(candidate.model,p.tasks.at(s.task).contract);
    const Text response = checked_response(p,name,v);
    p.reports["candidate/"+name] = checked_report(p,name,v);
    return response;
}

Text submit(Project& p, const Session& s, const std::vector<Text>& w, const Text& raw) {
    require(w.size() >= 2, "missing proposal request ID");
    const Text id = identifier(w[1]);
    const Text receipt = s.path+"receipt/"+id+"/";
    const auto found = p.reports.find(receipt+"input");
    if (found != p.reports.end()) {
        require(found->second == raw, "request ID already used with different payload");
        return field(p,receipt+"reply");
    }

    Text response;
    try {
        require(!p.reports.count(s.path+"accepted"), "session already accepted");
        Candidate c = materialize(p,s,w);
        const auto v = judge(c.model,p.tasks.at(s.task).contract);
        const Text name = candidate_name(p,s,id);
        // Prepare the checker result before publishing any candidate-related fields.
        Project evidence;
        evidence.tasks.emplace(s.task,p.tasks.at(s.task));
        evidence.candidates.emplace(name,c);
        const Text report = checked_report(evidence,name,v);
        response = Text("VERDICT status=") + (v.ok ? "valid" : "invalid") + " candidate=" + name + "\n" + report;
        p.candidates.emplace(name,std::move(c));
        p.reports.emplace(own_key(name),s.name);
        p.reports.emplace("candidate/"+name,report);
        p.reports.emplace(receipt+"candidate",name);
        p.reports[s.path+"last-candidate"] = name;
    } catch (const std::runtime_error& error) {
        response = "ERROR " + Text(error.what());
    }
    p.reports.emplace(receipt+"input",raw);
    p.reports.emplace(receipt+"reply",response);
    return response;
}

Text route(Project& p,const Session& s,const Text& raw) {
    const auto w = words(raw);
    if (w[0] == "GET") {
        require(w.size() == 1, "GET takes no arguments");
        return context(p,s);
    }
    if (w[0] == "PROPOSE") return submit(p,s,w,raw);
    if (w[0] == "CHECK") {
        require(w.size() == 2, "expected CHECK candidate");
        return check_owned(p,s,identifier(w[1]));
    }
    if (w[0] == "STATUS") {
        require(w.size() == 1, "STATUS takes no arguments");
        return "STATUS session="+s.name+" task="+s.task+" base="+p.tasks.at(s.task).base+" head="+p.head+
               " provider="+s.provider+" last-candidate="+optional_field(p,s.path+"last-candidate")+
               " accepted="+optional_field(p,s.path+"accepted");
    }
    throw std::runtime_error("unsupported AI operation");
}
} // namespace

void open_development(Project& p, const std::string& session, const std::string& task_name,
                      const std::string& provider, const std::string& goal) {
    const Text path = prefix(session);
    identifier(task_name);
    identifier(provider);
    check_goal(goal);
    const auto task = p.tasks.find(task_name);
    require(task != p.tasks.end(), "unknown task");
    if (p.reports.count(path+"task")) {
        const auto existing = session_data(p,session);
        require(existing.task == task_name && existing.provider == provider && existing.goal == goal,
                "session already bound to different owner parameters");
        return;
    }
    require(p.head == task->second.base, "stale base");
    const Session s{session,path,task_name,provider,goal};
    const auto& base = p.revisions.at(task->second.base);
    const Text response = "opened session="+session+" task="+task_name+" provider="+provider+
        " base="+task->second.base+" source-model="+digest(base.model)+
        " base-contract="+digest(base.contract)+" target-contract="+digest(task->second.contract);
    p.reports.emplace(path+"task",task_name);
    p.reports.emplace(path+"provider",provider);
    p.reports.emplace(path+"goal",goal);
    p.reports.emplace(path+"count","0");
    append_event(p,s,"owner",p.head,"OPEN "+session+" "+task_name+" "+provider+"\ngoal="+goal,response);
}

std::string development_request(Project& p, const std::string& session, const std::string& request) {
    const Session s = session_data(p,session);
    Text response;
    try {
        response = route(p,s,request);
    } catch (const std::runtime_error& error) {
        response = "ERROR " + Text(error.what());
    }
    append_event(p,s,"provider",p.head,request,response);
    return response;
}

std::string development_history(const Project& p, const std::string& session) {
    const Session s = session_data(p,session);
    const int count = event_count(p,s);
    std::ostringstream out;
    out << "HISTORY session=" << s.name << " task=" << s.task << " base=" << p.tasks.at(s.task).base
        << " provider=" << s.provider << " events=" << count << '\n';
    for (int i = 1; i <= count; ++i) {
        const auto path = event_path(s,i);
        const auto& request = field(p,path+"request");
        const auto& response = field(p,path+"response");
        out << "event=" << i << " actor=" << field(p,path+"actor") << " provider=" << s.provider
            << " head=" << field(p,path+"head") << "\nrequest-bytes=" << request.size() << '\n'
            << request << "\nresponse-bytes=" << response.size() << '\n' << response << '\n';
    }
    return out.str();
}

bool development_candidate(const Project& p, const std::string& candidate) {
    return p.reports.count(own_key(candidate)) != 0;
}

std::string accept_development(Project& p, const std::string& session,
                               const std::string& candidate, const std::string& newrev) {
    const Session s = session_data(p,session);
    const auto& task = p.tasks.at(s.task);
    const Text old_head = p.head;
    Text response;
    try {
        identifier(candidate);
        identifier(newrev);
        require(local_candidate(p,s,candidate), "candidate does not belong to session");
        if (p.reports.count(s.path+"accepted")) {
            require(field(p,s.path+"accepted") == newrev && field(p,s.path+"accepted-candidate") == candidate,
                    "session already accepted");
            response = field(p,s.path+"accepted-reply");
        } else {
            require(p.head == task.base, "stale base");
            const auto& c = p.candidates.at(candidate);
            require(c.task == s.task,"candidate task mismatch");
            const auto v = judge(c.model,task.contract);
            const Text report = checked_report(p,candidate,v);
            require(v.ok, "candidate violates target contract: "+report);
            require(field(p,"candidate/"+candidate) == report, "verdict does not match candidate");
            require(!p.revisions.count(newrev), "immutable revision already exists");
            const Text origin = "session="+session+" provider="+s.provider+" candidate="+candidate+
                                " task="+s.task+" base="+task.base+" authority=owner";
            response = "accepted revision="+newrev+" parent="+task.base+" candidate="+candidate+
                       " session="+session+"\n"+report;
            p.revisions.emplace(newrev,Revision{task.base,c.model,task.contract});
            p.reports.emplace("revision/"+newrev,report+" revision="+newrev);
            p.reports.emplace("origin/"+newrev,origin);
            p.reports.emplace(s.path+"accepted",newrev);
            p.reports.emplace(s.path+"accepted-candidate",candidate);
            p.reports.emplace(s.path+"accepted-reply",response);
            p.head = newrev;
        }
    } catch (const std::runtime_error& error) {
        response = "ERROR " + Text(error.what());
    }
    append_event(p,s,"owner",old_head,"ACCEPT "+candidate+" "+newrev,response);
    return response;
}

std::string replay_development(const Project& p, const std::string& session) {
    const Session s = session_data(p,session);
    const Task& task = p.tasks.at(s.task);
    // Recreate only the authorized base and task. The current head may have advanced.
    Project base;
    base.head = task.base;
    base.tasks.emplace(s.task,task);
    base.revisions.emplace(task.base,p.revisions.at(task.base));
    std::set<Text> verified;
    bool admission_seen = false;
    const int count = event_count(p,s);
    for (int i = 1; i <= count; ++i) {
        const Text path = event_path(s,i);
        const auto& actor = field(p,path+"actor");
        const auto& request = field(p,path+"request");
        const auto& response = field(p,path+"response");
        if (actor == "provider" && response.compare(0,15,"VERDICT status=") == 0) {
            const auto w = words(request);
            if (w[0] == "CHECK") {
                require(w.size() == 2 && verified.count(w[1]), "replay: unknown checked candidate");
                const auto& c = p.candidates.at(w[1]);
                const auto v = judge(c.model,task.contract);
                require(checked_response(p,w[1],v) == response, "replay: different requested verdict");
                continue;
            }
            require(w[0] == "PROPOSE" && w.size() == 9, "replay: missing proposal");
            const Text receipt = s.path+"receipt/"+identifier(w[1])+"/";
            const Text& name = field(p,receipt+"candidate");
            require(field(p,receipt+"input") == request && field(p,receipt+"reply") == response,
                    "replay: recorded request or reply differs");
            require(local_candidate(p,s,name), "replay: candidate belongs to another session");
            const Candidate c = materialize(base,s,w);
            const auto& stored = p.candidates.at(name);
            require(stored.task == c.task && stored.model == c.model, "replay: different candidate");
            const auto v = judge(c.model,task.contract);
            require(checked_response(p,name,v) == response &&
                    checked_report(p,name,v) == field(p,"candidate/"+name),
                    "replay: different automatic verdict");
            verified.insert(name);
        } else if (actor == "owner" && response.compare(0,18,"accepted revision=") == 0) {
            const auto w = words(request);
            require(w.size() == 3 && w[0] == "ACCEPT" && verified.count(w[1]), "replay: unknown admitted candidate");
            const auto& c = p.candidates.at(w[1]);
            const auto& r = p.revisions.at(w[2]);
            require(w[2] == field(p,s.path+"accepted") && w[1] == field(p,s.path+"accepted-candidate") &&
                    r.parent == task.base && r.model == c.model && r.contract == task.contract,
                    "replay: different accepted revision");
            const auto v = judge(r.model,r.contract);
            const Text report = checked_report(p,w[1],v);
            require(v.ok && field(p,"revision/"+w[2]) == report+" revision="+w[2] &&
                    response == "accepted revision="+w[2]+" parent="+task.base+" candidate="+w[1]+
                                " session="+session+"\n"+report, "replay: different admission verdict");
            admission_seen = true;
        }
    }
    for (const auto& item : p.candidates) {
        if (local_candidate(p,s,item.first)) require(verified.count(item.first) != 0,"replay: missing submitted change");
    }
    require(admission_seen == (p.reports.count(s.path+"accepted") != 0), "replay: missing admission");
    return "replay=match session="+session+" candidates="+std::to_string(verified.size())+
           " revisions="+std::to_string(static_cast<int>(admission_seen));
}
} // namespace aura
