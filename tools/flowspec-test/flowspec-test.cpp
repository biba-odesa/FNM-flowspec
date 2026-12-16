#include "gobgp.grpc.pb.h"
#include "gobgp_v4.grpc.pb.h"

#include <grpcpp/grpcpp.h>
#include <arpa/inet.h>
#include <charconv>
#include <sys/file.h>
#include <fcntl.h>
#include <unistd.h>

#include <array>
#include <algorithm>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {
#ifndef FLOWSPEC_TEST_PORT
#define FLOWSPEC_TEST_PORT "50051"
#endif
const char* endpoint = "127.0.0.1:" FLOWSPEC_TEST_PORT;
const std::array<std::string, 2> names{"TCP", "UDP"};
const std::string origin("\x40\x01\x01\x02", 4);
const std::string carrier("\x40\x03\x04\x00\x00\x00\x00", 7);
const std::string redirect("\xc0\x10\x08\x01\x0c\xac\x14\x42\x03\x00\x00", 11);
using State = std::array<std::string, 2>;
struct Rule {
    std::string nlri;
    std::string redirect;
    std::string name;
};

std::string nlri(size_t i) {
    return std::string("\x09\x01\x20\xc3\x8a\x43\xe7\x03\x81", 9) + (i == 0 ? '\x06' : '\x11');
}

template <typename Family>
void set_family(Family* family) {
    family->set_afi(Family::AFI_IP);
    family->set_safi(Family::SAFI_FLOW_SPEC_UNICAST);
}

Rule manual_rule(std::string destination, const std::string& match, const std::string& next_hop) {
    if (destination.size() >= 3 && destination.substr(destination.size() - 3) == "/32") {
        destination.resize(destination.size() - 3);
    }
    in_addr dst{}, hop{};
    if (inet_pton(AF_INET, destination.c_str(), &dst) != 1 ||
        inet_pton(AF_INET, next_hop.c_str(), &hop) != 1 || hop.s_addr == 0) {
        throw std::runtime_error("Expected an IPv4 destination (/32) and a nonzero IPv4 redirect address");
    }

    const auto eq = match.find('=');
    const auto protocol = match.substr(0, eq);
    const int ipproto = protocol == "icmp" ? 1 : protocol == "tcp" ? 6 : protocol == "udp" ? 17 : 0;
    if (ipproto == 0 || (ipproto == 1 && eq != std::string::npos)) {
        throw std::runtime_error("Expected icmp, tcp=PORT, udp=PORT, tcp=any or udp=any");
    }

    std::string body("\x01\x20", 2);
    body.append(reinterpret_cast<const char*>(&dst.s_addr), 4);
    body.append("\x03\x81", 2);
    body += static_cast<char>(ipproto);
    if (ipproto != 1) {
        if (eq == std::string::npos) {
            throw std::runtime_error("Specify an explicit destination port or =any");
        }
        const auto value = match.substr(eq + 1);
        if (value != "any") {
            unsigned port = 0;
            const auto end = value.data() + value.size();
            const auto parsed = std::from_chars(value.data(), end, port);
            if (parsed.ec != std::errc{} || parsed.ptr != end || port == 0 || port > 65535) {
                throw std::runtime_error("Destination port must be 1..65535 or any");
            }
            body.append("\x05\x91", 2);
            body += static_cast<char>(port >> 8);
            body += static_cast<char>(port & 0xff);
        }
    }
    auto attr = redirect;
    attr.replace(5, 4, reinterpret_cast<const char*>(&hop.s_addr), 4);
    return {static_cast<char>(body.size()) + body, attr, destination + "/32 " + match + " -> " + next_hop};
}

apipb::AddPathRequest add_request(const Rule& rule) {
    apipb::AddPathRequest request;
    request.set_table_type(apipb::GLOBAL);
    auto* path = request.mutable_path();
    set_family(path->mutable_family());
    path->set_nlri_binary(rule.nlri);
    for (const auto* attr : {&origin, &carrier, &rule.redirect}) {
        path->add_pattrs_binary(*attr);
    }
    return request;
}

std::string hex(const std::string& bytes) {
    std::ostringstream out;
    for (unsigned char byte : bytes) {
        out << std::hex << std::setw(2) << std::setfill('0') << static_cast<unsigned>(byte);
    }
    return out.str();
}

std::string unhex(const std::string& value) {
    if (value.size() % 2 != 0 || value.find_first_not_of("0123456789abcdef") != std::string::npos) {
        throw std::runtime_error("Invalid hex in local state");
    }
    std::string bytes;
    for (size_t i = 0; i < value.size(); i += 2) {
        bytes += static_cast<char>(std::stoul(value.substr(i, 2), nullptr, 16));
    }
    return bytes;
}

std::string decode_uuid(const std::string& value) {
    if (value.size() != 32 || value == std::string(32, '0')) {
        throw std::runtime_error("Invalid UUID in local state");
    }
    return unhex(value);
}

Rule rule_from_filename(const std::string& filename) {
    const auto separator = filename.find('-', 5);
    if (separator == std::string::npos || filename.size() != separator + 1 + 22 + 5 ||
        (separator != 25 && separator != 33)) {
        throw std::runtime_error("Invalid rule state filename: " + filename);
    }
    const auto match = unhex(filename.substr(5, separator - 5));
    const auto attr = unhex(filename.substr(separator + 1, 22));
    auto ipv4 = [](const char* bytes) {
        char address[INET_ADDRSTRLEN];
        if (!inet_ntop(AF_INET, bytes, address, sizeof(address))) {
            throw std::runtime_error("Could not format saved IPv4 address");
        }
        return std::string(address);
    };
    std::string selector;
    switch (match[9]) {
        case 1: selector = "icmp"; break;
        case 6: selector = "tcp"; break;
        case 17: selector = "udp"; break;
        default: throw std::runtime_error("Invalid protocol in rule state filename: " + filename);
    }
    if (match[9] != 1) {
        selector += "=";
        if (match.size() == 14) {
            const unsigned hi = static_cast<unsigned char>(match[12]);
            const unsigned lo = static_cast<unsigned char>(match[13]);
            selector += std::to_string((hi << 8) | lo);
        } else {
            selector += "any";
        }
    }
    const auto rule = manual_rule(ipv4(match.data() + 3), selector, ipv4(attr.data() + 5));
    if (rule.nlri != match || rule.redirect != attr) {
        throw std::runtime_error("Invalid wire data in rule state filename: " + filename);
    }
    return rule;
}

apipb::DeletePathRequest delete_request(const std::string& value) {
    apipb::DeletePathRequest request;
    request.set_table_type(apipb::GLOBAL);
    request.set_uuid(decode_uuid(value));
    return request;
}

State load(const std::filesystem::path& path) {
    if (!std::filesystem::exists(path)) {
        return {"-", "-"};
    }
    std::ifstream in(path);
    State state;
    std::string extra;
    if (!(in >> state[0] >> state[1]) || (in >> extra) || !in.eof()) {
        throw std::runtime_error("Unreadable or malformed state file");
    }
    for (const auto& value : state) {
        if (value != "-" && value != "pending") {
            decode_uuid(value);
        }
    }
    if (state[0] == state[1] && state[0] != "-" && state[0] != "pending") {
        throw std::runtime_error("Duplicate UUID in local state");
    }
    return state;
}

void save(const std::filesystem::path& path, const State& state) {
    auto temporary = path;
    temporary += ".new";
    std::ofstream out(temporary, std::ios::trunc);
    out << state[0] << '\n' << state[1] << '\n';
    out.close();
    if (!out) {
        throw std::runtime_error("Could not write local state");
    }
    std::filesystem::rename(temporary, path);
}

auto rpc_deadline() {
    return std::chrono::system_clock::now() + std::chrono::seconds(10);
}

std::string rpc_error(const grpc::Status& status) {
    return std::to_string(status.error_code()) + " " + status.error_message();
}

struct Presence {
    bool same_nlri = false;
    bool same_action = false;
};

// Normalize single-byte destination-port equality to the project encoder's two-byte form.
std::string normalize_nlri(const std::string& nlri_bytes) {
    if (nlri_bytes.size() == 13 && nlri_bytes[0] == '\x0c' &&
        nlri_bytes[10] == '\x05' && nlri_bytes[11] == '\x81') {
        auto normalized = nlri_bytes;
        normalized[0] = '\x0d';
        normalized[11] = '\x91';
        normalized.insert(12, 1, '\x00');
        return normalized;
    }
    return nlri_bytes;
}

template <typename Response, typename Stub, typename Request>
grpc::Status list_paths(Stub& stub, Request& request, const std::vector<Rule>& rules,
                        std::vector<Presence>& found, std::chrono::system_clock::time_point deadline) {
    set_family(request.mutable_family());
    request.set_enable_nlri_binary(true);
    request.set_enable_attribute_binary(true);
    request.set_enable_only_binary(true);
    grpc::ClientContext ctx;
    ctx.set_deadline(deadline);
    auto reader = stub.ListPath(&ctx, request);
    Response response;
    while (reader->Read(&response)) {
        for (const auto& path : response.destination().paths()) {
            if (path.nlri_binary().empty()) {
                ctx.TryCancel();
                reader->Finish();
                throw std::runtime_error("ListPath did not return binary NLRI");
            }
            const auto key = normalize_nlri(path.nlri_binary());
            for (size_t i = 0; i < rules.size(); ++i) {
                if (key != rules[i].nlri) {
                    continue;
                }
                found[i].same_nlri = true;
                for (const auto& attr : path.pattrs_binary()) {
                    found[i].same_action |= (attr == rules[i].redirect);
                }
            }
        }
    }
    return reader->Finish();
}

class Client {
public:
    Client() {
        auto channel = grpc::CreateChannel(endpoint, grpc::InsecureChannelCredentials());
        v4 = api::GoBgpService::NewStub(channel);
        v3 = apipb::GobgpApi::NewStub(channel);
    }

    std::vector<Presence> list(const std::vector<Rule>& rules) {
        std::vector<Presence> found(rules.size());
        const auto deadline = rpc_deadline();
        api::ListPathRequest request;
        request.set_table_type(api::TABLE_TYPE_GLOBAL);
        auto status = list_paths<api::ListPathResponse>(*v4, request, rules, found, deadline);
        if (status.error_code() == grpc::StatusCode::UNIMPLEMENTED) {
            found.assign(rules.size(), {});
            apipb::ListPathRequest legacy;
            legacy.set_table_type(apipb::GLOBAL);
            status = list_paths<apipb::ListPathResponse>(*v3, legacy, rules, found, deadline);
        }
        if (!status.ok()) {
            throw std::runtime_error("ListPath: " + rpc_error(status));
        }
        return found;
    }

    grpc::Status add(const Rule& rule, std::string& uuid) {
        const auto deadline = rpc_deadline();
        const auto legacy = add_request(rule);
        api::AddPathRequest request;
        request.set_table_type(api::TABLE_TYPE_GLOBAL);
        auto* path = request.mutable_path();
        set_family(path->mutable_family());
        path->set_nlri_binary(legacy.path().nlri_binary());
        *path->mutable_pattrs_binary() = legacy.path().pattrs_binary();
        grpc::ClientContext context_v4;
        context_v4.set_deadline(deadline);
        api::AddPathResponse response;
        auto status = v4->AddPath(&context_v4, request, &response);
        if (status.error_code() != grpc::StatusCode::UNIMPLEMENTED) {
            if (status.ok()) uuid = response.uuid();
            return status;
        }
        grpc::ClientContext context_v3;
        context_v3.set_deadline(deadline);
        apipb::AddPathResponse response_v3;
        status = v3->AddPath(&context_v3, legacy, &response_v3);
        if (status.ok()) uuid = response_v3.uuid();
        return status;
    }

    grpc::Status withdraw(const std::string& uuid) {
        const auto deadline = rpc_deadline();
        const auto legacy = delete_request(uuid);
        api::DeletePathRequest request;
        request.set_table_type(api::TABLE_TYPE_GLOBAL);
        request.set_uuid(legacy.uuid());
        grpc::ClientContext context_v4;
        context_v4.set_deadline(deadline);
        api::DeletePathResponse response;
        const auto status = v4->DeletePath(&context_v4, request, &response);
        if (status.error_code() != grpc::StatusCode::UNIMPLEMENTED) return status;
        grpc::ClientContext context_v3;
        context_v3.set_deadline(deadline);
        google::protobuf::Empty response_v3;
        return v3->DeletePath(&context_v3, legacy, &response_v3);
    }

private:
    std::unique_ptr<api::GoBgpService::Stub> v4;
    std::unique_ptr<apipb::GobgpApi::Stub> v3;
};

void show_status(const std::vector<Rule>& rules, const std::vector<std::string>& uuids,
                 const std::vector<Presence>& found) {
    for (size_t i = 0; i < rules.size(); ++i) {
        std::cout << rules[i].name << " LOCAL_UUID=" << uuids[i] << " RIB="
                  << (found[i].same_action ? "matching redirect" :
                      found[i].same_nlri ? "same NLRI, different attributes" : "absent") << '\n';
    }
}

int status_all(const std::filesystem::path& dir, const std::vector<Rule>& legacy) {
    std::vector<Rule> rules;
    std::vector<std::string> uuids;
    const auto original = load(dir / "flowspec-test.uuids");
    for (size_t i = 0; i < legacy.size(); ++i) {
        if (original[i] != "-") {
            rules.push_back(legacy[i]);
            uuids.push_back(original[i]);
        }
    }
    std::vector<std::filesystem::path> files;
    for (const auto& entry : std::filesystem::directory_iterator(dir)) {
        const auto name = entry.path().filename().string();
        if (name.rfind("rule-", 0) == 0 && entry.path().extension() == ".uuid") {
            files.push_back(entry.path());
        }
    }
    std::sort(files.begin(), files.end());
    for (const auto& file : files) {
        const auto state = load(file);
        if (state[1] != "-") {
            throw std::runtime_error("Unexpected second entry in " + file.filename().string());
        }
        if (state[0] != "-") {
            rules.push_back(rule_from_filename(file.filename().string()));
            uuids.push_back(state[0]);
        }
    }
    if (rules.empty()) {
        std::cout << "No locally tracked FlowSpec rules\n";
        return 0;
    }
    Client api;
    show_status(rules, uuids, api.list(rules));
    return 0;
}

int run(const std::string& command, const std::filesystem::path& file, const std::vector<Rule>& rules) {
    State state = load(file);
    if (rules.size() == 1 && state[1] != "-") {
        throw std::runtime_error("Unexpected second entry in single-rule state");
    }
    if (command == "announce" && (state[0] != "-" || state[1] != "-")) {
        throw std::runtime_error("A previous run owns UUIDs or has an uncertain ADD; check status first");
    }
    Client api;
    if (command == "announce" || command == "status") {
        const auto found = api.list(rules);
        if (command == "status") {
            show_status(rules, {state.begin(), state.begin() + rules.size()}, found);
            return 0;
        }
        if (std::any_of(found.begin(), found.end(), [](const Presence& item) { return item.same_nlri; })) {
            throw std::runtime_error("A target NLRI already exists in the RIB; no AddPath was sent");
        }

        for (size_t i = 0; i < rules.size(); ++i) {
            state[i] = "pending";
            save(file, state);
            std::string uuid_bytes;
            const auto status = api.add(rules[i], uuid_bytes);
            if (!status.ok()) {
                throw std::runtime_error(rules[i].name + " AddPath: " + rpc_error(status) +
                                         "; no UUID received, pending retained");
            }
            const auto uuid = hex(uuid_bytes);
            decode_uuid(uuid);
            std::cout << rules[i].name << " AddPath UUID=" << uuid << std::endl;
            state[i] = uuid;
            save(file, state);
        }
        return 0;
    }

    bool unresolved = false;
    for (size_t i = 0; i < rules.size(); ++i) {
        if (state[i] == "-") {
            continue;
        }
        if (state[i] == "pending") {
            std::cerr << rules[i].name << ": no UUID available; skipped\n";
            unresolved = true;
            continue;
        }
        const auto status = api.withdraw(state[i]);
        if (!status.ok()) {
            std::cerr << rules[i].name << " DeletePath UUID=" << state[i] << ": " << rpc_error(status) << '\n';
            unresolved = true;
            continue;
        }
        std::cout << rules[i].name << " DeletePath UUID=" << state[i] << " OK" << std::endl;
        state[i] = "-";
        save(file, state);
    }
    return unresolved ? 1 : 0;
}

void self_test() {
    for (size_t i = 0; i < names.size(); ++i) {
        const auto request = add_request({nlri(i), redirect, names[i]});
        const auto& path = request.path();
        if (request.table_type() != apipb::GLOBAL || !request.vrf_id().empty() ||
            path.family().afi() != 1 || path.family().safi() != 133 ||
            hex(path.nlri_binary()) != (i == 0 ? "090120c38a43e7038106" : "090120c38a43e7038111") ||
            path.pattrs_binary_size() != 3 || hex(path.pattrs_binary(0)) != "40010102" ||
            hex(path.pattrs_binary(1)) != "40030400000000" ||
            hex(path.pattrs_binary(2)) != "c01008010cac1442030000") {
            throw std::runtime_error("Unexpected AddPath wire format");
        }
    }
    for (const auto& pair : {std::pair{"icmp", "090120c38a43e7038101"},
                            std::pair{"tcp=8080", "0d0120c38a43e703810605911f90"},
                            std::pair{"udp=123", "0d0120c38a43e70381110591007b"},
                            std::pair{"udp=any", "090120c38a43e7038111"}}) {
        const auto rule = manual_rule("195.138.67.231/32", pair.first, "172.20.66.3");
        if (hex(rule.nlri) != pair.second || rule.redirect != redirect) {
            throw std::runtime_error("Unexpected manual rule wire format");
        }
        const auto restored = rule_from_filename("rule-" + hex(rule.nlri) + "-" + hex(rule.redirect) + ".uuid");
        if (restored.name != rule.name || restored.nlri != rule.nlri || restored.redirect != rule.redirect) {
            throw std::runtime_error("Could not reconstruct manual rule for status");
        }
    }
    const std::string uuid = "000102030405060708090a0b0c0d0e0f";
    const auto request = delete_request(uuid);
    if (hex(request.uuid()) != uuid || request.has_path() || request.has_family() ||
        request.table_type() != apipb::GLOBAL || !request.vrf_id().empty()) {
        throw std::runtime_error("Unexpected DeletePath request");
    }
    std::cout << "Offline self-test passed\n";
}
} // namespace

int main(int argc, char** argv) {
    const std::string command = argc >= 2 ? argv[1] : "";
    try {
        if (command == "--self-test" && argc == 2) {
            self_test();
            return 0;
        }
        if ((argc != 2 && argc != 5) || (command != "announce" && command != "status" && command != "withdraw")) {
            std::cerr << "Usage: flowspec-test {announce|status|withdraw} [DESTINATION MATCH REDIRECT_IPV4]\n";
            return 2;
        }
        const auto dir = std::filesystem::canonical("/proc/self/exe").parent_path();
        const auto lock_path = dir / "flowspec-test.lock";
        // The lock remains held until process exit.
        const int lock = open(lock_path.c_str(), O_CREAT | O_RDWR | O_CLOEXEC, 0600);
        if (lock < 0 || flock(lock, LOCK_EX | LOCK_NB) < 0) {
            throw std::runtime_error("Cannot acquire local state lock");
        }
        if (argc == 5) {
            const auto rule = manual_rule(argv[2], argv[3], argv[4]);
            return run(command, dir / ("rule-" + hex(rule.nlri) + "-" + hex(rule.redirect) + ".uuid"), {rule});
        }
        const std::vector<Rule> legacy{{nlri(0), redirect, "TCP 195.138.67.231/32 -> 172.20.66.3"},
                                       {nlri(1), redirect, "UDP 195.138.67.231/32 -> 172.20.66.3"}};
        if (command == "status") {
            return status_all(dir, legacy);
        }
        return run(command, dir / "flowspec-test.uuids", legacy);
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
