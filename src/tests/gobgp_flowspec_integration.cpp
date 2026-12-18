#include "../fastnetmon_types.hpp"
#include "../actions/gobgp_flowspec_rule_builder.hpp"
#include "../gobgp_client/gobgp_client.hpp"
#include "../actions/gobgp_flowspec_symmetric.hpp"
#include "../actions/gobgp_log_formatter.hpp"
#include "../all_logcpp_libraries.hpp"
#include <grpcpp/grpcpp.h>
#include <iostream>
#include <stdexcept>
#include <arpa/inet.h>

log4cpp::Category& logger = log4cpp::Category::getRoot();

// Run only through the isolated network namespace test launcher.
int main() {
    GrpcClient client(grpc::CreateChannel("127.0.0.1:55051", grpc::InsecureChannelCredentials()));
    gobgp_flowspec_symmetric_t state;
    gobgp_flowspec_action_settings_t settings;
    settings.fallback = bgp_flow_spec_action_types_t::FLOW_SPEC_ACTION_REDIRECT;
    settings.redirect_ipv4 = inet_addr("192.0.2.20");
    settings.symmetric_tcp_ipv4 = settings.symmetric_udp_ipv4 = settings.symmetric_default_ipv4 = inet_addr("192.0.2.21");
    bool active = true;
    uint32_t victim = inet_addr("192.0.2.10");
    auto now = std::chrono::steady_clock::now();
    using action = bgp_flow_spec_action_types_t;
    auto transport = gobgp_flowspec_symmetric_t::transport_t{
        [&](const auto& rule) { return client.HasFlowSpecIPv4(rule); },
        [&](const auto& rule, auto& uuid) { return client.AnnounceFlowSpecIPv4(rule, uuid); },
        [&](const auto& uuid) { return client.WithdrawFlowSpecIPv4(uuid); },
        [&] { return client.LastError(); }
    };
    auto report = [](const auto& status, const auto& rule, const auto& uuid) {
        std::cout << status << " " << format_gobgp_flowspec_rule(rule) << " " << format_gobgp_uuid_as_hex(uuid) << "\n";
    };
    auto tick = [&] {
        state.tick(transport, [&] { return active; }, report, now);
        now += std::chrono::seconds(31);
    };
    auto add = [&](unsigned protocol, std::optional<uint16_t> port, bool escalation = false) {
        attack_details_t attack;
        attack.attack_protocol = protocol;
        auto rule = build_gobgp_flowspec_ipv4_rule(victim, attack, settings, port);
        auto reverse = build_gobgp_flowspec_reverse_rule(rule, settings);
        gobgp_flowspec_rule_key_t key;
        if (!build_gobgp_flowspec_rule_key(rule, key) || !state.add_rule(key, rule, reverse, escalation))
            throw std::runtime_error("rule rejected");
        tick();
        if (client.HasFlowSpecIPv4(rule) != true || (reverse && client.HasFlowSpecIPv4(*reverse) != true))
            throw std::runtime_error("rule absent");
    };
    add(6, 80);
    add(17, 53);
    add(6, std::nullopt, true);
    tick();
    add(0, std::nullopt);
    settings.icmp = action::FLOW_SPEC_ACTION_DISCARD;
    add(1, std::nullopt);
    settings.fallback = action::FLOW_SPEC_ACTION_REDIRECT_VRF;
    settings.redirect_rt_as = 65666;
    settings.redirect_rt_value = 666;
    victim = inet_addr("192.0.2.11");
    add(17, 53);
    // An injected forward RPC failure exercises real reverse installation,
    // discard installation and UUID cleanup without disturbing the daemon.
    victim = inet_addr("192.0.2.12");
    settings.fallback = action::FLOW_SPEC_ACTION_REDIRECT;
    transport.add = [&](const flow_spec_rule_t& rule, std::string& uuid) {
        if (rule.destination_subnet_ipv4_used && rule.get_action().get_type() == action::FLOW_SPEC_ACTION_REDIRECT)
            return false;
        return client.AnnounceFlowSpecIPv4(rule, uuid);
    };
    attack_details_t attack;
    attack.attack_protocol = 6;
    auto forward = build_gobgp_flowspec_ipv4_rule(victim, attack, settings, 443);
    auto reverse = build_gobgp_flowspec_reverse_rule(forward, settings);
    gobgp_flowspec_rule_key_t key;
    if (!build_gobgp_flowspec_rule_key(forward, key) || !state.add_rule(key, forward, reverse, false))
        throw std::runtime_error("fallback test rule rejected");
    tick();
    tick();
    const auto& fallback = state.rules().at(key);
    if (!fallback.confirmed || !fallback.fallback || fallback.reverse ||
        fallback.forward.rule.get_action().get_type() != action::FLOW_SPEC_ACTION_DISCARD ||
        client.HasFlowSpecIPv4(fallback.forward.rule) != true || client.HasFlowSpecIPv4(*reverse) != false)
        throw std::runtime_error("fallback not installed or reverse not cleaned");
    active = false;
    tick();
    if (!state.empty()) throw std::runtime_error("cleanup incomplete");
}
