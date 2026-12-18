#include "gobgp_flowspec_rule_builder.hpp"
#ifdef _WIN32
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#endif

#include <charconv>

namespace {

bool parse_uint32_strict(const std::string& value, uint32_t& parsed_value) {
    if (value.empty()) {
        return false;
    }

    const char* begin = value.data();
    const char* end   = begin + value.size();
    const std::from_chars_result result = std::from_chars(begin, end, parsed_value);
    return result.ec == std::errc{} && result.ptr == end;
}

} // namespace

bool parse_gobgp_flowspec_action(const std::string& action_name, bgp_flow_spec_action_types_t& action_type) {
    if (action_name == "redirect") {
        action_type = bgp_flow_spec_action_types_t::FLOW_SPEC_ACTION_REDIRECT;
        return true;
    }

    if (action_name == "discard") {
        action_type = bgp_flow_spec_action_types_t::FLOW_SPEC_ACTION_DISCARD;
        return true;
    }

    if (action_name == "redirect-vrf") {
        action_type = bgp_flow_spec_action_types_t::FLOW_SPEC_ACTION_REDIRECT_VRF;
        return true;
    }

    return false;
}

bool parse_gobgp_flowspec_redirect_rt(const std::string& route_target, uint32_t& asn, uint32_t& value) {
    const size_t separator = route_target.find(':');
    if (separator == std::string::npos || separator != route_target.rfind(':')) {
        return false;
    }

    if (!parse_uint32_strict(route_target.substr(0, separator), asn)
        || !parse_uint32_strict(route_target.substr(separator + 1), value)) {
        return false;
    }

    // RFC 7674 uses the AS-4byte format for ASNs above 65535, whose value field is two octets.
    return asn <= UINT16_MAX || value <= UINT16_MAX;
}

namespace {

bgp_flow_spec_action_types_t effective_action(const gobgp_flowspec_action_settings_t& settings,
                                             unsigned int protocol) {
    switch (protocol) {
    case static_cast<unsigned int>(ip_protocol_t::TCP):
        return settings.tcp.value_or(settings.fallback);
    case static_cast<unsigned int>(ip_protocol_t::UDP):
        return settings.udp.value_or(settings.fallback);
    case static_cast<unsigned int>(ip_protocol_t::ICMP):
        return settings.icmp.value_or(settings.fallback);
    default:
        return settings.fallback;
    }
}

} // namespace

bool parse_gobgp_flowspec_action_settings(const configuration_map_t& options,
                                         bool flowspec_enabled,
                                         gobgp_flowspec_action_settings_t& settings,
                                         std::string& error) {
    using action_t = bgp_flow_spec_action_types_t;
    gobgp_flowspec_action_settings_t parsed;
    std::optional<action_t> fallback;
    const auto read_action = [&](const char* key, std::optional<action_t>& result) {
        const auto option = options.find(key);
        if (option == options.end()) {
            return true;
        }
        action_t action;
        if (!parse_gobgp_flowspec_action(option->second, action)) {
            error = std::string(key) + " must be discard, redirect, or redirect-vrf";
            return false;
        }
        result = action;
        return true;
    };

    if (!read_action("gobgp_flowspec_action", fallback) ||
        !read_action("gobgp_flowspec_action_tcp", parsed.tcp) ||
        !read_action("gobgp_flowspec_action_udp", parsed.udp) ||
        !read_action("gobgp_flowspec_action_icmp", parsed.icmp)) {
        return false;
    }
    parsed.fallback = fallback.value_or(parsed.fallback);

    // The fallback remains effective for destination-only rules even with all three overrides.
    const auto uses = [&](action_t action) {
        return parsed.fallback == action || parsed.tcp == action || parsed.udp == action || parsed.icmp == action;
    };
    if (flowspec_enabled && uses(action_t::FLOW_SPEC_ACTION_REDIRECT)) {
        const auto target = options.find("gobgp_flowspec_redirect_ipv4");
        struct in_addr address{};
        if (target == options.end() || target->second.find('\0') != std::string::npos ||
            inet_pton(AF_INET, target->second.c_str(), &address) != 1 || address.s_addr == 0) {
            error = "FlowSpec redirect requires a valid nonzero gobgp_flowspec_redirect_ipv4";
            return false;
        }
        parsed.redirect_ipv4 = address.s_addr;
    }
    if (flowspec_enabled && uses(action_t::FLOW_SPEC_ACTION_REDIRECT_VRF)) {
        const auto target = options.find("gobgp_flowspec_redirect_rt");
        if (target == options.end() ||
            !parse_gobgp_flowspec_redirect_rt(target->second, parsed.redirect_rt_as, parsed.redirect_rt_value)) {
            error = "FlowSpec redirect-vrf requires a valid gobgp_flowspec_redirect_rt Route Target";
            return false;
        }
    }
    const auto read_symmetric = [&](const std::string& suffix, uint32_t& next_hop) {
        const std::string key = "gobgp_flowspec_symmetric_redirect_" + suffix;
        const auto enabled = options.find(key);
        if (enabled == options.end() || enabled->second == "off") {
            return true;
        }
        if (enabled->second != "on") {
            error = key + " must be on or off";
            return false;
        }
        const auto target = options.find(key + "_ip");
        in_addr address{};
        if (target == options.end() || target->second.find('\0') != std::string::npos ||
            inet_pton(AF_INET, target->second.c_str(), &address) != 1 || address.s_addr == 0) {
            error = key + " requires a valid nonzero " + key + "_ip";
            return false;
        }
        next_hop = address.s_addr;
        return true;
    };
    if (!read_symmetric("tcp", parsed.symmetric_tcp_ipv4) ||
        !read_symmetric("udp", parsed.symmetric_udp_ipv4) ||
        !read_symmetric("default", parsed.symmetric_default_ipv4)) {
        return false;
    }
    settings = parsed;
    error.clear();
    return true;
}

std::optional<flow_spec_rule_t> build_gobgp_flowspec_reverse_rule(
    const flow_spec_rule_t& forward, const gobgp_flowspec_action_settings_t& settings) {
    if (forward.get_action().get_type() != bgp_flow_spec_action_types_t::FLOW_SPEC_ACTION_REDIRECT ||
        !forward.destination_subnet_ipv4_used || forward.source_subnet_ipv4_used ||
        forward.destination_subnet_ipv4.cidr_prefix_length != 32 || forward.protocols.size() > 1) {
        return std::nullopt;
    }
    uint32_t next_hop = 0;
    if (forward.protocols.empty()) {
        next_hop = settings.symmetric_default_ipv4;
    } else if (forward.protocols.front() == ip_protocol_t::TCP) {
        next_hop = settings.symmetric_tcp_ipv4;
    } else if (forward.protocols.front() == ip_protocol_t::UDP) {
        next_hop = settings.symmetric_udp_ipv4;
    }
    if (next_hop == 0) return std::nullopt;

    flow_spec_rule_t reverse;
    reverse.set_source_subnet_ipv4(forward.destination_subnet_ipv4);
    reverse.protocols = forward.protocols;
    reverse.source_ports = forward.destination_ports;
    reverse.set_action(forward.get_action());
    reverse.add_ipv4_nexthop(next_hop);
    return reverse;
}

flow_spec_rule_t build_gobgp_flowspec_ipv4_rule(uint32_t victim_ipv4,
                                               const attack_details_t& current_attack,
                                               const gobgp_flowspec_action_settings_t& settings,
                                               std::optional<uint16_t> destination_port) {
    const auto action = effective_action(settings, current_attack.attack_protocol);
    return build_gobgp_flowspec_ipv4_rule(victim_ipv4, current_attack, settings.redirect_ipv4, destination_port,
                                       action, settings.redirect_rt_as, settings.redirect_rt_value);
}

flow_spec_rule_t build_gobgp_flowspec_ipv4_rule(uint32_t victim_ipv4,
                                                 const attack_details_t& current_attack,
                                                 uint32_t redirect_ipv4,
                                                 std::optional<uint16_t> destination_port,
                                                 bgp_flow_spec_action_types_t action_type,
                                                 uint32_t redirect_rt_as,
                                                 uint32_t redirect_rt_value) {
    flow_spec_rule_t flow_spec_rule;
    flow_spec_rule.set_destination_subnet_ipv4(subnet_cidr_mask_t(victim_ipv4, 32));

    bgp_flow_spec_action_t flow_spec_action;
    flow_spec_action.set_type(action_type);
    if (action_type == bgp_flow_spec_action_types_t::FLOW_SPEC_ACTION_REDIRECT_VRF) {
        flow_spec_action.set_redirect_rt_as(redirect_rt_as);
        flow_spec_action.set_redirect_rt_value(redirect_rt_value);
    }
    flow_spec_rule.set_action(flow_spec_action);

    if (action_type == bgp_flow_spec_action_types_t::FLOW_SPEC_ACTION_REDIRECT) {
        flow_spec_rule.add_ipv4_nexthop(redirect_ipv4);
    }

    switch (current_attack.attack_protocol) {
    case static_cast<unsigned int>(ip_protocol_t::TCP):
        flow_spec_rule.add_protocol(ip_protocol_t::TCP);
        if (destination_port.has_value()) {
            flow_spec_rule.add_destination_port(*destination_port);
        }
        break;
    case static_cast<unsigned int>(ip_protocol_t::UDP):
        flow_spec_rule.add_protocol(ip_protocol_t::UDP);
        if (destination_port.has_value()) {
            flow_spec_rule.add_destination_port(*destination_port);
        }
        break;
    case static_cast<unsigned int>(ip_protocol_t::ICMP):
        flow_spec_rule.add_protocol(ip_protocol_t::ICMP);
        break;
    default:
        break;
    }

    return flow_spec_rule;
}
