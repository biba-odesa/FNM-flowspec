#pragma once

#include <cstdint>
#include <optional>
#include <string>

#include "../bgp_protocol_flow_spec.hpp"
#include "../fastnetmon_types.hpp"
#include "../attack_details.hpp"

struct gobgp_flowspec_action_settings_t {
    bgp_flow_spec_action_types_t fallback = bgp_flow_spec_action_types_t::FLOW_SPEC_ACTION_DISCARD;
    std::optional<bgp_flow_spec_action_types_t> tcp;
    std::optional<bgp_flow_spec_action_types_t> udp;
    std::optional<bgp_flow_spec_action_types_t> icmp;
    uint32_t redirect_ipv4 = 0;
    uint32_t redirect_rt_as = 0;
    uint32_t redirect_rt_value = 0;
    uint32_t symmetric_tcp_ipv4 = 0;
    uint32_t symmetric_udp_ipv4 = 0;
    uint32_t symmetric_default_ipv4 = 0;
};

// A zero reverse next hop means symmetry is disabled for that protocol.
std::optional<flow_spec_rule_t> build_gobgp_flowspec_reverse_rule(
    const flow_spec_rule_t& forward, const gobgp_flowspec_action_settings_t& settings);

bool parse_gobgp_flowspec_action_settings(const configuration_map_t& options,
                                         bool flowspec_enabled,
                                         gobgp_flowspec_action_settings_t& settings,
                                         std::string& error);

flow_spec_rule_t build_gobgp_flowspec_ipv4_rule(uint32_t victim_ipv4,
                                               const attack_details_t& current_attack,
                                               const gobgp_flowspec_action_settings_t& settings,
                                               std::optional<uint16_t> destination_port = std::nullopt);

// Build a rule with an already selected action.
flow_spec_rule_t build_gobgp_flowspec_ipv4_rule(uint32_t victim_ipv4,
                                                 const attack_details_t& current_attack,
                                                 uint32_t redirect_ipv4,
                                                 std::optional<uint16_t> destination_port,
                                                 bgp_flow_spec_action_types_t action_type,
                                                 uint32_t redirect_rt_as = 0,
                                                 uint32_t redirect_rt_value = 0);

bool parse_gobgp_flowspec_action(const std::string& action_name, bgp_flow_spec_action_types_t& action_type);
bool parse_gobgp_flowspec_redirect_rt(const std::string& route_target, uint32_t& asn, uint32_t& value);
