#pragma once

#include "../fastnetmon_types.hpp"
#include "..//attack_details.hpp"
#include "gobgp_flowspec_port_classifier.hpp"

#include <string>
#include <optional>
#include <vector>

void gobgp_action_init();
bool gobgp_validate_flowspec_actions(const configuration_map_t& options, bool flowspec_enabled);
void gobgp_action_shutdown();
void gobgp_ban_manage(const std::string& action,
                      bool ipv6,
                      uint32_t client_ip,
                      const subnet_ipv6_cidr_mask_t& client_ipv6,
                      const attack_details_t& current_attack,
                      std::optional<uint16_t> selected_destination_port = std::nullopt,
                      std::optional<gobgp_flowspec_port_classifier_result_t> classifier_result = std::nullopt);

void gobgp_flowspec_refresh_manage_ipv4(uint32_t client_ip,
                                        const std::vector<gobgp_flowspec_refresh_protocol_result_t>& protocol_results);
bool gobgp_flowspec_refresh_begin_ipv4_capture(uint32_t client_ip);
void gobgp_flowspec_refresh_complete_ipv4_capture(uint32_t client_ip);
void gobgp_flowspec_retry();

void gobgp_flowspec_prepare_ipv4_action(uint32_t ip, const attack_details_t& attack, bool withdraw);
void gobgp_flowspec_tag_ipv4_ban(attack_details_t& attack);
