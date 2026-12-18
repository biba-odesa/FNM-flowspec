#include "gobgp_action.hpp"
#include "../fastnetmon_actions.hpp"

#include <grpc++/create_channel.h>
#include <grpc++/security/credentials.h>

#include "../bgp_protocol.hpp"

#include "gobgp_flowspec_lifecycle.hpp"
#include "gobgp_log_formatter.hpp"
#include "gobgp_flowspec_notification_formatter.hpp"
#include "gobgp_flowspec_rule_builder.hpp"
#include "gobgp_flowspec_symmetric.hpp"
#include "../ban_list.hpp"

#include "../gobgp_client/gobgp_client.hpp"

#include "../fastnetmon_configuration_scheme.hpp"

#include <cstdlib>
#include <cerrno>
#include <limits>

#include <boost/thread.hpp>

extern fastnetmon_configuration_t fastnetmon_global_configuration;
extern blackhole_ban_list_t<uint32_t> ban_list_ipv4;

bool exec_with_stdin_params(std::string cmd, std::string params);

namespace {

// This state is process-local. After a FastNetMon restart UUIDs for paths added before the restart are unavailable,
// so reconciliation with already installed GoBGP FlowSpec paths is intentionally not implemented yet.
gobgp_flowspec_lifecycle_t gobgp_flowspec_lifecycle;
gobgp_flowspec_action_settings_t flowspec_action_settings;

// Per-victim operation locks serialize RPCs, while the registry lock only
// protects handle lookup. UNBAN cancels the victim before waiting on its lock.
struct symmetric_victim_t {
    std::mutex operation_mutex;
    std::atomic<bool> active{true};
    std::atomic<bool> initial_reserved{false};
    uint64_t generation = 0;
    gobgp_flowspec_symmetric_t state;
    std::optional<gobgp_flowspec_port_classifier_result_t> initial_classifier;
    std::optional<gobgp_flowspec_rule_key_t> initial_key;
    std::map<std::pair<gobgp_flowspec_rule_key_t, std::string>, std::chrono::steady_clock::time_point> failure_notifications;
};
std::mutex symmetric_registry_mutex;
std::map<uint32_t, std::shared_ptr<symmetric_victim_t>> symmetric_victims;

std::map<uint32_t, std::shared_ptr<symmetric_victim_t>> symmetric_captures;

bool symmetric_enabled() {
    using action_t = bgp_flow_spec_action_types_t;
    const auto& s = flowspec_action_settings;
    return (s.symmetric_tcp_ipv4 && s.tcp.value_or(s.fallback) == action_t::FLOW_SPEC_ACTION_REDIRECT) ||
           (s.symmetric_udp_ipv4 && s.udp.value_or(s.fallback) == action_t::FLOW_SPEC_ACTION_REDIRECT) ||
           (s.symmetric_default_ipv4 && s.fallback == action_t::FLOW_SPEC_ACTION_REDIRECT);
}

std::shared_ptr<symmetric_victim_t> symmetric_victim(uint32_t ip) {
    std::lock_guard<std::mutex> lock(symmetric_registry_mutex);
    auto it = symmetric_victims.find(ip);
    return it == symmetric_victims.end() ? nullptr : it->second;
}

bool current_ban(uint32_t ip, const symmetric_victim_t& victim) {
    attack_details_t details;
    return victim.active.load() && ban_list_ipv4.get_blackhole_details(ip, details) &&
           details.gobgp_flowspec_generation == victim.generation;
}

void symmetric_report(uint32_t ip, symmetric_victim_t& victim, const std::string& status,
                      const flow_spec_rule_t& rule, const std::string& uuid) {
    const bool failure = status.find("failed") != std::string::npos || status.find("blocked") != std::string::npos ||
                         status.find("pending") != std::string::npos || status.find("CRITICAL") != std::string::npos;
    const bool is_delete = status.rfind("DELETE", 0) == 0;
    std::string details;
    if (status == "ADD success" || status == "Symmetric pair ADD success") {
        gobgp_flowspec_rule_key_t key;
        build_gobgp_flowspec_rule_key(rule, key);
        const bool initial = victim.initial_key && !(key < *victim.initial_key) && !(*victim.initial_key < key);
        details = format_gobgp_flowspec_add_success_notification(rule, uuid,
            initial ? victim.initial_classifier : std::nullopt);
        if (status == "Symmetric pair ADD success") {
            const auto& reverse = victim.state.rules().at(key).reverse;
            details += "Symmetric pair ADD success\nReverse rule: " + format_gobgp_flowspec_rule(reverse->rule) +
                       "\nReverse UUID: " + format_gobgp_uuid_as_hex(reverse->uuid) + "\n";
        }
    } else if (status == "DELETE success") {
        details = format_gobgp_flowspec_delete_success_notification(rule, uuid);
    } else {
        details = "FlowSpec " + status + "\nRule: " + format_gobgp_flowspec_rule(rule) +
                  "\nUUID: " + format_gobgp_uuid_as_hex(uuid) + "\n";
    }
    logger << (failure ? log4cpp::Priority::ERROR : log4cpp::Priority::INFO) << details;
    const auto& script = fastnetmon_global_configuration.gobgp_flowspec_notify_script_path;
    if (!script.empty() && status != "ADD attempt" && status != "DELETE attempt") {
        if (failure) {
            gobgp_flowspec_rule_key_t key;
            if (!build_gobgp_flowspec_rule_key(rule, key)) return;
            // Keep retry errors visible in logs; bound repeated external alerts.
            const auto error_position = status.find(" error=");
            const auto category = status.substr(0, error_position);
            auto& last = victim.failure_notifications[{key, category}];
            const auto now = std::chrono::steady_clock::now();
            if (last != std::chrono::steady_clock::time_point{} && now - last < std::chrono::minutes(5)) return;
            last = now;
        }
        const std::string event = is_delete ? "delete" : "add";
        try {
            boost::thread notification(exec_with_stdin_params,
                script + " " + event + " " + convert_ip_as_uint_to_string(ip), details);
            notification.detach();
        } catch (const std::exception& error) {
            logger << log4cpp::Priority::ERROR << "Cannot schedule FlowSpec notification: " << error.what();
        }
    }
}

void tick_symmetric(GrpcClient& client, uint32_t ip, symmetric_victim_t& victim) {
    const gobgp_flowspec_symmetric_t::transport_t transport{
        [&](const flow_spec_rule_t& rule) { return client.HasFlowSpecIPv4(rule); },
        [&](const flow_spec_rule_t& rule, std::string& uuid) { return client.AnnounceFlowSpecIPv4(rule, uuid); },
        [&](const std::string& uuid) { return client.WithdrawFlowSpecIPv4(uuid); },
        [&] { return client.LastError(); }
    };
    const auto active = [&] { return current_ban(ip, victim); };
    const auto report = [&](const std::string& status, const flow_spec_rule_t& rule, const std::string& uuid) {
        symmetric_report(ip, victim, status, rule, uuid);
    };
    victim.state.tick(transport, active, report, std::chrono::steady_clock::now());
}

void add_symmetric(GrpcClient& client, uint32_t ip, symmetric_victim_t& victim,
                   const flow_spec_rule_t& rule, bool escalation = false) {
    gobgp_flowspec_rule_key_t key;
    if (!build_gobgp_flowspec_rule_key(rule, key) || !victim.active.load()) return;
    victim.state.add_rule(key, rule, build_gobgp_flowspec_reverse_rule(rule, flowspec_action_settings), escalation);
    tick_symmetric(client, ip, victim);
}

bool parse_positive_gobgp_flowspec_option(const std::string& option_name,
                                          const std::string& option_value,
                                          uint64_t maximum_value,
                                          uint64_t& parsed_value) {
    errno = 0;
    char* end = nullptr;
    const unsigned long long value = std::strtoull(option_value.c_str(), &end, 10);

    if (option_value.empty() || option_value.front() == '-' || errno == ERANGE || end == option_value.c_str()
        || *end != '\0' || value == 0 || value > maximum_value) {
        logger << log4cpp::Priority::ERROR << "Configuration error: " << option_name << " must be in range 1.."
               << maximum_value;
        return false;
    }

    parsed_value = value;
    return true;
}

void send_gobgp_flowspec_success_notification(
    const std::string& event,
    const flow_spec_rule_t& flow_spec_rule,
    const std::string& add_path_uuid,
    const std::optional<gobgp_flowspec_port_classifier_result_t>& classifier_result = std::nullopt) {
    const std::string& notification_script = fastnetmon_global_configuration.gobgp_flowspec_notify_script_path;
    if (notification_script.empty()) {
        return;
    }

    if (!flow_spec_rule.destination_subnet_ipv4_used || flow_spec_rule.destination_subnet_ipv4.cidr_prefix_length != 32) {
        logger << log4cpp::Priority::ERROR << "GoBGP FlowSpec " << event
               << " notification skipped because the successful rule has no IPv4 /32 destination";
        return;
    }

    const std::string victim_ip = convert_ip_as_uint_to_string(flow_spec_rule.destination_subnet_ipv4.subnet_address);
    const std::string command = notification_script + " " + event + " " + victim_ip;
    std::string report;

    if (event == "add") {
        report = format_gobgp_flowspec_add_success_notification(flow_spec_rule, add_path_uuid, classifier_result);
    } else {
        report = format_gobgp_flowspec_delete_success_notification(flow_spec_rule, add_path_uuid);
    }

    logger << log4cpp::Priority::INFO << "GoBGP FlowSpec " << event << " success notification scheduled for "
           << victim_ip;
    boost::thread notification_thread(exec_with_stdin_params, command, report);
    notification_thread.detach();
}

void withdraw_gobgp_flowspec_ipv4_rule(GrpcClient& gobgp_client,
                                       const gobgp_flowspec_withdraw_request_t& withdraw_request) {
    const std::string rule_details = format_gobgp_flowspec_rule(withdraw_request.flow_spec_rule);
    const std::string uuid_details = format_gobgp_uuid_as_hex(withdraw_request.add_path_uuid);

    logger << log4cpp::Priority::INFO << "GoBGP FlowSpec DELETE attempt " << rule_details << " " << uuid_details;

    const bool withdraw_result = gobgp_client.WithdrawFlowSpecIPv4(withdraw_request.add_path_uuid);
    gobgp_flowspec_withdraw_completion_t completion = gobgp_flowspec_lifecycle.complete_withdraw(
        withdraw_request.rule_key, withdraw_request.add_path_uuid, withdraw_result);

    if (withdraw_result) {
        logger << log4cpp::Priority::INFO << "GoBGP FlowSpec DELETE success " << rule_details << " " << uuid_details;

        send_gobgp_flowspec_success_notification("delete", withdraw_request.flow_spec_rule,
                                                  withdraw_request.add_path_uuid);

        if (completion != gobgp_flowspec_withdraw_completion_t::erased) {
            logger << log4cpp::Priority::ERROR << "GoBGP FlowSpec DELETE completed but lifecycle state was not erased "
                   << rule_details << " " << uuid_details;
        }
    } else {
        logger << log4cpp::Priority::ERROR << "GoBGP FlowSpec DELETE failed " << rule_details << " " << uuid_details;
    }
}

void announce_gobgp_flowspec_ipv4_rule(GrpcClient& gobgp_client,
                                       const gobgp_flowspec_rule_key_t& rule_key,
                                       const flow_spec_rule_t& flow_spec_rule,
                                       const std::optional<gobgp_flowspec_port_classifier_result_t>& classifier_result,
                                       bool is_refresh = false,
                                       bool cleanup_redundant_ports_after_success = false) {
    const std::string rule_details = format_gobgp_flowspec_rule(flow_spec_rule);
    const char* operation_prefix = is_refresh ? "GoBGP FlowSpec refresh" : "GoBGP FlowSpec";

    logger << log4cpp::Priority::INFO << operation_prefix << " ADD attempt " << rule_details;

    std::string add_path_uuid;
    if (!gobgp_client.AnnounceFlowSpecIPv4(flow_spec_rule, add_path_uuid)) {
        gobgp_flowspec_lifecycle.fail_announce(rule_key);
        logger << log4cpp::Priority::ERROR << operation_prefix << " ADD failed " << rule_details;
        return;
    }

    if (add_path_uuid.empty()) {
        gobgp_flowspec_lifecycle.fail_announce(rule_key);
        logger << log4cpp::Priority::ERROR << operation_prefix << " ADD failed " << rule_details
               << " because GoBGP returned an empty AddPath UUID";
        return;
    }

    send_gobgp_flowspec_success_notification("add", flow_spec_rule, add_path_uuid, classifier_result);

    gobgp_flowspec_announce_completion_t completion =
        gobgp_flowspec_lifecycle.complete_announce(rule_key, add_path_uuid);
    const std::string uuid_details = format_gobgp_uuid_as_hex(add_path_uuid);

    if (completion == gobgp_flowspec_announce_completion_t::installed) {
        logger << log4cpp::Priority::INFO << operation_prefix << " ADD success " << rule_details << " " << uuid_details;

        if (cleanup_redundant_ports_after_success) {
            logger << log4cpp::Priority::INFO << "GoBGP FlowSpec protocol-only escalation success " << rule_details;
            // Do not withdraw narrower rules until GoBGP has confirmed the covering protocol-only path.
            const auto cleanup_requests = gobgp_flowspec_lifecycle.begin_protocol_only_escalation_cleanup(rule_key);

            for (const auto& cleanup_request : cleanup_requests) {
                logger << log4cpp::Priority::INFO << "GoBGP FlowSpec protocol-only escalation cleanup "
                       << format_gobgp_flowspec_rule(cleanup_request.flow_spec_rule);
                withdraw_gobgp_flowspec_ipv4_rule(gobgp_client, cleanup_request);
            }
        }

        return;
    }

    if (completion == gobgp_flowspec_announce_completion_t::withdraw_required) {
        logger << log4cpp::Priority::INFO << operation_prefix << " ADD success " << rule_details << " " << uuid_details;
        logger << log4cpp::Priority::INFO << "GoBGP FlowSpec DELETE requested while ADD was in progress " << rule_details
               << " " << uuid_details;

        withdraw_gobgp_flowspec_ipv4_rule(gobgp_client, { rule_key, flow_spec_rule, add_path_uuid });
        return;
    }

    logger << log4cpp::Priority::ERROR << "GoBGP FlowSpec ADD completed but lifecycle state was not updated " << rule_details
           << " " << uuid_details;
}

void gobgp_ban_manage_flowspec_ipv4(GrpcClient& gobgp_client,
                                    uint32_t client_ip,
                                    bool is_withdrawal,
                                    const attack_details_t& current_attack,
                                    std::optional<uint16_t> selected_destination_port,
                                    const std::optional<gobgp_flowspec_port_classifier_result_t>& classifier_result) {
    if (symmetric_enabled()) {
        auto victim = symmetric_victim(client_ip);
        if (!victim || victim->generation != current_attack.gobgp_flowspec_generation) return;
        if (is_withdrawal) victim->active.store(false);
        std::lock_guard<std::mutex> lock(victim->operation_mutex);
        if (is_withdrawal) {
            victim->state.unban();
            tick_symmetric(gobgp_client, client_ip, *victim);
        } else {
            const auto rule = build_gobgp_flowspec_ipv4_rule(client_ip, current_attack, flowspec_action_settings,
                                                           selected_destination_port);
            gobgp_flowspec_rule_key_t key;
            if (build_gobgp_flowspec_rule_key(rule, key)) {
                victim->initial_key = key;
                victim->initial_classifier = classifier_result;
            }
            add_symmetric(gobgp_client, client_ip, *victim, rule);
            victim->initial_reserved.store(true);
        }
        return;
    }
    if (is_withdrawal) {
        gobgp_flowspec_withdraw_start_result_t withdraw_start = gobgp_flowspec_lifecycle.begin_withdraw_for_victim(client_ip);

        if (withdraw_start.withdraw_requests.empty() && withdraw_start.deferred_rules.empty()
            && withdraw_start.in_progress_rules.empty()) {
            logger << log4cpp::Priority::INFO << "GoBGP FlowSpec DELETE skipped dst="
                   << convert_ip_as_uint_to_string(client_ip) << "/32 reason=no_active_rules";
            return;
        }

        for (const auto& flow_spec_rule : withdraw_start.deferred_rules) {
            logger << log4cpp::Priority::INFO << "GoBGP FlowSpec DELETE deferred while ADD is in progress "
                   << format_gobgp_flowspec_rule(flow_spec_rule);
        }

        for (const auto& flow_spec_rule : withdraw_start.in_progress_rules) {
            logger << log4cpp::Priority::INFO << "GoBGP FlowSpec DELETE skipped because DELETE is already in progress "
                   << format_gobgp_flowspec_rule(flow_spec_rule);
        }

        for (const auto& withdraw_request : withdraw_start.withdraw_requests) {
            withdraw_gobgp_flowspec_ipv4_rule(gobgp_client, withdraw_request);
        }

        return;
    }

    flow_spec_rule_t flow_spec_rule =
        build_gobgp_flowspec_ipv4_rule(client_ip, current_attack, flowspec_action_settings, selected_destination_port);
    gobgp_flowspec_rule_key_t rule_key;

    if (!build_gobgp_flowspec_rule_key(flow_spec_rule, rule_key)) {
        logger << log4cpp::Priority::ERROR << "GoBGP FlowSpec ADD failed because the generated rule has an invalid identity "
               << format_gobgp_flowspec_rule(flow_spec_rule);
        return;
    }

    if (!gobgp_flowspec_lifecycle.begin_announce(rule_key, flow_spec_rule)) {
        logger << log4cpp::Priority::INFO << "GoBGP FlowSpec ADD skipped because an identical rule is already active "
               << format_gobgp_flowspec_rule(flow_spec_rule);
        return;
    }

    announce_gobgp_flowspec_ipv4_rule(gobgp_client, rule_key, flow_spec_rule, classifier_result);
}

} // namespace

bool gobgp_validate_flowspec_actions(const configuration_map_t& options, bool flowspec_enabled) {
    std::string error;
    if (!parse_gobgp_flowspec_action_settings(options, flowspec_enabled, flowspec_action_settings, error)) {
        logger << log4cpp::Priority::ERROR << "Configuration error: " << error;
        return false;
    }
    return true;
}

void gobgp_action_init() {
    logger << log4cpp::Priority::INFO << "GoBGP action module loaded";

    if (configuration_map.count("gobgp_next_hop")) {
        fastnetmon_global_configuration.gobgp_next_hop = configuration_map["gobgp_next_hop"];
    }

    if (configuration_map.count("gobgp_next_hop_ipv6")) {
        fastnetmon_global_configuration.gobgp_next_hop_ipv6 = configuration_map["gobgp_next_hop_ipv6"];
    }

    if (configuration_map.count("gobgp_next_hop_host_ipv6")) {
        fastnetmon_global_configuration.gobgp_next_hop_host_ipv6 = configuration_map["gobgp_next_hop_host_ipv6"];
    }

    if (configuration_map.count("gobgp_next_hop_subnet_ipv6")) {
        fastnetmon_global_configuration.gobgp_next_hop_subnet_ipv6 = configuration_map["gobgp_next_hop_subnet_ipv6"];
    }

    if (configuration_map.count("gobgp_announce_host")) {
        fastnetmon_global_configuration.gobgp_announce_host = configuration_map["gobgp_announce_host"] == "on";
    }

    if (configuration_map.count("gobgp_announce_whole_subnet")) {
        fastnetmon_global_configuration.gobgp_announce_whole_subnet = configuration_map["gobgp_announce_whole_subnet"] == "on";
    }

    if (configuration_map.count("gobgp_announce_host_ipv6")) {
        fastnetmon_global_configuration.gobgp_announce_host_ipv6 = configuration_map["gobgp_announce_host_ipv6"] == "on";
    }

    if (configuration_map.count("gobgp_announce_whole_subnet_ipv6")) {
        fastnetmon_global_configuration.gobgp_announce_whole_subnet_ipv6 = configuration_map["gobgp_announce_whole_subnet_ipv6"] == "on";
    }

    if (configuration_map.count("gobgp_community_host")) {
	fastnetmon_global_configuration.gobgp_community_host = configuration_map["gobgp_community_host"];
    }

    if (configuration_map.count("gobgp_community_subnet")) {
        fastnetmon_global_configuration.gobgp_community_subnet = configuration_map["gobgp_community_subnet"];
    }

    if (configuration_map.count("gobgp_community_host_ipv6")) {
        fastnetmon_global_configuration.gobgp_community_host_ipv6 = configuration_map["gobgp_community_host_ipv6"];	    
    }

    if (configuration_map.count("gobgp_community_subnet_ipv6")) {
        fastnetmon_global_configuration.gobgp_community_subnet_ipv6 = configuration_map["gobgp_community_subnet_ipv6"];
    }

    if (configuration_map.count("gobgp_flowspec_notify_script_path")) {
        fastnetmon_global_configuration.gobgp_flowspec_notify_script_path =
            configuration_map["gobgp_flowspec_notify_script_path"];
    }

    if (configuration_map.count("gobgp_flowspec_port_detection")) {
        fastnetmon_global_configuration.gobgp_flowspec_port_detection =
            configuration_map["gobgp_flowspec_port_detection"] == "on";
    }

    if (configuration_map.count("gobgp_flowspec_rule_refresh")) {
        fastnetmon_global_configuration.gobgp_flowspec_rule_refresh =
            configuration_map["gobgp_flowspec_rule_refresh"] == "on";
    }

    if (fastnetmon_global_configuration.gobgp_flowspec) {
        uint64_t parsed_value = 0;
        if (configuration_map.count("gobgp_flowspec_port_min_samples")
            && !parse_positive_gobgp_flowspec_option("gobgp_flowspec_port_min_samples",
                                                      configuration_map["gobgp_flowspec_port_min_samples"],
                                                      std::numeric_limits<uint64_t>::max(), parsed_value)) {
            exit(1);
        }

        if (configuration_map.count("gobgp_flowspec_port_min_samples")) {
            fastnetmon_global_configuration.gobgp_flowspec_port_min_samples = parsed_value;
        }

        if (configuration_map.count("gobgp_flowspec_port_dominance_percent")
            && !parse_positive_gobgp_flowspec_option("gobgp_flowspec_port_dominance_percent",
                                                      configuration_map["gobgp_flowspec_port_dominance_percent"],
                                                      100, parsed_value)) {
            exit(1);
        }

        if (configuration_map.count("gobgp_flowspec_port_dominance_percent")) {
            fastnetmon_global_configuration.gobgp_flowspec_port_dominance_percent =
                static_cast<uint8_t>(parsed_value);
        }

        if (configuration_map.count("gobgp_flowspec_refresh_port_min_share_percent")
            && !parse_positive_gobgp_flowspec_option("gobgp_flowspec_refresh_port_min_share_percent",
                                                      configuration_map["gobgp_flowspec_refresh_port_min_share_percent"],
                                                      100, parsed_value)) {
            exit(1);
        }

        if (configuration_map.count("gobgp_flowspec_refresh_port_min_share_percent")) {
            fastnetmon_global_configuration.gobgp_flowspec_refresh_port_min_share_percent =
                static_cast<uint8_t>(parsed_value);
        }

        if (configuration_map.count("gobgp_flowspec_max_port_rules_per_protocol")
            && !parse_positive_gobgp_flowspec_option("gobgp_flowspec_max_port_rules_per_protocol",
                                                      configuration_map["gobgp_flowspec_max_port_rules_per_protocol"],
                                                      std::numeric_limits<uint64_t>::max(), parsed_value)) {
            exit(1);
        }

        if (configuration_map.count("gobgp_flowspec_max_port_rules_per_protocol")) {
            fastnetmon_global_configuration.gobgp_flowspec_max_port_rules_per_protocol = parsed_value;
        }

        if (fastnetmon_global_configuration.gobgp_flowspec_rule_refresh) {
            if (configuration_map.count("gobgp_flowspec_rule_refresh_interval")
                && !parse_positive_gobgp_flowspec_option("gobgp_flowspec_rule_refresh_interval",
                                                          configuration_map["gobgp_flowspec_rule_refresh_interval"],
                                                          std::numeric_limits<uint64_t>::max(), parsed_value)) {
                exit(1);
            }

            if (configuration_map.count("gobgp_flowspec_rule_refresh_interval")) {
                fastnetmon_global_configuration.gobgp_flowspec_rule_refresh_interval = parsed_value;
            }
        }
    } else if (fastnetmon_global_configuration.gobgp_flowspec_rule_refresh) {
        logger << log4cpp::Priority::ERROR << "Configuration error: gobgp_flowspec_rule_refresh=on requires gobgp_flowspec=on";
        exit(1);
    }
}

void gobgp_action_shutdown() {
}

void gobgp_ban_manage_ipv6(GrpcClient& gobgp_client,
                           const subnet_ipv6_cidr_mask_t& client_ipv6,
                           bool is_withdrawal,
                           const attack_details_t& current_attack) {
    // TODO: that's very weird approach to use subnet_ipv6_cidr_mask_t for storing next hop which is HOST address
    // We need to rework all structures in stack of BGP logic to switch it to plain in6_addr

    subnet_ipv6_cidr_mask_t ipv6_next_hop_legacy{};
    ipv6_next_hop_legacy.cidr_prefix_length = 128; //-V1048

    bool parsed_next_hop_result =
        read_ipv6_host_from_string(fastnetmon_global_configuration.gobgp_next_hop_ipv6, ipv6_next_hop_legacy.subnet_address);

    if (!parsed_next_hop_result) {
        logger << log4cpp::Priority::ERROR
               << "Can't parse specified IPv6 next hop to IPv6 address: " << fastnetmon_global_configuration.gobgp_next_hop_ipv6;
        return;
    }

    // Starting July 2024, 1.2.8 we have capability to specify different next hops for host and subnet
    subnet_ipv6_cidr_mask_t gobgp_next_hop_host_ipv6{};
    gobgp_next_hop_host_ipv6.cidr_prefix_length = 128; //-V1048

    if (fastnetmon_global_configuration.gobgp_next_hop_host_ipv6 != "") {
        if (!read_ipv6_host_from_string(fastnetmon_global_configuration.gobgp_next_hop_host_ipv6,
                                        gobgp_next_hop_host_ipv6.subnet_address)) {
            logger << log4cpp::Priority::ERROR << "Can't parse specified IPv6 next hop gobgp_next_hop_host_ipv6 as IPv6 address: "
                   << fastnetmon_global_configuration.gobgp_next_hop_host_ipv6;
            // We do not stop processing here. If we failed then let's keep it zero
        }
    } else {
        // That's fine. It's expected to be empty on new installations
    }

    // Starting July 2024, 1.2.8 we have capability to specify different next hops for host and subnet
    subnet_ipv6_cidr_mask_t gobgp_next_hop_subnet_ipv6{};
    gobgp_next_hop_subnet_ipv6.cidr_prefix_length = 128; //-V1048

    if (fastnetmon_global_configuration.gobgp_next_hop_subnet_ipv6 != "") {
        if (!read_ipv6_host_from_string(fastnetmon_global_configuration.gobgp_next_hop_subnet_ipv6,
                                        gobgp_next_hop_subnet_ipv6.subnet_address)) {
            logger << log4cpp::Priority::ERROR << "Can't parse specified IPv6 next hop gobgp_next_hop_subnet_ipv6 as IPv6 address: "
                   << fastnetmon_global_configuration.gobgp_next_hop_subnet_ipv6;
            // We do not stop processing here. If we failed then let's keep it zero
        }
    } else {
        // That's fine. It's expected to be empty on new installations
    }

    // For backward compatibility with old deployments which still use value gobgp_next_hop_ipv6 we check new value and if it's zero use old one
    if (is_zero_ipv6_address(gobgp_next_hop_host_ipv6.subnet_address)) {
        logger << log4cpp::Priority::INFO << "gobgp_next_hop_host_ipv6 is zero, will use global gobgp_next_hop_ipv6: "
               << fastnetmon_global_configuration.gobgp_next_hop_ipv6;

        gobgp_next_hop_host_ipv6.subnet_address = ipv6_next_hop_legacy.subnet_address;
    }

    if (is_zero_ipv6_address(gobgp_next_hop_subnet_ipv6.subnet_address)) {
        logger << log4cpp::Priority::INFO << "gobgp_next_hop_subnet_ipv6 is zero, will use global gobgp_next_hop_ipv6: "
               << fastnetmon_global_configuration.gobgp_next_hop_ipv6;

        gobgp_next_hop_subnet_ipv6.subnet_address = ipv6_next_hop_legacy.subnet_address;
    }

    if (fastnetmon_global_configuration.gobgp_announce_host_ipv6) {
        IPv6UnicastAnnounce unicast_ipv6_announce;

        std::vector<std::string> host_ipv6_communities;

        // This one is an old configuration option which can carry only single community
        host_ipv6_communities.push_back(fastnetmon_global_configuration.gobgp_community_host_ipv6);

        for (auto community_string : host_ipv6_communities) {
            bgp_community_attribute_element_t bgp_community_host;

            if (!read_bgp_community_from_string(community_string, bgp_community_host)) {
                logger << log4cpp::Priority::ERROR << "Could not decode BGP community for IPv6 host: " << community_string;
                // We may have multiple communities and other communities may be correct, skip only broken one
                continue;
            }

            unicast_ipv6_announce.add_community(bgp_community_host);
        }

        unicast_ipv6_announce.set_prefix(client_ipv6);
        unicast_ipv6_announce.set_next_hop(gobgp_next_hop_host_ipv6);

        const std::string route_details = format_gobgp_ipv6_unicast_route(unicast_ipv6_announce);
        const char* operation           = is_withdrawal ? "WITHDRAW" : "ADD";

        logger << log4cpp::Priority::INFO << "GoBGP IPv6 unicast " << operation << " attempt " << route_details;

        if (gobgp_client.AnnounceUnicastPrefixLowLevelIPv6(unicast_ipv6_announce, is_withdrawal)) {
            logger << log4cpp::Priority::INFO << "GoBGP IPv6 unicast " << operation << " success " << route_details;
        } else {
            logger << log4cpp::Priority::ERROR << "GoBGP IPv6 unicast " << operation << " failed " << route_details;
        }
    }

    if (fastnetmon_global_configuration.gobgp_announce_whole_subnet_ipv6) {
        logger << log4cpp::Priority::ERROR << "Sorry but we do not support IPv6 per subnet announces";
    }
}

void gobgp_ban_manage_ipv4(GrpcClient& gobgp_client,
                           uint32_t client_ip,
                           bool is_withdrawal,
                           const attack_details_t& current_attack,
                           std::optional<uint16_t> selected_destination_port,
                           const std::optional<gobgp_flowspec_port_classifier_result_t>& classifier_result) {
    if (fastnetmon_global_configuration.gobgp_flowspec) {
        gobgp_ban_manage_flowspec_ipv4(gobgp_client, client_ip, is_withdrawal, current_attack, selected_destination_port,
                                       classifier_result);
        return;
    }

    // Previously we used same next hop for both subnet and host
    uint32_t next_hop_as_integer_legacy = 0;

    if (!convert_ip_as_string_to_uint_safe(fastnetmon_global_configuration.gobgp_next_hop, next_hop_as_integer_legacy)) {
        logger << log4cpp::Priority::ERROR
               << "Could not decode next hop to numeric form: " << fastnetmon_global_configuration.gobgp_next_hop;
        return;
    }

    // Starting July 2024, 1.1.8 we have capability to specify different next hops for host and subnet
    uint32_t gobgp_next_hop_host_ipv4   = 0;
    uint32_t gobgp_next_hop_subnet_ipv4 = 0;

    // Read next hop for host
    if (fastnetmon_global_configuration.gobgp_next_hop_host_ipv4 != "") {
        if (!convert_ip_as_string_to_uint_safe(fastnetmon_global_configuration.gobgp_next_hop_host_ipv4, gobgp_next_hop_host_ipv4)) {
            logger << log4cpp::Priority::ERROR << "Could not decode next hop to numeric form for gobgp_next_hop_host_ipv4: "
                   << fastnetmon_global_configuration.gobgp_next_hop_host_ipv4;
            // We do not stop processing here. If we failed then let's keep it zero
        }
    } else {
        // That's fine. It's expected to be empty on new installations
    }


    // Read next hop for subnet
    if (fastnetmon_global_configuration.gobgp_next_hop_subnet_ipv4 != "") {
        if (!convert_ip_as_string_to_uint_safe(fastnetmon_global_configuration.gobgp_next_hop_subnet_ipv4, gobgp_next_hop_subnet_ipv4)) {
            logger << log4cpp::Priority::ERROR << "Could not decode next hop to numeric form for gobgp_next_hop_subnet_ipv4: "
                   << fastnetmon_global_configuration.gobgp_next_hop_subnet_ipv4;

            // We do not stop processing here. If we failed then let's keep it zero
        }
    } else {
        // That's fine. It's expected to be empty on new installations
    }

    // For backward compatibility with old deployments which still use value gobgp_next_hop we check new value and if it's zero use old one
    if (gobgp_next_hop_host_ipv4 == 0) {
        logger << log4cpp::Priority::INFO << "gobgp_next_hop_host_ipv4 is empty, will use global gobgp_next_hop: "
               << fastnetmon_global_configuration.gobgp_next_hop;
        gobgp_next_hop_host_ipv4 = next_hop_as_integer_legacy;
    }

    if (gobgp_next_hop_subnet_ipv4 == 0) {
        logger << log4cpp::Priority::INFO << "gobgp_next_hop_subnet_ipv4 is empty, will use global gobgp_next_hop: "
               << fastnetmon_global_configuration.gobgp_next_hop;
        gobgp_next_hop_subnet_ipv4 = next_hop_as_integer_legacy;
    }

    if (fastnetmon_global_configuration.gobgp_announce_whole_subnet) {
        IPv4UnicastAnnounce unicast_ipv4_announce;

        std::vector<std::string> subnet_ipv4_communities;

        subnet_ipv4_communities.push_back(fastnetmon_global_configuration.gobgp_community_subnet);

        for (auto community_string : subnet_ipv4_communities) {
            bgp_community_attribute_element_t bgp_community_subnet;

            if (!read_bgp_community_from_string(community_string, bgp_community_subnet)) {
                logger << log4cpp::Priority::ERROR << "Could not decode BGP community for IPv4 subnet";
                // We may have multiple communities and other communities may be correct, skip only broken one
                continue;
            }

            unicast_ipv4_announce.add_community(bgp_community_subnet);
        }

        // By default use network from attack
        subnet_cidr_mask_t customer_network;
        customer_network.subnet_address     = current_attack.customer_network.subnet_address;
        customer_network.cidr_prefix_length = current_attack.customer_network.cidr_prefix_length;

        unicast_ipv4_announce.set_prefix(customer_network);
        unicast_ipv4_announce.set_next_hop(gobgp_next_hop_subnet_ipv4);

        const std::string route_details = format_gobgp_ipv4_unicast_route(unicast_ipv4_announce);
        const char* operation           = is_withdrawal ? "WITHDRAW" : "ADD";

        logger << log4cpp::Priority::INFO << "GoBGP IPv4 unicast " << operation << " attempt " << route_details;

        if (gobgp_client.AnnounceUnicastPrefixLowLevelIPv4(unicast_ipv4_announce, is_withdrawal)) {
            logger << log4cpp::Priority::INFO << "GoBGP IPv4 unicast " << operation << " success " << route_details;
        } else {
            logger << log4cpp::Priority::ERROR << "GoBGP IPv4 unicast " << operation << " failed " << route_details;
        }
    }

    if (fastnetmon_global_configuration.gobgp_announce_host) {
        IPv4UnicastAnnounce unicast_ipv4_announce;

        std::vector<std::string> host_ipv4_communities;

        host_ipv4_communities.push_back(fastnetmon_global_configuration.gobgp_community_host);

        for (auto community_string : host_ipv4_communities) {
            bgp_community_attribute_element_t bgp_community_host;

            if (!read_bgp_community_from_string(community_string, bgp_community_host)) {
                logger << log4cpp::Priority::ERROR << "Could not decode BGP community for IPv4 host: " << community_string;
                // We may have multiple communities and other communities may be correct, skip only broken one
                continue;
            }

            unicast_ipv4_announce.add_community(bgp_community_host);
        }

        subnet_cidr_mask_t host_address_as_subnet(client_ip, 32);

        unicast_ipv4_announce.set_prefix(host_address_as_subnet);
        unicast_ipv4_announce.set_next_hop(gobgp_next_hop_host_ipv4);

        const std::string route_details = format_gobgp_ipv4_unicast_route(unicast_ipv4_announce);
        const char* operation           = is_withdrawal ? "WITHDRAW" : "ADD";

        logger << log4cpp::Priority::INFO << "GoBGP IPv4 unicast " << operation << " attempt " << route_details;

        if (gobgp_client.AnnounceUnicastPrefixLowLevelIPv4(unicast_ipv4_announce, is_withdrawal)) {
            logger << log4cpp::Priority::INFO << "GoBGP IPv4 unicast " << operation << " success " << route_details;
        } else {
            logger << log4cpp::Priority::ERROR << "GoBGP IPv4 unicast " << operation << " failed " << route_details;
        }
    }
}


void gobgp_ban_manage(const std::string& action,
                      bool ipv6,
                      uint32_t client_ip,
                      const subnet_ipv6_cidr_mask_t& client_ipv6,
                      const attack_details_t& current_attack,
                      std::optional<uint16_t> selected_destination_port,
                      std::optional<gobgp_flowspec_port_classifier_result_t> classifier_result) {
    GrpcClient gobgp_client = GrpcClient(grpc::CreateChannel("localhost:50051", grpc::InsecureChannelCredentials()));

    bool is_withdrawal = false;

    std::string action_name;

    if (action == "ban") {
        is_withdrawal = false;
        action_name   = "announce";
    } else {
        is_withdrawal = true;
        action_name   = "withdraw";
    }

    if (ipv6) {
        gobgp_ban_manage_ipv6(gobgp_client, client_ipv6, is_withdrawal, current_attack);
    } else {
        gobgp_ban_manage_ipv4(gobgp_client, client_ip, is_withdrawal, current_attack, selected_destination_port,
                               classifier_result);
    }
}

void gobgp_flowspec_refresh_manage_ipv4(
    uint32_t client_ip,
    const std::vector<gobgp_flowspec_refresh_protocol_result_t>& protocol_results) {
    if (!fastnetmon_global_configuration.gobgp || !fastnetmon_global_configuration.gobgp_flowspec
        || !fastnetmon_global_configuration.gobgp_flowspec_rule_refresh || protocol_results.empty()) {
        gobgp_flowspec_refresh_complete_ipv4_capture(client_ip);
        return;
    }

    std::shared_ptr<symmetric_victim_t> capture_victim;
    if (symmetric_enabled()) {
        std::lock_guard<std::mutex> lock(symmetric_registry_mutex);
        auto it = symmetric_captures.find(client_ip);
        if (it != symmetric_captures.end()) capture_victim = it->second;
    }
    boost::thread refresh_thread([client_ip, protocol_results, capture_victim]() {
        GrpcClient gobgp_client = GrpcClient(grpc::CreateChannel("localhost:50051", grpc::InsecureChannelCredentials()));

        for (const auto& protocol_result : protocol_results) {
            attack_details_t current_attack;
            current_attack.attack_direction = INCOMING;
            current_attack.attack_protocol = static_cast<unsigned int>(protocol_result.protocol);

            flow_spec_rule_t protocol_only_rule =
                build_gobgp_flowspec_ipv4_rule(client_ip, current_attack, flowspec_action_settings);
            gobgp_flowspec_rule_key_t protocol_only_key;

            if (!build_gobgp_flowspec_rule_key(protocol_only_rule, protocol_only_key)) {
                logger << log4cpp::Priority::ERROR << "GoBGP FlowSpec refresh ADD failed because the generated rule has an invalid identity "
                       << format_gobgp_flowspec_rule(protocol_only_rule);
                continue;
            }

            if (symmetric_enabled()) {
                auto victim = capture_victim;
                if (!victim) continue;
                std::lock_guard<std::mutex> lock(victim->operation_mutex);
                if (!current_ban(client_ip, *victim)) continue;
                if (protocol_result.protocol == ip_protocol_t::ICMP) {
                    add_symmetric(gobgp_client, client_ip, *victim, protocol_only_rule);
                    continue;
                }
                std::vector<gobgp_flowspec_announce_request_t> ports;
                for (const auto& candidate : protocol_result.significant_ports) {
                    auto rule = build_gobgp_flowspec_ipv4_rule(client_ip, current_attack, flowspec_action_settings,
                                                               candidate.destination_port);
                    gobgp_flowspec_rule_key_t key;
                    if (build_gobgp_flowspec_rule_key(rule, key)) ports.push_back({key, rule});
                }
                const auto plan = victim->state.plan_refresh({protocol_only_key, protocol_only_rule}, ports,
                    fastnetmon_global_configuration.gobgp_flowspec_max_port_rules_per_protocol);
                logger << log4cpp::Priority::INFO << "GoBGP FlowSpec symmetric refresh "
                       << format_gobgp_flowspec_rule(protocol_only_rule)
                       << " existing_ports=" << plan.existing_port_rule_count
                       << " new_ports=" << plan.new_port_rule_count
                       << " escalation=" << (plan.action == gobgp_flowspec_refresh_protocol_action_t::escalate_protocol_only);
                for (const auto& request : plan.announce_requests) {
                    add_symmetric(gobgp_client, client_ip, *victim, request.flow_spec_rule,
                        plan.action == gobgp_flowspec_refresh_protocol_action_t::escalate_protocol_only);
                }
                continue;
            }

            if (protocol_result.protocol == ip_protocol_t::ICMP) {
                if (!gobgp_flowspec_lifecycle.begin_refresh_announce(protocol_only_key, protocol_only_rule)) {
                    logger << log4cpp::Priority::INFO << "GoBGP FlowSpec refresh ADD skipped because the rule is already active or UNBAN is in progress "
                           << format_gobgp_flowspec_rule(protocol_only_rule);
                    continue;
                }

                announce_gobgp_flowspec_ipv4_rule(gobgp_client, protocol_only_key, protocol_only_rule, std::nullopt, true);
                continue;
            }

            std::vector<gobgp_flowspec_announce_request_t> port_rule_requests;
            for (const auto& candidate : protocol_result.significant_ports) {
                flow_spec_rule_t port_rule = build_gobgp_flowspec_ipv4_rule(
                    client_ip, current_attack, flowspec_action_settings, candidate.destination_port);
                gobgp_flowspec_rule_key_t port_rule_key;

                if (!build_gobgp_flowspec_rule_key(port_rule, port_rule_key)) {
                    logger << log4cpp::Priority::ERROR << "GoBGP FlowSpec refresh ADD failed because the generated rule has an invalid identity "
                           << format_gobgp_flowspec_rule(port_rule);
                    continue;
                }

                logger << log4cpp::Priority::INFO << "FlowSpec refresh significant port: "
                       << format_gobgp_flowspec_rule(port_rule) << " share="
                       << static_cast<unsigned int>(candidate.port_share_percent) << "%";
                port_rule_requests.push_back({ port_rule_key, port_rule });
            }

            const auto plan = gobgp_flowspec_lifecycle.begin_refresh_protocol_rules(
                { protocol_only_key, protocol_only_rule }, port_rule_requests,
                fastnetmon_global_configuration.gobgp_flowspec_max_port_rules_per_protocol);

            const char* action_name = "no_new_ports";
            switch (plan.action) {
            case gobgp_flowspec_refresh_protocol_action_t::add_port_rules:
                action_name = "add_ports";
                break;
            case gobgp_flowspec_refresh_protocol_action_t::escalate_protocol_only:
                action_name = "escalate_protocol_only";
                break;
            case gobgp_flowspec_refresh_protocol_action_t::protocol_only_covers:
                action_name = "protocol_only_covers";
                break;
            case gobgp_flowspec_refresh_protocol_action_t::withdraw_in_progress:
                action_name = "withdraw_in_progress";
                break;
            case gobgp_flowspec_refresh_protocol_action_t::no_new_port_rules:
                break;
            }

            logger << log4cpp::Priority::INFO << "FlowSpec refresh decision: dst="
                   << convert_ip_as_uint_to_string(client_ip) << "/32 protocol="
                   << get_ip_protocol_name(protocol_result.protocol)
                   << " samples=" << protocol_result.qualifying_sample_count
                   << " min_share="
                   << static_cast<unsigned int>(fastnetmon_global_configuration.gobgp_flowspec_refresh_port_min_share_percent)
                   << "% reason=" << get_gobgp_flowspec_port_classifier_reason_name(protocol_result.reason)
                   << " existing_ports=" << plan.existing_port_rule_count
                   << " new_ports=" << plan.new_port_rule_count
                   << " max_ports=" << fastnetmon_global_configuration.gobgp_flowspec_max_port_rules_per_protocol
                   << " action=" << action_name;

            const bool is_escalation = plan.action == gobgp_flowspec_refresh_protocol_action_t::escalate_protocol_only;
            for (const auto& announce_request : plan.announce_requests) {
                announce_gobgp_flowspec_ipv4_rule(gobgp_client, announce_request.rule_key,
                                                   announce_request.flow_spec_rule, std::nullopt, true, is_escalation);
            }
        }

        gobgp_flowspec_refresh_complete_ipv4_capture(client_ip);
    });
    refresh_thread.detach();
}

void gobgp_flowspec_tag_ipv4_ban(attack_details_t& attack) {
    if (!fastnetmon_global_configuration.gobgp || !fastnetmon_global_configuration.gobgp_flowspec ||
        !symmetric_enabled()) return;
    static std::atomic<uint64_t> next_generation{1};
    attack.gobgp_flowspec_generation = next_generation.fetch_add(1);
}

void gobgp_flowspec_prepare_ipv4_action(uint32_t ip, const attack_details_t& attack, bool withdraw) {
    if (!fastnetmon_global_configuration.gobgp_flowspec || !symmetric_enabled()) return;
    std::lock_guard<std::mutex> lock(symmetric_registry_mutex);
    auto it = symmetric_victims.find(ip);
    if (withdraw) {
        if (it != symmetric_victims.end() && it->second->generation == attack.gobgp_flowspec_generation)
            it->second->active.store(false);
        return;
    }
    if (it != symmetric_victims.end()) {
        if (it->second->generation != attack.gobgp_flowspec_generation)
            logger << log4cpp::Priority::ERROR << "FlowSpec BAN blocked by unfinished previous mitigation";
        return;
    }
    auto victim = std::make_shared<symmetric_victim_t>();
    victim->generation = attack.gobgp_flowspec_generation;
    if (current_ban(ip, *victim)) symmetric_victims.emplace(ip, victim);
}

bool gobgp_flowspec_refresh_begin_ipv4_capture(uint32_t client_ip) {
    if (!symmetric_enabled()) return gobgp_flowspec_lifecycle.begin_refresh_capture(client_ip);
    std::lock_guard<std::mutex> lock(symmetric_registry_mutex);
    const auto it = symmetric_victims.find(client_ip);
    if (it == symmetric_victims.end() || !it->second->initial_reserved.load() ||
        !current_ban(client_ip, *it->second)) return false;
    if (!gobgp_flowspec_lifecycle.begin_refresh_capture(client_ip)) return false;
    symmetric_captures.emplace(client_ip, it->second);
    return true;
}

void gobgp_flowspec_retry() {
    if (!symmetric_enabled()) return;
    {
        std::lock_guard<std::mutex> lock(symmetric_registry_mutex);
        if (symmetric_victims.empty()) return;
    }
    // At most one worker; it never blocks the packet-bucket service thread.
    static std::atomic<bool> running{false};
    if (running.exchange(true)) return;
    boost::thread worker([] {
        struct reset_t { std::atomic<bool>& flag; ~reset_t() { flag.store(false); } } reset{running};
        std::vector<std::pair<uint32_t, std::shared_ptr<symmetric_victim_t>>> snapshot;
        {
            std::lock_guard<std::mutex> lock(symmetric_registry_mutex);
            snapshot.assign(symmetric_victims.begin(), symmetric_victims.end());
        }
        GrpcClient client(grpc::CreateChannel("localhost:50051", grpc::InsecureChannelCredentials()));
        for (auto& [ip, victim] : snapshot) {
            std::unique_lock<std::mutex> lock(victim->operation_mutex, std::try_to_lock);
            if (!lock.owns_lock()) continue;
            if (!current_ban(ip, *victim)) victim->active.store(false);
            tick_symmetric(client, ip, *victim);
            if (!victim->active.load() && victim->state.empty()) {
                std::lock_guard<std::mutex> registry_lock(symmetric_registry_mutex);
                auto it = symmetric_victims.find(ip);
                if (it != symmetric_victims.end() && it->second == victim) symmetric_victims.erase(it);
            }
        }
    });
    worker.detach();
}

void gobgp_flowspec_refresh_complete_ipv4_capture(uint32_t client_ip) {
    std::lock_guard<std::mutex> lock(symmetric_registry_mutex);
    symmetric_captures.erase(client_ip);
    gobgp_flowspec_lifecycle.finish_refresh_capture(client_ip);
}
