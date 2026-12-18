#include "gobgp_flowspec_symmetric.hpp"

namespace {
bool same_protocol(const gobgp_flowspec_rule_key_t& a, const gobgp_flowspec_rule_key_t& b) {
    return a.destination_ipv4 == b.destination_ipv4 && a.protocol_present == b.protocol_present &&
           a.protocol == b.protocol;
}
}

gobgp_flowspec_rule_key_t gobgp_flowspec_symmetric_t::protocol_key(gobgp_flowspec_rule_key_t key) {
    key.destination_port_present = false;
    key.destination_port = 0;
    key.reverse = false;
    return key;
}

bool gobgp_flowspec_symmetric_t::add_rule(const gobgp_flowspec_rule_key_t& key, const flow_spec_rule_t& forward,
                                        std::optional<flow_spec_rule_t> reverse, bool escalation) {
    if (withdrawn || key.reverse || entries.count(key)) return false;
    logical_t entry;
    entry.forward.rule = forward;
    if (reverse) entry.reverse = path_t{*reverse, "", false};
    entry.escalation = escalation;
    entry.fallback = fallback_protocols.count(protocol_key(key)) != 0;
    entries.emplace(key, std::move(entry));
    return true;
}

bool gobgp_flowspec_symmetric_t::is_fallback(const gobgp_flowspec_rule_key_t& key) const {
    return fallback_protocols.count(protocol_key(key)) != 0;
}

gobgp_flowspec_refresh_protocol_plan_t gobgp_flowspec_symmetric_t::plan_refresh(
    const gobgp_flowspec_announce_request_t& protocol_only,
    const std::vector<gobgp_flowspec_announce_request_t>& ports, uint64_t max_ports) const {
    gobgp_flowspec_refresh_protocol_plan_t plan;
    if (withdrawn) {
        plan.action = gobgp_flowspec_refresh_protocol_action_t::withdraw_in_progress;
        return plan;
    }
    for (const auto& [key, entry] : entries) {
        if (!same_protocol(key, protocol_only.rule_key)) continue;
        if (!key.destination_port_present) {
            plan.action = gobgp_flowspec_refresh_protocol_action_t::protocol_only_covers;
            return plan;
        }
        ++plan.existing_port_rule_count;
    }
    std::set<gobgp_flowspec_rule_key_t> unique;
    for (const auto& request : ports) {
        if (!entries.count(request.rule_key) && unique.insert(request.rule_key).second) {
            plan.announce_requests.push_back(request);
        }
    }
    plan.new_port_rule_count = plan.announce_requests.size();
    if (plan.new_port_rule_count == 0) return plan;
    if (plan.existing_port_rule_count + plan.new_port_rule_count > max_ports) {
        plan.action = gobgp_flowspec_refresh_protocol_action_t::escalate_protocol_only;
        plan.announce_requests = {protocol_only};
    } else {
        plan.action = gobgp_flowspec_refresh_protocol_action_t::add_port_rules;
    }
    return plan;
}

void gobgp_flowspec_symmetric_t::unban() {
    if (withdrawn) return;
    withdrawn = true;
    for (auto& [key, entry] : entries) {
        entry.wanted = false;
        entry.next_attempt = {};
    }
}

bool gobgp_flowspec_symmetric_t::ensure(path_t& path, const transport_t& rpc,
                                      const active_t& active, const report_t& report) {
    if (!path.uuid.empty()) return true;
    if (!active()) return false;
    const auto present = rpc.present(path.rule);
    if (!present.has_value() || *present) {
        report("ADD blocked: RIB unavailable or NLRI already present; ownership not established", path.rule, "");
        return false;
    }
    // ListPath is serialized with completed/cancelled management operations by
    // GoBGP v4.12.0. Absence permits retry; presence never grants ownership.
    path.uncertain = false;
    if (!active()) return false;
    std::string uuid;
    report("ADD attempt", path.rule, "");
    if (!rpc.add(path.rule, uuid) || uuid.empty()) {
        path.uncertain = true;
        report("ADD failed: reconciliation required" + (rpc.error ? " error=" + rpc.error() : ""), path.rule, "");
        return false;
    }
    path.uuid = std::move(uuid);
    return true;
}

bool gobgp_flowspec_symmetric_t::erase_path(path_t& path, const transport_t& rpc, const report_t& report) {
    if (!path.uuid.empty()) report("DELETE attempt", path.rule, path.uuid);
    if (!path.uuid.empty() && rpc.remove(path.uuid)) {
        report("DELETE success", path.rule, path.uuid);
        path.uuid.clear();
        path.uncertain = false;
        return true;
    }
    if (path.uuid.empty() && !path.uncertain) return true;
    const auto error = rpc.error ? rpc.error() : "";
    const auto present = rpc.present(path.rule);
    if (present.has_value() && !*present) {
        report("DELETE confirmed absent in RIB", path.rule, path.uuid);
        path.uuid.clear();
        path.uncertain = false;
        return true;
    }
    report("DELETE pending: UUID retained or ADD ownership uncertain error=" + error, path.rule, path.uuid);
    return false;
}

void gobgp_flowspec_symmetric_t::fallback_protocol(const gobgp_flowspec_rule_key_t& key) {
    fallback_protocols.insert(protocol_key(key));
    for (auto& [other, entry] : entries) {
        if (same_protocol(key, other) && entry.wanted) {
            entry.fallback = true;
            entry.confirmed = false;
            entry.next_attempt = {};
        }
    }
}

void gobgp_flowspec_symmetric_t::tick(const transport_t& rpc, const active_t& active, const report_t& report,
                                    std::chrono::steady_clock::time_point now) {
    if (!active() && !withdrawn) unban();
    for (auto it = entries.begin(); it != entries.end();) {
        auto& key = it->first;
        auto& entry = it->second;
        if (now < entry.next_attempt) { ++it; continue; }
        if (!active() && !withdrawn) unban();
        entry.next_attempt = now + std::chrono::seconds(30);
        if (!entry.wanted) {
            const bool forward_gone = erase_path(entry.forward, rpc, report);
            const bool reverse_gone = !entry.reverse || erase_path(*entry.reverse, rpc, report);
            if (forward_gone && reverse_gone) { it = entries.erase(it); continue; }
            ++it;
            continue;
        }
        // Keep narrower protection until the covering fallback is confirmed.
        if (key.destination_port_present && entry.fallback) {
            const auto covering = entries.find(protocol_key(key));
            if (covering != entries.end() && covering->second.wanted && covering->second.escalation &&
                !covering->second.confirmed) {
                ++it;
                continue;
            }
        }
        if (!entry.fallback && !entry.confirmed) {
            const bool reverse_ok = !entry.reverse || ensure(*entry.reverse, rpc, active, report);
            const bool forward_ok = reverse_ok && ensure(entry.forward, rpc, active, report);
            if (forward_ok && active()) {
                entry.confirmed = true;
                // The reverse path is reported only as part of a confirmed pair.
                report(entry.reverse ? "Symmetric pair ADD success" : "ADD success",
                       entry.forward.rule, entry.forward.uuid);
            } else if (active() && entry.reverse) {
                report(reverse_ok ? "Forward redirect failed; fallback requested" :
                                    "Reverse redirect failed; fallback requested", entry.forward.rule, entry.forward.uuid);
                fallback_protocol(key);
                entry.next_attempt = now + std::chrono::seconds(30);
            }
        }
        if (entry.fallback && active()) {
            auto& path = entry.forward;
            if (path.rule.get_action().get_type() != bgp_flow_spec_action_types_t::FLOW_SPEC_ACTION_DISCARD) {
                if (!erase_path(path, rpc, report)) { ++it; continue; }
                bgp_flow_spec_action_t action;
                action.set_type(bgp_flow_spec_action_types_t::FLOW_SPEC_ACTION_DISCARD);
                path.rule.set_action(action);
                path.rule.ipv4_nexthops.clear();
            }
            if (!ensure(path, rpc, active, report)) {
                report("CRITICAL fallback discard unconfirmed", path.rule, path.uuid);
                ++it;
                continue;
            }
            const bool cleaned = !entry.reverse || erase_path(*entry.reverse, rpc, report);
            if (cleaned && entry.reverse) {
                entry.reverse.reset();
                if (entry.confirmed) report("Fallback reverse cleanup completed", path.rule, path.uuid);
            }
            if (!entry.confirmed) {
                report(cleaned ? "Fallback discard installed" : "Fallback discard installed; reverse cleanup pending",
                       path.rule, path.uuid);
                entry.confirmed = true;
            }
        }
        if (!active() && !withdrawn) unban();
        if (entry.confirmed && entry.escalation && !entry.cleanup_started && active()) {
            entry.cleanup_started = true;
            for (auto& [other, narrower] : entries) {
                if (same_protocol(key, other) && other.destination_port_present) {
                    narrower.wanted = false;
                    narrower.next_attempt = {};
                }
            }
        }
        ++it;
    }
}
