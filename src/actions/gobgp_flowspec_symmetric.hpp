#pragma once

#include "gobgp_flowspec_lifecycle.hpp"
#include <chrono>
#include <functional>

// Managed logical rules retain each physical path independently. A path with an
// uncertain AddPath result has no usable UUID and must never be deleted by NLRI.
class gobgp_flowspec_symmetric_t {
public:
    struct transport_t {
        std::function<std::optional<bool>(const flow_spec_rule_t&)> present;
        std::function<bool(const flow_spec_rule_t&, std::string&)> add;
        std::function<bool(const std::string&)> remove;
        std::function<std::string()> error;
    };
    using report_t = std::function<void(const std::string&, const flow_spec_rule_t&, const std::string&)>;
    using active_t = std::function<bool()>;

    struct path_t {
        flow_spec_rule_t rule;
        std::string uuid;
        bool uncertain = false;
    };
    struct logical_t {
        path_t forward;
        std::optional<path_t> reverse;
        bool wanted = true;
        bool fallback = false;
        bool confirmed = false;
        bool escalation = false;
        bool cleanup_started = false;
        std::chrono::steady_clock::time_point next_attempt{};
    };

    // Callers serialize operations for this victim, never under the common
    // lifecycle mutex. The active callback is rechecked before every AddPath.
    using rules_t = std::map<gobgp_flowspec_rule_key_t, logical_t>;
    bool add_rule(const gobgp_flowspec_rule_key_t& key, const flow_spec_rule_t& forward,
                  std::optional<flow_spec_rule_t> reverse, bool escalation);
    bool is_fallback(const gobgp_flowspec_rule_key_t& key) const;
    gobgp_flowspec_refresh_protocol_plan_t plan_refresh(
        const gobgp_flowspec_announce_request_t& protocol_only,
        const std::vector<gobgp_flowspec_announce_request_t>& ports, uint64_t max_ports) const;
    void unban();
    void tick(const transport_t&, const active_t&, const report_t&,
              std::chrono::steady_clock::time_point now);
    const rules_t& rules() const { return entries; }
    bool empty() const { return entries.empty(); }

private:
    static gobgp_flowspec_rule_key_t protocol_key(gobgp_flowspec_rule_key_t key);
    bool ensure(path_t&, const transport_t&, const active_t&, const report_t&);
    bool erase_path(path_t&, const transport_t&, const report_t&);
    void fallback_protocol(const gobgp_flowspec_rule_key_t&);
    rules_t entries;
    std::set<gobgp_flowspec_rule_key_t> fallback_protocols;
    bool withdrawn = false;
};
