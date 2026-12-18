![logo](https://fastnetmon.com/wp-content/uploads/2018/01/cropped-new_logo_3var-e1515443553507-1-300x146.png)

Community Edition
===========
FastNetMon - A high-performance DDoS detector/sensor built on top of multiple packet capture engines: NetFlow, IPFIX, sFlow, AF_PACKET (port mirror).

What do we do?
--------------
We detect hosts in the deployed network sending or receiving large volumes of traffic, packets/bytes/flows per second and
perform a configurable action to handle that event. These configurable actions include notifying you, calling script or making BGP announcements. 

About this fork
---------------
This is an experimental fork of FastNetMon Community Edition. Its primary goal is GoBGP IPv4 FlowSpec mitigation.

Implemented FlowSpec capabilities include IPv4 FlowSpec announcements and withdrawals through GoBGP, redirect-to-IPv4, native discard, and RFC 7674 Route Target redirect actions, protocol-aware rules (TCP, UDP, ICMP, or destination-only), optional dominant destination-port classification for TCP/UDP attacks, and success notifications for FlowSpec changes.

This is not an official FastNetMon release and is not endorsed by or affiliated with FastNetMon LTD. The upstream project is [FastNetMon Community Edition](https://github.com/pavel-odintsov/fastnetmon). FastNetMon is a trademark of FastNetMon LTD.

This fork retains the original licensing and copyright notices. Applicable terms are available in [LICENSE](LICENSE) and the upstream [FastNetMon Community Edition Terms and Conditions](https://fastnetmon.com/fastnetmon-community-edition-terms-and-conditions/).

FNM-flowspec / GoBGP IPv4 FlowSpec
-----------------------------------
This fork adds dynamic IPv4 FlowSpec mitigation for deployments using the following path:

```text
FastNetMon -> GoBGP gRPC API -> BGP FlowSpec-capable routers
```

FlowSpec is intended to complement the existing RTBH and ExaBGP mechanisms. FastNetMon creates and withdraws FlowSpec paths dynamically through GoBGP's gRPC API. The UUID returned by GoBGP AddPath is retained in memory and used for the exact DeletePath withdrawal.

For manual IPv4 redirect-to-IP announcements and UUID-based withdrawals, see the [FlowSpec management utility](tools/flowspec-test/README.md).

Supported IPv4 matches are destination-only, TCP/UDP/ICMP protocol-only, and TCP/UDP destination-port rules. During the initial BAN, TCP and UDP use dominant destination-port classification; the default weighted dominance threshold is 70%. While a victim remains banned, optional active refresh uses current protocol PPS admission plus a fresh packet capture. It can add multiple significant TCP or UDP ports, each at the default 20% weighted sample share.

Port-specific rules are limited independently for each victim and protocol. The default maximum is four TCP ports and four UDP ports. If newly significant ports would exceed that limit, FastNetMon first installs a protocol-only rule, waits for successful GoBGP AddPath, then removes redundant port-specific rules. A failed protocol-only AddPath leaves the existing port rules in place. TCP and UDP lifecycles are independent; ICMP remains protocol-only. UNBAN withdraws all FlowSpec paths for the victim.

The values 70%, 20%, and four are defaults and can be changed in `fastnetmon.conf`:

```ini
gobgp = on
gobgp_flowspec = on
# redirect sends matching traffic to the example scrubber address below.
# discard removes matching traffic locally on the FlowSpec router.
# redirect-vrf sends matching traffic to a VRF selected by the Route Target below.
gobgp_flowspec_action = discard
gobgp_flowspec_action_tcp = redirect
gobgp_flowspec_action_udp = discard
gobgp_flowspec_action_icmp = discard
gobgp_flowspec_redirect_ipv4 = 172.20.66.3
gobgp_flowspec_redirect_rt = 65666:666

gobgp_flowspec_port_detection = on
gobgp_flowspec_port_min_samples = 10
gobgp_flowspec_port_dominance_percent = 70

gobgp_flowspec_rule_refresh = on
gobgp_flowspec_rule_refresh_interval = 5
gobgp_flowspec_refresh_port_min_share_percent = 20
gobgp_flowspec_max_port_rules_per_protocol = 4
```

The built-in FlowSpec action changed from `redirect` to `discard`. An explicit TCP, UDP, or ICMP override takes precedence over `gobgp_flowspec_action`. Omitted overrides and destination-only rules use the global action, or the built-in default if it is omitted. Set `gobgp_flowspec_action = redirect` explicitly to preserve redirect behavior when upgrading a configuration that relied on the old default.

Each action setting accepts `discard` (traffic-rate zero), `redirect` (IPv4 redirect-to-IP), or `redirect-vrf` (RFC 7674 Route Target redirect). With FlowSpec enabled, any effective `redirect` requires `gobgp_flowspec_redirect_ipv4` and any effective `redirect-vrf` requires `gobgp_flowspec_redirect_rt`. The global fallback counts because it applies to destination-only rules. `172.20.66.3` and `65666:666` are examples. The configuration above redirects TCP and discards UDP and ICMP.

`gobgp_flowspec_port_detection` enables TCP/UDP port analysis, `gobgp_flowspec_port_min_samples` sets the minimum trusted sample count, and `gobgp_flowspec_port_dominance_percent` controls initial dominant-port selection. `gobgp_flowspec_rule_refresh` and its interval enable refresh while a victim remains banned. `gobgp_flowspec_refresh_port_min_share_percent` controls additional refresh ports, while `gobgp_flowspec_max_port_rules_per_protocol` controls escalation to a protocol-only rule.

`redirect-vrf` has the following router-side model:

```text
FastNetMon / GoBGP -- FlowSpec RT Redirect target:65666:666 --> Router --> matching VRF
```

If the matching VRF has no usable route, matching traffic may become unreachable or be dropped according to router forwarding behavior. If the VRF has a route or default route toward a scrubber, matching traffic is forwarded according to that VRF routing table. Support and forwarding behavior are platform- and software-dependent; verify the feature on the target router before enabling enforcement.

GoBGP 4.12.0 or a compatible 4.x release is required. The gRPC client uses the v4 API.

### Symmetric redirect for scrubber gate mode

Symmetric redirect is disabled by default. Enable it individually for TCP, UDP or destination-only rules with `gobgp_flowspec_symmetric_redirect_tcp`, `gobgp_flowspec_symmetric_redirect_udp` and `gobgp_flowspec_symmetric_redirect_default`. Each enabled option requires its corresponding `_ip` IPv4 reverse next hop. For example:

```ini
gobgp_flowspec_symmetric_redirect_tcp = on
gobgp_flowspec_symmetric_redirect_tcp_ip = 172.20.66.5
```

The reverse next hop is an example. Only effective redirect-to-IP rules have a reverse path. The reverse matches the victim source prefix and the original destination port as source port. ICMP, discard and VRF redirects remain single rules. FastNetMon installs the reverse path first, then the forward path, retaining separate UUIDs. Refresh and escalation use logical attack rules for port limits. A confirmed broader pair precedes cleanup of narrower pairs. A failed pair triggers sticky discard fallback for the victim and protocol until UNBAN, with retries at 30-second intervals. Forward action changes use UUID deletion before a new AddPath. UNBAN cancels pending additions and retries cleanup.

GoBGP v4.12.0 ListPath does not expose the AddPath UUID. If an AddPath response is lost and the NLRI remains present, ownership cannot be established automatically. The lifecycle retains the unresolved operation and blocks conflicting additions. An operator must reconcile it. Coordinate writers to the same NLRI because RIB inspection and AddPath are separate operations. Successful RPCs establish acceptance by GoBGP; verify forwarding on the receiving router independently.

See [the manual FlowSpec utility](tools/flowspec-test/README.md) for explicit forward and reverse rule examples.

For operational safety, first test FlowSpec against a peer or router policy that accepts and observes generated NLRI without installing a forwarding action. Enable redirect or discard enforcement only after validating the generated rules and router policy.

Project 
-------
🌏️ [Official site](https://fastnetmon.com)  
⭐️ [FastNetMon Advanced, Commercial Edition](https://fastnetmon.com/product-overview/)  
🌟️ [FastNetMon Advanced, free one-month trial](https://fastnetmon.com/trial/)  
📜️ [FastNetMon Advanced and Community difference table](https://fastnetmon.com/compare-community-and-advanced/)  
📘️ [Detailed reference](https://fastnetmon.com/wp-content/uploads/2023/07/fastnetmon_community_book_20_jul_2023.pdf)  

Legal
--------------

📖 [FastNetMon Community Edition Terms and Conditions](https://fastnetmon.com/fastnetmon-community-edition-terms-and-conditions/)  
🔏️ [FastNetMon Community Edition Privacy Notice](https://fastnetmon.com/fastnetmon-community-edition-privacy-notice/)  

FastNetMon is a product of FastNetMon LTD, UK. FastNetMon ® is a registered trademark in the UK and EU.

By installing or using this software, you confirm that you have read and agree to the FastNetMon Community Edition T&Cs and Privacy Notice, which will apply to your installation and use of the software

### Installation
- [Linux install instructions](https://fastnetmon.com/install/)
- [macOS install instructions](https://formulae.brew.sh/formula/fastnetmon)
- [FreeBSD port](https://www.freshports.org/net-mgmt/fastnetmon/)

Supported packet capture engines
--------------------------------
- NetFlow v5, v9, v9 Lite
- IPFIX
- ![sFlow](http://sflow.org/images/sflowlogo.gif) v5
- PCAP
- AF_PACKET (recommended)
- AF_XDP (XDP based capture)
- Netmap (deprecated, still supported only for FreeBSD)
- PF_RING / PF_RING ZC (deprecated, available only for CentOS 6 in 1.2.0)

You can check out the [comparison table](https://fastnetmon.com/docs/capture_backends/) for all available packet capture engines.

Features
--------
- Detects DoS/DDoS in as little as 1-2 seconds
- Scales up to terabits on single server (sFlow, Netflow, IPFIX) or to 40G + in mirror mode
- Trigger block/notify script if an IP exceeds defined thresholds for packets/bytes/flows per second
- Thresholds can be configured per-subnet basis with the hostgroups feature
- [Email notifications](https://fastnetmon.com/docs/attack_report_example/) about detected attack
- Complete IPv6 support
- Prometheus support: system metrics and total traffic counters
- Flow and packet export to Kafka in JSON and Protobuf format
- Announce blocked IPs via BGP to routers with [ExaBGP](https://fastnetmon.com/docs/exabgp_integration/) or [GoBGP](https://fastnetmon.com/docs/gobgp-integration/) (recommended)
- Full integration with [Clickhouse](https://github.com/pavel-odintsov/fastnetmon/blob/7f0ad9c6cd2db3856607aeed04b5e8125fad3124/src/fastnetmon.conf#L287) [InfluxDB](https://fastnetmon.com/docs/influxdb_integration/) and [Graphite](https://fastnetmon.com/docs/graphite_integration/)
- [API](https://fastnetmon.com/docs/fastnetmon-community-api/)
- [Redis](https://fastnetmon.com/docs/redis/) integration
- MongoDB protocol support compatible with native [MongoDB](https://fastnetmon.com/docs/mongodb/) and [FerretDB](https://github.com/FerretDB/FerretDB)
- VLAN untagging in mirror and sFlow modes
- Capture attack fingerprints in PCAP format

We track [multiple](https://fastnetmon.com/docs-fnm-advanced/fastnetmon-usage-analytics/) platform and environment-specific metrics to understand ways how our product is being used and prioritise development accordingly. 

Official support groups:
-------
- [Mailing list](https://groups.google.com/g/fastnetmon)
- [Slack](https://slack.fastnetmon.com)
- IRC: #fastnetmon at irc.libera.chat:6697 (TLS) [web client](https://web.libera.chat/?channels=#fastnetmon)
- Telegram: [fastnetmon](https://t.me/fastnetmon)
- Discord: [fastnetmon](https://discord.fastnetmon.com)

Follow us at social media:
-------
- [Twitter](https://twitter.com/fastnetmon)
- [LinkedIn](https://www.linkedin.com/company/fastnetmon/)
- [Facebook](https://www.facebook.com/fastnetmon/)

### Router integration instructions
- [Juniper MX Routers](https://fastnetmon.com/docs/junos_integration/)

Complete integration with the following vendors
--------------------------------
- [Juniper integration](src/juniper_plugin)
- [A10 Networks Thunder TPS Appliance integration](src/a10_plugin)
- [MikroTik RouterOS](src/mikrotik_plugin)


Screenshots
------------
Command line interface
![Main screen image](docs/images/fastnetmon_screen.png)

------------
Standard Grafana dashboard
![Grafana total traffic](docs/images/grafana_total.png)

Example deployment scheme
--------------

![Network diagramm](docs/images/deploy.png)

Upstream versions in different distributions
--------------

[![FastNetMon upstream distro packaging status](https://repology.org/badge/vertical-allrepos/fastnetmon.svg)](https://repology.org/project/fastnetmon/versions) 

Snap: [![fastnetmon-community](https://snapcraft.io/fastnetmon-community/badge.svg)](https://snapcraft.io/fastnetmon-community)
