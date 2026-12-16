#pragma once

#include <string>

#include <grpc/grpc.h>
#include <grpc++/channel.h>

#include "../bgp_protocol.hpp"

#include "../fastnetmon_networks.hpp"

//
// MinGW has quite weird definitions which clash with field names in gRPC bindinds
// We need to apply some trickery to avoid complilation errors: 
// https://github.com/pavel-odintsov/fastnetmon/issues/977
//

#ifdef _WIN32

// Save previous values of these defines
#pragma push_macro("interface")
#pragma push_macro("IN")
#pragma push_macro("OUT")

#undef interface
#undef IN
#undef OUT

#endif


#include "../gobgp_client/gobgp.grpc.pb.h"
#include <gobgp_v4.grpc.pb.h>

#ifdef _WIN32

// Restore original values of these defines
#pragma pop_macro("interface")
#pragma pop_macro("IN")
#pragma pop_macro("OUT")

#endif

#ifdef __GNUC__
#pragma GCC diagnostic pop
#endif // __GNUC__

class flow_spec_rule_t;

class GrpcClient {
    public:
    GrpcClient(std::shared_ptr<grpc::Channel> channel);

    bool AnnounceFlowSpecIPv4(const flow_spec_rule_t& flow_spec_rule, std::string& add_path_uuid);
    bool WithdrawFlowSpecIPv4(const std::string& add_path_uuid);

    // Announce unicast or flow spec
    bool AnnounceCommonPrefix(dynamic_binary_buffer_t binary_nlri,
                              std::vector<dynamic_binary_buffer_t> bgp_attributes,
                              bool is_withdrawal,
                              unsigned int afi,
                              unsigned int safi);
    bool AnnounceUnicastPrefixLowLevelIPv4(const IPv4UnicastAnnounce& unicast_ipv4_announce, bool is_withdrawal);
    bool AnnounceUnicastPrefixLowLevelIPv6(const IPv6UnicastAnnounce& unicast_ipv6_announce, bool is_withdrawal);

    private:
    grpc::Status add_path(const apipb::AddPathRequest& request, apipb::AddPathResponse& response);
    grpc::Status delete_path(const apipb::DeletePathRequest& request);
    std::unique_ptr<api::GoBgpService::Stub> stub_v4_;
    std::unique_ptr<apipb::GobgpApi::Stub> stub_;
};
