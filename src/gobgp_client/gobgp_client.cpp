#include "gobgp_client.hpp"

#include "../all_logcpp_libraries.hpp"

#include "../bgp_protocol_flow_spec.hpp"
#include "../fast_library.hpp"

unsigned int gobgp_client_connection_timeout = 5;

extern log4cpp::Category& logger;

GrpcClient::GrpcClient(std::shared_ptr<grpc::Channel> channel) : stub_(api::GoBgpService::NewStub(channel)) {}

grpc::Status GrpcClient::add_path(const api::AddPathRequest& request, api::AddPathResponse& response) {
    grpc::ClientContext context;
    context.set_deadline(std::chrono::system_clock::now() + std::chrono::seconds(gobgp_client_connection_timeout));
    return stub_->AddPath(&context, request, &response);
}

grpc::Status GrpcClient::delete_path(const api::DeletePathRequest& request) {
    grpc::ClientContext context;
    context.set_deadline(std::chrono::system_clock::now() + std::chrono::seconds(gobgp_client_connection_timeout));
    api::DeletePathResponse response;
    return stub_->DeletePath(&context, request, &response);
}

// Announce unicast or flow spec
bool GrpcClient::AnnounceCommonPrefix(dynamic_binary_buffer_t binary_nlri,
                                      std::vector<dynamic_binary_buffer_t> bgp_attributes,
                                      bool is_withdrawal,
                                      unsigned int afi,
                                      unsigned int safi) {
    // We're not going to free this memory and we delegate it to gRPC
    // but we need to tell about it to PVS
    //+V773:SUPPRESS, class:Path, namespace:api
    api::Path* current_path = new api::Path;

    if (is_withdrawal) {
        current_path->set_is_withdraw(true);
    }

    // We're not going to free this memory and we delegate it to gRPC
    // but we need to tell about it to PVS
    //+V773:SUPPRESS, class:Family, namespace:api
    auto route_family = new api::Family;

    if (afi == AFI_IP) {
        route_family->set_afi(api::Family::AFI_IP);
    } else if (afi == AFI_IP6) {
        route_family->set_afi(api::Family::AFI_IP6);
    } else {
        logger << log4cpp::Priority::ERROR << "Unknown AFI";
        return false;
    }

    if (safi == SAFI_UNICAST) {
        route_family->set_safi(api::Family::SAFI_UNICAST);
    } else if (safi == SAFI_FLOW_SPEC_UNICAST) {
        route_family->set_safi(api::Family::SAFI_FLOW_SPEC_UNICAST);
    } else {
        logger << log4cpp::Priority::ERROR << "Unknown SAFI";
        return false;
    }

    current_path->set_allocated_family(route_family);
    current_path->set_nlri_binary(binary_nlri.get_pointer(), binary_nlri.get_used_size());

    for (auto bgp_attribute : bgp_attributes) {
        current_path->add_pattrs_binary(bgp_attribute.get_pointer(), bgp_attribute.get_used_size());
    }

    api::AddPathRequest request;
    request.set_table_type(api::TABLE_TYPE_GLOBAL);
    request.set_allocated_path(current_path);

    api::AddPathResponse response;

    // Don't be confused by name, it also can withdraw announces
    auto status = add_path(request, response);

    if (!status.ok()) {
        logger << log4cpp::Priority::ERROR << "AddPath request to BGP daemon failed with code: " << status.error_code()
               << " message " << status.error_message();

        return false;
    }

    return true;
}

bool GrpcClient::AnnounceFlowSpecIPv4(const flow_spec_rule_t& flow_spec_rule, std::string& add_path_uuid) {
    add_path_uuid.clear();
    last_error.clear();

    dynamic_binary_buffer_t binary_nlri;
    if (!encode_bgp_flow_spec_elements_into_bgp_mp_attribute(flow_spec_rule, binary_nlri, false)) {
        logger << log4cpp::Priority::ERROR << "Could not encode IPv4 FlowSpec NLRI";
        return false;
    }

    if (binary_nlri.get_used_size() == 0 or binary_nlri.get_pointer() == NULL) {
        logger << log4cpp::Priority::ERROR << "IPv4 FlowSpec NLRI is empty";
        return false;
    }

    std::vector<dynamic_binary_buffer_t> bgp_attributes = build_attributes_for_gobgp_flowspec_announce(flow_spec_rule);

    if (bgp_attributes.size() != 3) {
        logger << log4cpp::Priority::ERROR << "GoBGP IPv4 FlowSpec announce requires exactly three path attributes";
        return false;
    }

    for (const auto& bgp_attribute : bgp_attributes) {
        if (bgp_attribute.get_used_size() == 0 or bgp_attribute.get_pointer() == NULL) {
            logger << log4cpp::Priority::ERROR << "GoBGP IPv4 FlowSpec announce has an empty path attribute";
            return false;
        }
    }

    api::Path* current_path = new api::Path;
    auto route_family = new api::Family;

    route_family->set_afi(api::Family::AFI_IP);
    route_family->set_safi(api::Family::SAFI_FLOW_SPEC_UNICAST);

    current_path->set_allocated_family(route_family);
    current_path->set_nlri_binary(binary_nlri.get_pointer(), binary_nlri.get_used_size());

    for (const auto& bgp_attribute : bgp_attributes) {
        current_path->add_pattrs_binary(bgp_attribute.get_pointer(), bgp_attribute.get_used_size());
    }

    api::AddPathRequest request;
    request.set_table_type(api::TABLE_TYPE_GLOBAL);
    request.set_vrf_id("");
    request.set_allocated_path(current_path);

    api::AddPathResponse response;
    auto status = add_path(request, response);

    last_error = status.error_message();
    if (!status.ok()) {
        logger << log4cpp::Priority::ERROR << "AddPath request to BGP daemon failed with code: " << status.error_code()
               << " message " << status.error_message();
        return false;
    }

    add_path_uuid = response.uuid();
    return true;
}

bool GrpcClient::WithdrawFlowSpecIPv4(const std::string& add_path_uuid) {
    last_error.clear();
    if (add_path_uuid.empty()) {
        logger << log4cpp::Priority::ERROR << "Cannot withdraw IPv4 FlowSpec path with an empty AddPath UUID";
        return false;
    }

    api::DeletePathRequest request;
    request.set_table_type(api::TABLE_TYPE_GLOBAL);
    request.set_vrf_id("");
    request.set_uuid(add_path_uuid);

    auto status = delete_path(request);

    last_error = status.error_message();
    if (!status.ok()) {
        logger << log4cpp::Priority::ERROR << "DeletePath request to BGP daemon failed with code: " << status.error_code()
               << " message " << status.error_message();
        return false;
    }

    return true;
}

std::optional<bool> GrpcClient::HasFlowSpecIPv4(const flow_spec_rule_t& rule) {
    dynamic_binary_buffer_t nlri;
    if (!encode_bgp_flow_spec_elements_into_bgp_mp_attribute(rule, nlri, false)) return std::nullopt;
    const std::string expected(reinterpret_cast<const char*>(nlri.get_pointer()), nlri.get_used_size());
    api::ListPathRequest request;
    request.set_table_type(api::TABLE_TYPE_GLOBAL);
    request.mutable_family()->set_afi(api::Family::AFI_IP);
    request.mutable_family()->set_safi(api::Family::SAFI_FLOW_SPEC_UNICAST);
    request.set_enable_only_binary(true);
    request.set_enable_nlri_binary(true);
    grpc::ClientContext context;
    context.set_deadline(std::chrono::system_clock::now() + std::chrono::seconds(gobgp_client_connection_timeout));
    auto reader = stub_->ListPath(&context, request);
    api::ListPathResponse response;
    bool present = false;
    bool complete = true;
    while (reader->Read(&response)) {
        for (const auto& path : response.destination().paths()) {
            auto binary = path.nlri_binary();
            if (binary.empty()) complete = false;
            // GoBGP and other writers can encode an equality port using a single octet.
            if (binary.size() == 13 && binary[0] == 12 && (binary[1] == 1 || binary[1] == 2) &&
                binary[2] == 32 && binary[7] == 3 && static_cast<uint8_t>(binary[8]) == 0x81 &&
                (binary[10] == 5 || binary[10] == 6) && static_cast<uint8_t>(binary[11]) == 0x81) {
                binary[0] = 13;
                binary[11] = static_cast<char>(0x91);
                binary.insert(12, 1, '\0');
            }
            present |= binary == expected;
        }
    }
    if (!reader->Finish().ok() || !complete) return std::nullopt;
    return present;
}

bool GrpcClient::AnnounceUnicastPrefixLowLevelIPv4(const IPv4UnicastAnnounce& unicast_ipv4_announce, bool is_withdrawal) {
    dynamic_binary_buffer_t binary_nlri;
    auto binary_nlri_generation_result = unicast_ipv4_announce.generate_nlri(binary_nlri);

    if (!binary_nlri_generation_result) {
        logger << log4cpp::Priority::ERROR << "Could not encode NLRI for IPv4 unicast announce due to unsuccessful error code";
        return false;
    }

    if (binary_nlri.get_used_size() == 0 or binary_nlri.get_pointer() == NULL) {
        logger << log4cpp::Priority::ERROR << "Could not encode NLRI for IPv4 unicast announce";
        return false;
    }

    std::vector<dynamic_binary_buffer_t> bgp_attributes;

    if (!unicast_ipv4_announce.get_attributes(bgp_attributes)) {
        logger << log4cpp::Priority::ERROR << "Could not get attributes for IPv4 unicast announce";
        return false;
    }

    if (bgp_attributes.size() == 0) {
        logger << log4cpp::Priority::ERROR << "We got zero number of attributes";
        return false;
    }

    logger << log4cpp::Priority::DEBUG << "Got " << bgp_attributes.size() << " BGP attributes";

    return AnnounceCommonPrefix(binary_nlri, bgp_attributes, is_withdrawal, AFI_IP, SAFI_UNICAST);
}



bool GrpcClient::AnnounceUnicastPrefixLowLevelIPv6(const IPv6UnicastAnnounce& unicast_ipv6_announce, bool is_withdrawal) {
    // We need to prepare very fancy NLRI first: https://github.com/osrg/gobgp/issues/2673
    // To be more specific:
    // https://github.com/fujita/gobgp/blob/7e4d9a0e89b1fc5e4fc9865b7b6431a00dcb60e2/pkg/server/grpc_server_test.go#L48
    // And implementation details:
    // https://github.com/osrg/gobgp/blob/master/pkg/packet/bgp/bgp.go#L1501
    // https://github.com/osrg/gobgp/blob/master/pkg/packet/bgp/bgp.go#L1440

    dynamic_binary_buffer_t ipv6_nlri{};
    ipv6_nlri.set_buffer_size_in_bytes(256);

    if (!encode_ipv6_prefix(unicast_ipv6_announce.get_prefix(), ipv6_nlri)) {
        logger << log4cpp::Priority::ERROR << "Cannot encode prefix for IPv6 NLRI";
        return false;
    }

    // Normally, vector should be ordered in ascending order of attribute types
    // with the only exception for bgp_mp_reach_ipv6_attribute
    std::vector<dynamic_binary_buffer_t> bgp_attributes;

    dynamic_binary_buffer_t bgp_mp_reach_ipv6_attribute;
    bool craft_ipv6_mpreach_nlri_result =
        encode_ipv6_announces_into_bgp_mp_reach_attribute(unicast_ipv6_announce, bgp_mp_reach_ipv6_attribute);

    if (!craft_ipv6_mpreach_nlri_result) {
        logger << log4cpp::Priority::ERROR << "Can't encode MP reach NLRI for IPv6 announce";
        return false;
    }

    logger << log4cpp::Priority::DEBUG << "IPv6 MP reach NLRI attribute size is: " << bgp_mp_reach_ipv6_attribute.get_used_size();

    bgp_attributes.push_back(bgp_mp_reach_ipv6_attribute);

    bgp_attribute_origin origin_attr;

    dynamic_binary_buffer_t origin_as_binary_array;
    origin_as_binary_array.set_buffer_size_in_bytes(sizeof(origin_attr));
    origin_as_binary_array.append_data_as_object_ptr(&origin_attr);

    // It has attribute #1 and will be first in all the cases
    bgp_attributes.push_back(origin_as_binary_array);

    // TODO: this logic is copied as is from get_attributes() of IPv4 announces
    // We need to try ways to unify logic to craft such announces
    // AS Path should be here and it's #2
    if (unicast_ipv6_announce.as_path_asns.size() > 0) {
        // We have ASNs for AS_PATH attribute
        bgp_attribute_as_path_t bgp_attribute_as_path;

        // Populate attribute length
        bgp_attribute_as_path.attribute_length =
            sizeof(bgp_as_path_segment_element_t) + unicast_ipv6_announce.as_path_asns.size() * sizeof(uint32_t);

        logger << log4cpp::Priority::DEBUG << "AS_PATH attribute length: " << uint32_t(bgp_attribute_as_path.attribute_length);

        uint32_t as_path_attribute_full_length = sizeof(bgp_attribute_as_path_t) + bgp_attribute_as_path.attribute_length;

        logger << log4cpp::Priority::DEBUG << "AS_PATH attribute full length: " << as_path_attribute_full_length;

        dynamic_binary_buffer_t as_path_as_binary_array;
        as_path_as_binary_array.set_buffer_size_in_bytes(as_path_attribute_full_length);

        // Append attribute header
        as_path_as_binary_array.append_data_as_object_ptr(&bgp_attribute_as_path);

        bgp_as_path_segment_element_t bgp_as_path_segment_element;

        // Numbers of ASNs in list
        bgp_as_path_segment_element.path_segment_length = unicast_ipv6_announce.as_path_asns.size();

        logger << log4cpp::Priority::DEBUG
               << "AS_PATH segments number: " << uint32_t(bgp_as_path_segment_element.path_segment_length);

        // Append segment header
        as_path_as_binary_array.append_data_as_object_ptr(&bgp_as_path_segment_element);

        logger << log4cpp::Priority::DEBUG << "AS_PATH ASN number: " << unicast_ipv6_announce.as_path_asns.size();

        for (auto asn : unicast_ipv6_announce.as_path_asns) {
            // Append all ASNs in big endian encoding
            uint32_t asn_big_endian = fast_hton(asn);

            as_path_as_binary_array.append_data_as_object_ptr(&asn_big_endian);
        }

        if (as_path_as_binary_array.is_failed()) {
            logger << log4cpp::Priority::ERROR << "Issue with storing AS_PATH";
        }

        bgp_attributes.push_back(as_path_as_binary_array);
    }

    auto community_list = unicast_ipv6_announce.get_communities();

    if (!community_list.empty()) {
        // TODO: I copied this code from bgp_protocol.cpp from get_attributes() function. I think we can unify it

        // We have communities
        bgp_attribute_community_t bgp_attribute_community;

        // Each record has this of 4 bytes
        bgp_attribute_community.attribute_length = community_list.size() * sizeof(bgp_community_attribute_element_t);
        uint32_t community_attribute_full_length = sizeof(bgp_attribute_community_t) + bgp_attribute_community.attribute_length;

        dynamic_binary_buffer_t communities_list_as_binary_array;
        communities_list_as_binary_array.set_buffer_size_in_bytes(community_attribute_full_length);

        communities_list_as_binary_array.append_data_as_object_ptr(&bgp_attribute_community);

        for (auto bgp_community_element : community_list) {
            // Encode they in network byte order
            bgp_community_element.host_byte_order_to_network_byte_order();

            communities_list_as_binary_array.append_data_as_object_ptr(&bgp_community_element);
        }

        // Community is attribute #8
        bgp_attributes.push_back(communities_list_as_binary_array);
    }

    // Normally NLRI is empty for IPv6 announces but GoBGP uses pretty unusual approach to encode it described on top of this function
    return AnnounceCommonPrefix(ipv6_nlri, bgp_attributes, is_withdrawal, AFI_IP6, SAFI_UNICAST);
}
