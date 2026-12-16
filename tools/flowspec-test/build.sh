#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
proto_dir=../../src/gobgp_client
mkdir -p build
protoc -I "$proto_dir" --cpp_out=build --grpc_out=build \
    --plugin="protoc-gen-grpc=$(command -v grpc_cpp_plugin)" \
    "$proto_dir/gobgp.proto" "$proto_dir/gobgp_v4.proto"
c++ -std=c++17 -O2 -Wall -Wextra -Wpedantic -I build \
    flowspec-test.cpp build/gobgp.pb.cc build/gobgp.grpc.pb.cc \
    build/gobgp_v4.pb.cc build/gobgp_v4.grpc.pb.cc \
    $(pkg-config --cflags --libs grpc++ protobuf) -pthread -o flowspec-test
