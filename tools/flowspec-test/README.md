# Manual IPv4 FlowSpec management

This standalone client talks to GoBGP over gRPC on `127.0.0.1:50051`. It
uses the GoBGP v4 gRPC API (4.12.0 or compatible 4.x). It works
independently of the FastNetMon daemon and supports redirect-to-IP,
discard and Route Target redirect.

## Build

Install a C++17 compiler, pkg-config, gRPC++ and Protobuf development headers,
protoc, and grpc_cpp_plugin. On Debian these are provided by `g++`,
`pkg-config`, `libgrpc++-dev`, `libprotobuf-dev`, `protobuf-compiler`, and
`protobuf-compiler-grpc`.

From the repository root:

```sh
cd tools/flowspec-test
bash build.sh
./flowspec-test --self-test
```

The build generates C++ bindings from the repository's shared GoBGP protobuf
definitions. The self-test checks the wire format offline.

## Manage rules

Use a lab GoBGP endpoint before trying the examples on a live network.
Replace the documentation addresses with the intended destination and
redirect next hop.

```sh
./flowspec-test announce 192.0.2.10/32 udp=123 192.0.2.20
./flowspec-test status
./flowspec-test status   192.0.2.10/32 udp=123 192.0.2.20
./flowspec-test withdraw 192.0.2.10/32 udp=123 192.0.2.20
```

A bare IPv4 destination is treated as a /32. The selector can be `icmp`,
`tcp=PORT`, `udp=PORT`, `tcp=any`, or `udp=any`. A numeric port is the
destination port. Use `src=PREFIX` for a source prefix and `tcp=src:PORT`
or `udp=src:PORT` for a source port. ICMP and `=any` omit the FlowSpec port component. For
example, `./flowspec-test announce 192.0.2.10/32 icmp 192.0.2.20` redirects
all IPv4 ICMP to that destination.

Examples for a forward and reverse pair, discard, and VRF redirect:

```sh
./flowspec-test announce 192.0.2.10/32 tcp=80 192.0.2.20
./flowspec-test announce src=192.0.2.10/32 tcp=src:80 192.0.2.21
./flowspec-test withdraw 192.0.2.10/32 tcp=80 192.0.2.20
./flowspec-test withdraw src=192.0.2.10/32 tcp=src:80 192.0.2.21
./flowspec-test announce 192.0.2.10/32 udp=53 discard
./flowspec-test withdraw 192.0.2.10/32 udp=53 discard
./flowspec-test announce 192.0.2.10/32 udp=53 rt=65666:666
./flowspec-test withdraw 192.0.2.10/32 udp=53 rt=65666:666
```

The original no-argument `announce` and `withdraw` commands operate on the
fixed TCP/UDP test pair for `195.138.67.231/32` with redirect to
`172.20.66.3`. Use the explicit form for other targets.

The tool stores UUIDs next to the executable. Use the same rule arguments
for announce and withdraw. Withdraw sends only the saved UUID to GoBGP.
`status` without arguments lists all locally tracked rules and checks
whether matching NLRI and action attributes are present in the RIB.
An RIB match alone does not prove ownership or installation on a router.
After a GoBGP restart, a saved UUID can refer to a path that no longer
exists. Failed deletes retain the UUID for manual review.

Before adding a rule, the tool checks the global IPv4 FlowSpec RIB for
the same NLRI. Coordinate with other writers because the RIB check and
announcement are separate RPCs. If an AddPath result is uncertain,
the rule is recorded as `pending` and automatic retries are blocked.
