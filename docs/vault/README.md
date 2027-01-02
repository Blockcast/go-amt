---
vault: 1
type: component
title: go-amt
summary: "AMT (RFC 7450) library in Go: joins a multicast group natively, or through a tunnel to a relay. Also the Solana shred receiver and merger."
tier: 1
product: multicast-delivery
status: draft
covers:
  - amtmode.go
  - conn_nocgo.go
  - broker/transport.go
  - broker/heartbeat.go
  - broker/delivery_targets.go
  - cmd/blockcast-shreds/main.go
  - cmd/shred-merger/main.go
  - cmd/shred-merger/metrics.go
  - cmd/shred-txfeed/main.go
  - receiver/metrics.go
  - metrics/sockbuf.go
  - shred/wire.go
  - txfeed/frame.go
  - .github/workflows/packaging.yml
  - .github/workflows/release.yml
stale-after-commits: 40
---

# go-amt

## 1. What it is

Most networks do not carry IP multicast. Automatic Multicast Tunneling (AMT, RFC 7450) fixes that: a **gateway** asks a
**relay** for a group, and the relay sends the group's packets back inside unicast UDP.

`go-amt` holds two things:

- **The library**, package `amt`. A program opens one multicast group and reads packets. The library joins the group
  natively, and can switch to an AMT tunnel when no native packets come. It is only the gateway side: there is no relay here.
- **The Solana shred programs.** Shreds are the packets in which a Solana validator sends out a block. The programs merge
  two shred streams, turn them into transactions, and deliver them to a validator with a quality score.

## 2. Where it sits

<!-- vault:connections -->
Links to and from other components are generated from the architecture models. Read them in the wiki (Blockcast staff only):
https://github.com/Blockcast/docs-vault/wiki/go-amt#2-where-it-sits

- **Who ships the library:** other Blockcast repos. They compile it into the multicast sender and receiver and into the
  mobile library. This repo publishes only the shred receiver `blockcast-shreds`. See section 5.
- **The repo is public.** Nothing private may go into a commit, an issue or a pull request.
- **Compile-time dependency:** the Rust library `amt-protocol`, a submodule:
  `url = https://github.com/Blockcast/amt-protocol.git` (`.gitmodules:3`). A build with cgo links it. A build without cgo
  uses Go code instead.
- **Architecture model:** `docs/likec4/go-amt.likec4`.

## 3. Interfaces

### 3.1 The Go types

| Type or function | Use | Cited |
|---|---|---|
| `MulticastConn` | one group, as a `net.PacketConn`. Blockcast's multicast sender and receiver use this one | `type MulticastConn struct {` (`conn.go:35`) |
| `ManagedConn` | the same, and it also works without cgo. `blockcast-shreds`, `txfeed-sub` and the phones use it | `type ManagedConn struct {` (`managed_conn.go:26`) |
| `RelayManager` | one tunnel to one relay. All `ManagedConn` of a process that name the same relay share it | `one per relay address` (`relay_manager.go:2046`) |
| `DiscoverRelays` | finds the relays of a multicast source in DNS (3.4) | `func DiscoverRelays(ctx context.Context, config DRIADConfig)` (`driad.go:144`) |
| `SetForcedReceiveBuffer` | raises a socket's receive buffer, and says so if the kernel gave less | `func SetForcedReceiveBuffer(fd int, bytes int) error` (`sockbuf_linux.go:20`) |
| `WriteSegments`, `EnableGRO` | many datagrams in one system call, to send and to receive. On `ErrSegmentsUnsupported` or `ErrGROUnsupported`, go on without. After `EnableGRO`, one read slot can hold several datagrams: split it with `SegmentSize` | `func SegmentSize(oob []byte) int` (`gro.go:67`) |

**`MulticastConn` is a different type in each build.** A field must work in `conn.go`, `conn_mobile.go` and
`conn_nocgo.go`, or `Open` must refuse it:

| Build | What `MulticastConn` is | Cited |
|---|---|---|
| Linux or macOS with cgo | the real one. Its IPv4 tunnel is `Gateway`, on the Rust library. Its IPv6 tunnel is a `ManagedConn` | `&& cgo && !purego` (`conn.go:1`) |
| Android, iOS | a wrapper around `ManagedConn` | `return &ManagedConn{` (`conn_managed.go:9`) |
| `CGO_ENABLED=0`, or the tag `purego` | a stub. It compiles, and `Open` always fails | `multicast connections require CGO; rebuild with CGO_ENABLED=1` (`conn_nocgo.go:50`) |

So there are two IPv4 tunnels, `Gateway` and `RelayManager`. A fix in one does not fix the other.

### 3.2 Fields that decide the path

| Field | What it does, and what unset means | Cited |
|---|---|---|
| `IFace`, `SrcAddr` | set both. A `MulticastConn` with a relay and no `IFace` can panic. A `ManagedConn` without `SrcAddr` does not open | `AMT source and group must be addresses of one family` (`managed_conn.go:283`) |
| `RelayAddr` | the relay. Unset means native only. So does a relay of the other IP family than the group | `return (relay.IP.To4() != nil) == group.Is4()` (`amtmode.go:19`) |
| `Mode` | unset is `AMTModeAuto`: native first, then the tunnel. `AMTModeNative` never tunnels. `AMTModeTunnel` never tries native, but does if there is no relay | `AMTModeAuto AMTMode = iota` (`amtmode.go:54`) |
| `ProbeWindow` | how long to wait for a native packet. **Anything below 10 seconds becomes 10 seconds**, unset too. `ManagedConn` (and so phones) keeps a value of 1 second or more, if set here rather than through `Timeout` | `if window < MinUsefulProbeWindow {` (`amtmode.go:158`) |
| `RelayHandshakeTimeout` | how long the relay may take to answer. **Below 2 seconds counts as unset**, and unset is 10 seconds | `if timeout < MinRelayHandshakeTimeout {` (`amtmode.go:100`) |
| `Timeout` | deprecated. It fills whichever of the two above is unset | `if probeWindow == 0 {` (`amtmode.go:31`) |
| `EnableDRIAD` | find the relay in DNS. Used only when no usable `RelayAddr` is set. It counts as a relay, so `Mode` applies: native first in auto, only native in `AMTModeNative`, only the tunnel in `AMTModeTunnel` | `planProbe(mode, hasRelay \|\| enableDRIAD, probeWindow)` (`amtmode.go:221`) |
| the same, on the real `MulticastConn` | `Open` fails, unless a `RelayAddr` is set too | `EnableDRIAD is only supported by the managed mobile path` (`conn.go:140`) |
| `Filter` | a packet filter on the native Linux socket. Refused when the plan could end in a tunnel, and on phones. macOS ignores it | `Filter requires AMTModeNative or no relay` (`amtmode.go:25`) |
| `RcvBufBytes`, `SndBufBytes` | the socket buffers. Without `CAP_NET_ADMIN` the kernel's `rmem_max` or `wmem_max` is the limit, and a warning is logged | `slog.Warn("amt: udp receive buffer clamped",` (`sockbuf.go:63`) |

**Where these values come from** is up to the program. For Blockcast's sender and receiver, the multicast page says it
([wiki](https://github.com/Blockcast/docs-vault/wiki/multicast#3-interfaces), for Blockcast staff). To see which relay and
timeout are in use, look for `relay=` and `timeout=` in the log line `amt: starting relay handshake` (section 5).

### 3.3 What a caller must know

- **`MulticastConn.Open` returns before the path is decided**, when a relay is set and native may be tried. The wait for a
  native packet runs in the background: `go mc.probeNativeV4(plan.Window)` (`conn.go:276`). Until it ends, `IsUsingTunnel()`
  says false. `ManagedConn.Open` waits for the result instead.
- **If the system refuses the native join, `MulticastConn.Open` fails** and does not try the tunnel, for example because `SrcAddr` is not an
  address of `IFace`: `failed to create conn %s on %s` (`conn.go:251`). A `ManagedConn` goes on to the relay.
- **One native packet in that window settles it.** If native stops later, the library does not start the tunnel. On a
  `ManagedConn`, and on the `MulticastConn` of Android and iOS, the caller can: `func (mc *ManagedConn) MoveToTunnel(` (`managed_conn.go:372`).
- **A failed handshake is not tried again** until the caller closes the connection and opens a new one. `ManagedConn.Open`
  returns the error. So does `MulticastConn.Open` with `AMTModeTunnel`. In auto mode an IPv4 `MulticastConn` only logs it: `IsUsingTunnel()` says true, a read that was waiting goes on
  waiting, and a new read gets "use of closed network connection". After a successful handshake, a silent relay is asked again and again.
- **When data came through the tunnel and stops for 2 seconds, the library asks the relay.** One that does not answer within about 3 seconds more
  counts as dead, and the library starts a new handshake: `DefaultSilenceLimit = 2 * time.Second` (`silence.go:15`). The fields
  `SilenceLimit` and `SilenceAnswer` change the two times. A relay that answers is kept: then only the source is silent.
- **Only a `ManagedConn` that found its relay in DNS moves to another address.** It asks DNS again after three failed attempts,
  after three such deaths with at most 10 minutes from one to the next, or after three reconnects in a row for want of data with a group subscribed (twice as many after each such move, up to 48, until data comes), `const rediscoverAfter = 3` (`relay_manager.go:1820`).
- **From the tunnel back to native:** an IPv4 `MulticastConn` goes back at the first native packet,
  `mc.watchNativeV4()` (`conn.go:335`). IPv6 and `ManagedConn` do not go back.
- **A tunnel cannot send:** `write not implemented for managed AMT tunnel` (`conn.go:870`).
- **`ManagedConn` keeps 100 tunnel packets** for a slow reader and drops the rest without a word:
  `mc.readBuffer = make(chan *DataPacket, 100)` (`managed_conn.go:158`).

### 3.4 Finding a relay: DRIAD (RFC 8777)

The library reverses the **source** address, asks DNS for the record type `DNSTypeAMTRELAY uint16 = 260` (`driad.go:33`), and
tries the relays in order of precedence, always on port 2268: `const DefaultPort = 2268` (`messages/common.go:22`).

- It asks over HTTPS, at Cloudflare, Google and Quad9: `var defaultDoHServers = []string{` (`driad.go:89`). It does not use the
  resolver of the device, except to find these three. `DoHServers` names others. `DNSServers` replaces them with plain DNS, for labs only.
- **An answer without DNSSEC is refused:** `if !config.AllowUnauthenticated && !resp.AuthenticatedData {` (`driad.go:295`).
  So a source whose zone is not signed has no relay.
- "No such name" from one resolver ends the search: `if resp.Rcode == dns.RcodeNameError {` (`driad.go:286`).

### 3.5 Programs

`CGO_ENABLED=0 go run ./cmd/<name> -h` prints the flags of `txfeed-sub`, `shred-soak` and, only on Linux, `shred-merger` and `shred-txfeed`. Those of
`blockcast-shreds` are in a table in `docs/operations/install.md`, which a test keeps equal to the code.

| Program | What it does | Main flags |
|---|---|---|
| `blockcast-shreds` | takes shreds from one or more feeds, scores the loss, sends them on to a validator. A multicast feed without `?relay=` never uses a tunnel. The only program in the releases | `NAME=ssm://SOURCE@GROUP:PORT[?relay=IP[:PORT]&iface=NAME]` (`cmd/blockcast-shreds/main.go:213`), `"dest-ip-ports", "", "comma-separated validator TVU` (`cmd/blockcast-shreds/main.go:215`) |
| `shred-merger` | merges two shred streams, removes duplicates, sends the "union" to several groups. Ask the owner before you add to it | `ADDR[:PORT]=KIND to emit the union on; repeatable` (`cmd/shred-merger/main.go:660`) |
| `shred-txfeed` | turns the union into Solana transactions. One group carries all but votes, each named program has its own, and 64 groups are shared by all programs | `"group-base", "232.0.3.0"` (`cmd/shred-txfeed/main.go:258`) |
| `txfeed-sub` | a client that prints those transactions. Good for a first test: section 4 | `NAME of a default named program to subscribe to` (`cmd/txfeed-sub/main.go:215`) |
| `amt_bridge` | sends one group on to a local UDP port. Needs cgo | `AMT relay address host:port (required)` (`cmd/amt_bridge/main.go:38`) |
| `shred-soak` | makes load for the memory test `soak.yml` | `target unique shreds per second` (`cmd/shred-soak/main.go:81`) |
| `amt_gw` | an old example with fixed addresses. Not a tool | `net.InterfaceByName("en0")` (`cmd/amt_gw/main.go:17`) |

### 3.6 Metrics, health, logs

| Name | What it shows | Cited |
|---|---|---|
| `bcast_shred_gw_*` | `blockcast-shreds`, at `/metrics` on `--http-addr`, port 8080 on localhost by default. The README explains the counters, `docs/operations/erasure-scoring.md` the rest | `const receiverMetricsNamespace = "bcast_shred_gw"` (`receiver/metrics.go:13`) |
| `/healthz` of `blockcast-shreds` | 503 until the first packet, and when the newest is older than `--health-max-age` (30 s). Never use it as a liveness probe | `/healthz ingress freshness window; readiness-shaped` (`cmd/blockcast-shreds/main.go:219`) |
| `shred_merger_*` | `shred-merger`, only with `-metrics-addr`. Start with `shred_merger_received_total` per input and `shred_merger_emitted_total` | `Namespace:   "shred_merger",` (`cmd/shred-merger/metrics.go:63`) |
| `amt_socket_buffer_clamped_total` | nothing: no program here registers it. Search the log for `clamped` | `func RegisterMetrics(r prometheus.Registerer) error {` (`metrics/sockbuf.go:42`) |
| `amt_relay_drops_total` | nothing here: only a relay would count it up, and this repo has none | `Name: "amt_relay_drops_total",` (`metrics/drops.go:37`) |

The library logs with Go's `slog`; its lines start with `amt:`. What they say about a tunnel: section 5.

### 3.7 Formats and contracts that other code depends on

| Contract | What it fixes | Cited |
|---|---|---|
| Rust interface | `amt_protocol.h` in the root is a copy of the header in the submodule. The two, and the library that gets linked, must be of one commit. A wrong pair compiles. Here only the tests in `cgo-test` then fail | `#cgo CFLAGS: -I${SRCDIR}` (`gateway.go:6`) |
| Shred frame | 28 bytes in front of each shred. Only what follows them in version 4 is a shred that a validator accepts | `3 = erasure-shard body, 4 = full shred body` (`shred/wire.go:13`) |
| Transaction frame | what `shred-txfeed` sends. Version 1 is a whole transaction, version 2 a piece. The browser player decodes it too | `Version 1, a whole transaction:` (`txfeed/frame.go:12`) |
| Session broker | routes, limits and error codes between `blockcast-shreds` and the broker in Network-Operator-Portal. Any change needs a new schema string | `TransportSchema = "gateway.transport.v3"` (`broker/transport.go:79`) |
| Delivery targets | with `--broker-url` the receiver sends to the targets that the broker names. **Nothing is then sent to `--dest-ip-ports`,** but `--delivery-wal` still does not start without it. Only one feed is allowed, and without a first answer it does not start | `SenderTransportSchema = "sender.transport.v1"` (`broker/delivery_targets.go:50`) |
| Heartbeat | what a receiver reports every 30 seconds: its version, packets and loss, per feed. Off without `--broker-url` | `HeartbeatSchema = "blockcast.shred-gw-heartbeat.v1"` (`broker/heartbeat.go:79`) |
| Delivery records | records for billing. `--delivery-wal` with `--delivery-records` writes them to a file; `--delivery-collector` also sends them to magma | `service CDNILogService {` (`receiver/delivery/cdnilog/cdni_log.proto:379`) |

## 4. Build, test, run

**Clone:** `git clone https://github.com/Blockcast/go-amt`. **Toolchain:** Go, `go 1.25.0` (`go.mod:3`) or newer. For cgo also `cargo`.

**Fast check**, about a minute, no submodule and no Rust:

```sh
CGO_ENABLED=0 go vet ./...
CGO_ENABLED=0 go test ./...
```

`TestKernelDoublesSetsockoptInput` fails, here and in the cgo block below, on a host whose `net.core.rmem_max` is the common default 212992, because it asks for more:
`const want = 262144` (`sockbuf_linux_test.go:107`). That is the host, not your change. CI passes.

**The code in Blockcast's sender and receiver** needs cgo. The fast check does not compile it:

```sh
git submodule update --init amt-protocol
make -C amt-protocol ffi
export CGO_ENABLED=1 CGO_LDFLAGS="-L$PWD/amt-protocol/target/release" LD_LIBRARY_PATH="$PWD/amt-protocol/target/release"
go vet ./... && go test ./...
```

Without the Rust library, a build with cgo fails: `cannot find -lamt_protocol`. With `CGO_ENABLED=0` or `-tags purego` it builds, but
then no `MulticastConn` opens (3.1). If an old copy lies in `/usr/local/lib`, it is linked without a word when `CGO_LDFLAGS` is not
set, and tests fail with `failed to create AMT gateway: 7`. More checks per area, such as phones and Windows: `REVIEW.md`, "Verification the author shows".

**See real data** (tried 2026-12-23, from a network of Blockcast). This only reads. It needs outgoing UDP, and tries native for 10
seconds, then the public AMT relay:

```sh
CGO_ENABLED=0 go run ./cmd/txfeed-sub -relay 69.25.95.128 -named jupiter-v6 -json -duration 25s
```

Without a network: `go run ./cmd/blockcast-shreds selftest --fixture`, with `CGO_ENABLED=0`.

**CI** starts on each push; none of it waits for a review. **CI does not test a pull request from a fork,** so do not take its checks as
a pass. Read the whole diff first. Then test it on a machine that holds no credentials. The check `test` runs without cgo, and `race` is
`CGO_ENABLED=1 go test -race -tags purego ./...`.
**`cgo-test:` (`.github/workflows/ci.yml:any`) is the only job that compiles the cgo code.** Only `test` and `race` block a merge, so
look at this one and all others yourself.

**Pull requests.** Fill in the template and paste what you ran. `REVIEW.md` has the rules that a reviewer checks. Files such as
`CLAUDE.md`, `REVIEW.md` and `CODEOWNERS` need an approval from a maintainer at Blockcast.

## 5. Deployment

**`blockcast-shreds`** is the only program that this repo publishes.

- **A push to `main`** builds the image `registry.blockcast.net/blockcast/go-amt/blockcast-shreds` with the tags `sha-<commit>` and
  `main`: `refs/heads/main) tags="${tags} main" ;;` (`.github/workflows/packaging.yml:any`). A commit can
  have no image: fast merges skip one, and old images are deleted. A pull needs a registry login.
- **A git tag `v*`** makes the image tags `<tag>` and `latest` (not for one like `v0.5.0-rc1`) and a signed GitHub release
  (`release.yml`). **It is public and final, and nothing runs `go test` on it.** Ask the owner, then tag a commit of `main` that
  passed the tests.
- **Install, update or go back** on a machine: [install.md](../operations/install.md), but read trap 8 first.

**The library runs nowhere by itself.** A program gets a change only when its own repo moves go-amt:

1. In that repo: `go get github.com/blockcast/go-amt@<full commit>`, then `go mod tidy`, and `go mod vendor` if it has a `vendor/`
   folder. Not `@latest`: that is the last tag, and `main` can be far ahead of it.
2. **If `git diff <old> <new> -- amt-protocol` prints anything here,** move that repo's `amt-protocol` to the same commit in the same
   change. It does from `v0.4.0` to `v0.5.0`. A wrong pair can build, and then no tunnel opens, IPv4 or IPv6.
3. **Go back:** revert that whole change, `go.mod` and submodule together. If another module of the program asks for the newer
   go-amt, revert that one as well: `go mod tidy` never lowers a version.

**Is your change in a program?** `go version -m <program> | grep go-amt` prints a version like `v0.5.1-0.<date>-<commit>`, or a tag. Then,
in this repo: `git merge-base --is-ancestor <your commit> <that commit or tag> && echo yes`.

**See a tunnel in the log:** `amt: starting relay handshake` (`gateway.go:478`), in auto mode after 10 seconds or more without a
native packet, then `amt: relay handshake complete` (`gateway.go:614`) or `amt: relay handshake failed` (`gateway.go:452`). **An IPv6
tunnel and a `ManagedConn` log none of the three,** so there an empty log proves nothing. In code, ask
`func (mc *ManagedConn) Stats()` (`managed_conn.go:912`), or on a `MulticastConn` `IsUsingTunnel()`: it has no `Stats`.

**Blockcast staff:** how a change reaches the sender and the receiver, what runs now and how to go back is in the wiki, on the pages
[multicast](https://github.com/Blockcast/docs-vault/wiki/multicast#5-deployment) and
[trafficcontrol](https://github.com/Blockcast/docs-vault/wiki/trafficcontrol#5-deployment).

## 6. Code map

| Path | Go files, with tests (2027-01-02) | What is there |
|---|---|---|
| root | 135 | package `amt`. Start at `amtmode.go`, which holds the whole decision between native and tunnel without a socket |
| `conn.go`, `gateway.go` | – | the real `MulticastConn`, and its IPv4 tunnel on the Rust library |
| `managed_conn*.go`, `relay_manager.go`, `transport*.go`, `protocol_*.go`, `fragment.go` | – | the tunnel of `ManagedConn` and of IPv6. With cgo it uses Rust, `protocol_cgo.go`; without, `protocol_pure.go` |
| `listen_*.go`, `probe.go`, `sockbuf*.go` | – | native joins per system, the wait for a first packet, socket buffers |
| `gso*.go`, `gro*.go`, `ecn*.go`, `control_flags.go` | – | many datagrams per system call; congestion marks |
| `driad.go` | – | relay discovery |
| `fakerelay*_test.go`, `fakenative*_test.go` | – | a relay and a native source inside a test. Use them for each change of the path decision |
| `messages/` | 10 | the AMT messages |
| `cmd/` | 32 | the programs of 3.5 |
| `shred/`, `erasure/`, `receiver/` | 54 | `blockcast-shreds`: parsing, scoring, delivery, metrics, billing records |
| `broker/` | 10 | the contract with the session broker, and its client |
| `txfeed/` | 19 | shreds to transactions, and their groups |
| `metrics/`, `internal/amtrelay/` | 5 | two shared counters; the parser of a relay address |
| `packaging/`, `Dockerfile`, `.goreleaser.yaml` | – | the systemd unit, the smoke test, the image and the release of `blockcast-shreds` |
| `iwa-amt-gateway/`, `*_wasm.go` | – | a gateway as a browser app. CI builds it |

## 7. Runbooks, decisions, contracts

- **Install and run `blockcast-shreds`:** [install](../operations/install.md) (parts are out of date: trap 8) ·
  [what the score means](../operations/erasure-scoring.md)
- **Decisions:** [native or tunnel](../architecture/amt-delivery-path-selection.md). Good for the reasons, not for what the code does: trap 9.
  There is no ADR directory
- **Reports:** [a feed that is not shreds](../demo/d5-payload-agnostic-receipt.md) ·
  [two feeds](../demo/community-call-two-arm-receipt.md) · [runs of 2026-10-13](../demo/receipts/2026-10-13/README.md) ·
  [run of 2026-10-16](../demo/receipts/2026-10-16/w75-rebaseline.md)
- **Agents:** [CLAUDE.md](../../CLAUDE.md) · [REVIEW.md](../../REVIEW.md)

## 8. Known traps

1. **A test is green and the program still has the bug.** `test` and `race` do not compile `conn.go` and `gateway.go`. Only `cgo-test` does.
2. **"It says tunnel, and nothing arrives."** On an IPv4 `MulticastConn`, read the log. `handshake failed`: nobody tries again (3.3).
   `no data from relay`: the relay answered but sends nothing, and the library goes on asking. If `dropped_for_sender` is not 0,
   messages do arrive, but not from the relay's address and port (`sender` names one): look for NAT or a load balancer on the path.
3. **"It says native, but native is dead."** A `MulticastConn` in auto mode says so until the wait ends: 10 seconds, or `ProbeWindow` if that is longer (3.3).
   An IPv6 one goes on saying so when its tunnel failed too. The next read returns the error.
4. **`IsUsingTunnel()` is false and packets stopped.** Native worked at the start. There is no switch later: 3.3.
5. **A relay timeout of 50 ms keeps a receiver off multicast.** Small values are raised now: 3.2. A build older than go-amt#49 does not
   do that.
6. **`udp receive buffer clamped` in the log.** Read `effective_ceiling`, not `allocated`: Linux reports twice what it gives,
   `return got/2 >= want` (`sockbuf_linux.go:50`). To get the whole buffer, raise the host's `net.core.rmem_max`, or give the program
   `CAP_NET_ADMIN`.
7. **A socket gets packets of another group.** Linux gives a socket every group that the host joined on its port. The library turns that off,
   `unix.IP_MULTICAST_ALL, 0` (`listen_multicast_linux.go:53`), **and binds the group, not `0.0.0.0`.** In a socket you open yourself, do
   both: from Linux 6.9 on, the option alone can give all packets of a group to the wrong socket.
8. **`install.md` is out of date in part.** It says `Per-shred deduplication state is **never reclaimed**`
   (`docs/operations/install.md:268`), that the health window is fixed, and that there is no AMT and no broker. See `--retain`,
   `--health-max-age`, `?relay=` and `--broker-url`. To update or go back: set `TAG` to another release, install the binary again, then
   `sudo systemctl restart blockcast-shreds`.
9. **Three more texts are out of date.** `README.md` says that a build with cgo and without the library is `Pure Go`: it fails, section 4. The design
   text on native or tunnel says that both paths start together, and that IPv6 has no tunnel. `docs/architecture/BLOCKCAST.md` lists
   `AMT relay implementation` (`docs/architecture/BLOCKCAST.md:16`), a file that does not exist.
10. **`@latest` is the last tag, not `main`.** See section 5.

## 9. Owner and contact

<!-- vault:owner -->
The wiki shows the owner of this page (Blockcast staff only):
https://github.com/Blockcast/docs-vault/wiki/go-amt#9-owner-and-contact

- **Review rules:** `REVIEW.md`, read by the review agent, Ally, from `main`.
