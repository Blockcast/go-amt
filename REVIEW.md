# REVIEW.md

What reviewers check here. Ally (the AI reviewer posting as `allyblockcast[bot]`) reads it from the default branch, never the PR head.
Edit it when Ally keeps flagging, or keeps missing, the same thing.

## What counts as a failure here

- A doc that does not work as written: a flag in `docs/operations/install.md` the binary does not register (a systemd restart loop), or download and verify steps that do not match the release assets.
- A receipt, `/metrics` or heartbeat figure that is wrong, differs across those surfaces, or varies between replays of one capture (README "Retention" says what is exact).
- A billing record that double- or under-bills: cumulative and delta fields swapped, a reset WAL sequence, a heartbeat change without a new schema string.
- AMT or ECN behavior that departs from RFC 7450 or RFC 6040.

## Review deeply

Full review plus security review; mark these "human review recommended".

- `.github/workflows/**`, `REVIEW.md`: CI and review rules. The repo is public, so `pull_request` jobs can run fork code.
- `.goreleaser.yaml`, `Dockerfile`, `packaging/**`: the published binary, image and systemd unit.
- `broker/**`, `receiver/delivery/**`: mTLS identity, tickets, billing records.
- `gateway.go`, `protocol_cgo.go`, `amt_protocol.h`, `amt-protocol`, `.gitmodules`: the Rust FFI boundary and its submodule URL and pin.
- `driad.go`, `protocol_pure.go`, `messages/**`: parse relay and DNS input from the network.
- `iwa-amt-gateway/webpack.wbn.js`: reads the bundle signing key.

## Skip

- `go.sum`, `iwa-amt-gateway/package-lock.json`, `**/*.pb.go`: confirm only that the `go.mod`, `package.json` or `.proto` next to them changed too.
- `txfeed/testdata/channel-vectors.json`: confirm only that it matches the output of `python3 txfeed/testdata/channel-vectors.py`.
- `graphify-out/**`, `iwa-amt-gateway/wasm_exec.js`, `**/testdata/*.bin*`: confirm only that they add nothing private; the repo is public.

## Do not flag

- Style that CI does not gate. CI runs `go vet`, not gofmt or staticcheck: import order, error-string case, and comment typos or placement are not findings.
- Comment wording, unless the comment claims a guarantee (a guard, a kernel version, an RFC section) the code no longer gives.
- A Suggestion already raised on an earlier head of the same PR.

## Recurring issues

- A `MulticastConn` field works in `conn.go`, `conn_nocgo.go` and `conn_mobile.go` (via `newManagedConn` into `ManagedConn`), or `Open` rejects it. Accepted and ignored is the bug.
- A change to an IPv4 path needs its IPv6 twin and a v6 test.
- A guard must be able to fail where it runs: a skipped test, a file the build tags deselect, or a kernel that cannot reproduce the bug all pass green.
- `pull_request` jobs stay on GitHub-hosted runners or keep the same-repository `if:` guard; publish and signing jobs never share a runner pool with them.
- The Rust handle (keepalive goroutine, read loop) and a subscription key (Subscribe, Unsubscribe) change under one lock; a failure path removes only its own holder.
- The `go` line in `go.mod` must not drop below what the locked modules need, and raising it raises it for every importer. The PR body says so, as for a removed exported field.

## Verification the author shows

- `go vet ./...` and `go test ./...` with `CGO_ENABLED=0`; `go test -race -tags purego ./...` with `CGO_ENABLED=1`.
- Mobile files or shared fields: `GOOS=android GOARCH=arm64 go vet ./...` and `GOOS=ios GOARCH=arm64 go build .`
- Build tags: `GOOS=windows GOARCH=amd64 go build ./...`, likewise for `js/wasm`, `darwin/arm64` and `darwin/amd64`.
- `conn.go`, `gateway.go`, `protocol_cgo.go`: only CI's `cgo-test` compiles them; it runs `make ffi` in `amt-protocol` first, which needs cargo.
- `docs/operations/`, `docs/demo/`: `go test ./cmd/blockcast-shreds/`.
- `packaging/`: `CGO_ENABLED=0 go build -o blockcast-shreds ./cmd/blockcast-shreds`, then `packaging/smoke-test.sh ./blockcast-shreds`.
- `iwa-amt-gateway/`: `cd iwa-amt-gateway && PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1 npm ci && npm run build && npm run test:unit`.
- The Testing section lists each command with its result. A new guard also shows it fails with the fix reverted.
