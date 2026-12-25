//go:build !cgo && !js

package amt

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestWASMTestsPassUnderNode runs the tests in *_wasm_test.go, which only a
// js/wasm build selects, so that `go test ./...` in CI fails when one of them
// does.
func TestWASMTestsPassUnderNode(t *testing.T) {
	if testing.Short() {
		t.Skip("compiles the package for js/wasm; skipped under -short")
	}
	if _, err := exec.LookPath("node"); err != nil {
		if os.Getenv("CI") != "" {
			t.Fatal("node is not on PATH, and no other CI job runs the js/wasm tests")
		}
		t.Skip("node is not on PATH")
	}

	// Reading the sources, not only the tests, also keeps `go test` from reusing
	// a cached pass after one of them changed.
	files, err := filepath.Glob("*_wasm*.go")
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, f := range files {
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range regexp.MustCompile(`(?m)^func (Test\w+)\(`).FindAllSubmatch(src, -1) {
			names = append(names, string(name[1]))
		}
	}

	goroot, err := exec.Command("go", "env", "GOROOT").Output()
	if err != nil {
		t.Fatalf("go env GOROOT: %v", err)
	}
	runner := filepath.Join(strings.TrimSpace(string(goroot)), "lib", "wasm", "wasm_exec_node.js")
	binary := filepath.Join(t.TempDir(), "amt.wasm")
	build := exec.Command("go", "test", "-c", "-o", binary, ".")
	build.Env = append(build.Environ(), "GOOS=js", "GOARCH=wasm")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go test -c for js/wasm: %v\n%s", err, out)
	}
	run := exec.Command("node", "--stack-size=8192", runner, binary,
		"-test.v", "-test.timeout=5m", "-test.run=^("+strings.Join(names, "|")+")$")
	// wasm_exec.js refuses arguments plus environment above 8 KB, and the js/wasm
	// runtime dies on a GOMAXPROCS above 1, so pass on only what node needs.
	// os/exec adds SYSTEMROOT on Windows.
	for _, key := range []string{"PATH", "HOME", "TMPDIR"} {
		if value, ok := os.LookupEnv(key); ok {
			run.Env = append(run.Env, key+"="+value)
		}
	}
	out, err := run.CombinedOutput()
	if err != nil {
		t.Fatalf("js/wasm tests: %v\n%s", err, out)
	}
	// The test binary also exits 0 when it selected nothing.
	if passed := strings.Count("\n"+string(out), "\n--- PASS: "); passed == 0 || passed != len(names) {
		t.Errorf("%d of the %d js/wasm tests passed:\n%s", passed, len(names), out)
	}
}
