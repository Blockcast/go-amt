//go:build !linux

package amt

import "testing"

// Off linux (macOS, iOS) the ECN read must say "unavailable", never Not-ECT.
func TestECNUnavailableOffLinux(t *testing.T) {
	// A well-formed IPv4 TOS cmsg must still not be parsed.
	if e, ok := ParseECN([]byte{0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}); ok || e != 0 {
		t.Fatalf("ParseECN = (%d,%v), want (0,false)", e, ok)
	}
	enableOuterECN(-1, false) // no-op: must not panic or touch the fd
	var st outerECNState
	if e, ok := st.get(); ok || e != 0 {
		t.Fatalf("outerECNState.get = (%d,%v), want unavailable", e, ok)
	}
}
