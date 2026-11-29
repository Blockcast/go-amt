//go:build linux

package amt

import (
	"syscall"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

func groOOB(seg int32) []byte {
	b := make([]byte, syscall.CmsgSpace(4))
	h := (*syscall.Cmsghdr)(unsafe.Pointer(&b[0]))
	h.Level, h.Type = unix.IPPROTO_UDP, unix.UDP_GRO
	h.SetLen(syscall.CmsgLen(4))
	*(*int32)(unsafe.Pointer(&b[syscall.CmsgLen(0)])) = seg
	return b
}

// A marked GRO batch is N datagrams, not one read.
func TestMarkedDatagramsCountsEachCoalescedDatagram(t *testing.T) {
	ecn := make([]byte, ECNControlMessageLen)
	n := putECN(ecn, CE)
	oob := append(ecn[:n:n], groOOB(1200)...)
	if e, ok := ParseECN(oob); !ok || e != CE {
		t.Fatalf("ECN read from combined OOB: %v %v", e, ok)
	}
	for _, c := range []struct{ n, want int }{{1200, 1}, {3600, 3}, {3601, 4}} {
		if got, ok := MarkedDatagrams(oob, c.n); !ok || got != c.want {
			t.Errorf("n=%d: got %d ok=%v want %d", c.n, got, ok, c.want)
		}
	}
	if got, ok := MarkedDatagrams(ecn[:n], 900); !ok || got != 1 {
		t.Errorf("no GRO cmsg: got %d ok=%v want 1", got, ok)
	}
	bad := groOOB(1200)
	bad[syscall.CmsgLen(0)] = 0
	*(*int32)(unsafe.Pointer(&bad[syscall.CmsgLen(0)])) = 0
	if _, ok := MarkedDatagrams(bad, 3600); ok {
		t.Error("unreadable segment size must not count")
	}
}
