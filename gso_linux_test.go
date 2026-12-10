//go:build linux && !android && cgo && !purego

// These tests reach conn.go's unexported conn4/conn6/activeTunnel fields, so
// they must be selected under exactly the same conditions as conn.go itself --
// restricted to linux, because they also drive the real UDP_SEGMENT syscall.
// Tagged only `linux` they compile in the CGO_ENABLED=0 `test` lane, the
// -tags purego `race` lane and the GOOS=android `mobile-typecheck` lane, where
// MulticastConn is the stub and has no such fields.

package amt

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"testing"
	"time"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"
)

// loopbackPair returns a receiving socket and an ipv4.PacketConn to send from.
// The sender binds the wildcard address so a control message may override the
// source address; tests that do not set one are unaffected.
func loopbackPair(t *testing.T) (net.PacketConn, *ipv4.PacketConn, *net.UDPAddr) {
	t.Helper()
	rx, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen rx: %v", err)
	}
	t.Cleanup(func() { rx.Close() })
	tx, err := net.ListenPacket("udp4", "0.0.0.0:0")
	if err != nil {
		t.Fatalf("listen tx: %v", err)
	}
	t.Cleanup(func() { tx.Close() })
	return rx, ipv4.NewPacketConn(tx), rx.LocalAddr().(*net.UDPAddr)
}

// readDatagrams drains exactly want datagrams, then asserts none follow.
func readDatagrams(t *testing.T, rx net.PacketConn, want int) [][]byte {
	t.Helper()
	out := make([][]byte, 0, want)
	buf := make([]byte, 1<<16)
	for i := 0; i < want; i++ {
		if err := rx.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
			t.Fatalf("set deadline: %v", err)
		}
		n, _, err := rx.ReadFrom(buf)
		if err != nil {
			t.Fatalf("datagram %d of %d: %v", i, want, err)
		}
		out = append(out, append([]byte(nil), buf[:n]...))
	}
	assertNoMoreDatagrams(t, rx)
	return out
}

func assertNoMoreDatagrams(t *testing.T, rx net.PacketConn) {
	t.Helper()
	if err := rx.SetReadDeadline(time.Now().Add(150 * time.Millisecond)); err != nil {
		t.Fatalf("set deadline: %v", err)
	}
	buf := make([]byte, 1<<16)
	n, _, err := rx.ReadFrom(buf)
	if err == nil {
		t.Fatalf("unexpected extra datagram of %d bytes", n)
	}
	var ne net.Error
	if !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("want a read timeout, got %v", err)
	}
}

// TestAppendUDPSegmentCmsg pins the wire form of the control message, parsed
// back through the kernel's own header layout. This is the piece that cannot
// be expressed via ipv4.ControlMessage, so nothing else would catch a wrong
// level, type, or length -- the kernel would simply ignore an unrecognised
// cmsg and emit one jumbo datagram instead of N, which looks like success.
func TestAppendUDPSegmentCmsg(t *testing.T) {
	got := appendUDPSegmentCmsg(nil, 1366)
	msgs, err := unix.ParseSocketControlMessage(got)
	if err != nil {
		t.Fatalf("ParseSocketControlMessage: %v", err)
	}
	if len(msgs) != 1 {
		t.Fatalf("got %d control messages, want 1", len(msgs))
	}
	h := msgs[0].Header
	if h.Level != unix.IPPROTO_UDP {
		t.Errorf("Level = %d, want IPPROTO_UDP (%d)", h.Level, unix.IPPROTO_UDP)
	}
	if h.Type != unix.UDP_SEGMENT {
		t.Errorf("Type = %d, want UDP_SEGMENT (%d)", h.Type, unix.UDP_SEGMENT)
	}
	if int(h.Len) != unix.CmsgLen(2) {
		t.Errorf("Len = %d, want CmsgLen(2) = %d", h.Len, unix.CmsgLen(2))
	}
	if v := binary.NativeEndian.Uint16(msgs[0].Data); v != 1366 {
		t.Errorf("segment size = %d, want 1366", v)
	}
}

// TestAppendUDPSegmentCmsgPreservesExisting proves the UDP cmsg is appended
// beside the IP-level one rather than overwriting it. Losing IP_PKTINFO would
// silently change the source address and egress interface of every segment.
func TestAppendUDPSegmentCmsgPreservesExisting(t *testing.T) {
	cm := &ipv4.ControlMessage{IfIndex: 1, TTL: 8}
	got := appendUDPSegmentCmsg(cm.Marshal(), 800)
	msgs, err := unix.ParseSocketControlMessage(got)
	if err != nil {
		t.Fatalf("ParseSocketControlMessage: %v", err)
	}
	if len(msgs) < 2 {
		t.Fatalf("got %d control messages, want the IP-level ones plus UDP_SEGMENT", len(msgs))
	}
	last := msgs[len(msgs)-1]
	if last.Header.Level != unix.IPPROTO_UDP || last.Header.Type != unix.UDP_SEGMENT {
		t.Fatalf("last cmsg is level %d type %d, want UDP_SEGMENT",
			last.Header.Level, last.Header.Type)
	}
	var sawIP bool
	for _, m := range msgs[:len(msgs)-1] {
		if m.Header.Level == unix.IPPROTO_IP {
			sawIP = true
		}
	}
	if !sawIP {
		t.Error("the IP-level control message did not survive the append")
	}
}

// TestAppendUDPSegmentCmsgDoesNotWriteIntoCallerCapacity pins the ownership
// half of the oob contract. writeSegments takes oob []byte and states nothing
// about who owns its backing array, so the guarantee has to live in the
// function that relies on it.
//
// The shape that breaks is the one this path invites: hoisting a scratch oob
// out of a per-block send loop to stop allocating per datagram. A plain append
// into a slice with spare capacity writes the UDP cmsg in place, so the caller
// gets its own buffer mutated under it -- silently, since the returned slice
// is correct either way and the corrupted region is past len(oob).
func TestAppendUDPSegmentCmsgDoesNotWriteIntoCallerCapacity(t *testing.T) {
	cm := (&ipv4.ControlMessage{IfIndex: 1, TTL: 8}).Marshal()
	// A caller-owned buffer with room to spare, i.e. what a hoisted scratch
	// oob looks like. Fill the spare region so any in-place write shows up.
	scratch := make([]byte, len(cm), len(cm)+unix.CmsgSpace(2)+16)
	copy(scratch, cm)
	spare := scratch[len(cm):cap(scratch)]
	for i := range spare {
		spare[i] = 0xAA
	}

	got := appendUDPSegmentCmsg(scratch, 1366)

	for i, b := range scratch[len(cm):cap(scratch)] {
		if b != 0xAA {
			t.Fatalf("byte %d of the caller's spare capacity became %#x: the UDP "+
				"cmsg was written into the caller's backing array, so a hoisted "+
				"scratch oob would be corrupted on every send", i, b)
		}
	}

	// The copy must still carry the cmsg -- forcing an allocation is only
	// correct if the returned slice is unchanged by it.
	msgs, err := unix.ParseSocketControlMessage(got)
	if err != nil {
		t.Fatalf("ParseSocketControlMessage: %v", err)
	}
	last := msgs[len(msgs)-1]
	if last.Header.Level != unix.IPPROTO_UDP || last.Header.Type != unix.UDP_SEGMENT {
		t.Fatalf("last cmsg is level %d type %d, want UDP_SEGMENT",
			last.Header.Level, last.Header.Type)
	}
	if v := binary.NativeEndian.Uint16(last.Data); v != 1366 {
		t.Fatalf("segment size = %d, want 1366", v)
	}
}

// TestWriteSegmentsEmitsSeparateDatagramsInOrder is the load-bearing test: one
// syscall must put N distinct, correctly sized datagrams on the wire, in order,
// byte-identical to the slices a per-datagram sender would have written.
func TestWriteSegmentsEmitsSeparateDatagramsInOrder(t *testing.T) {
	for _, tc := range []struct {
		name        string
		segmentSize int
		total       int
		wantSizes   []int
	}{
		{"short last segment", 1366, 11*1366 + 700, append(repeat(1366, 11), 700)},
		{"exact multiple", 400, 5 * 400, repeat(400, 5)},
		{"single segment", 400, 400, repeat(400, 1)},
		{"shorter than one segment", 400, 137, []int{137}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rx, pc, dst := loopbackPair(t)
			payload := make([]byte, tc.total)
			for i := range payload {
				payload[i] = byte(i % 251)
			}

			n, err := writeSegments(pc, payload, tc.segmentSize, nil, dst)
			if err != nil {
				t.Fatalf("writeSegments: %v", err)
			}
			if n != tc.total {
				t.Fatalf("wrote %d bytes, want %d", n, tc.total)
			}

			got := readDatagrams(t, rx, len(tc.wantSizes))
			var off int
			for i, want := range tc.wantSizes {
				if len(got[i]) != want {
					t.Fatalf("datagram %d is %d bytes, want %d", i, len(got[i]), want)
				}
				if !bytes.Equal(got[i], payload[off:off+want]) {
					t.Fatalf("datagram %d differs from payload[%d:%d]", i, off, off+want)
				}
				off += want
			}
			if off != tc.total {
				t.Fatalf("datagrams covered %d bytes of %d", off, tc.total)
			}
		})
	}
}

// TestWriteSegmentsCarriesControlMessage proves the IP-level control message is
// not merely accepted alongside UDP_SEGMENT but actually applied: every emitted
// segment leaves with the requested source address. Asserting only that the
// send did not error would pass with the control message dropped entirely,
// which on the sender would silently change the source of every packet.
//
// The source address is the observable because it is the field the multicast
// sender actually sets. TTL was tried first and is not usable here: a requested
// TTL of 7 came back as 64 on loopback.
func TestWriteSegmentsCarriesControlMessage(t *testing.T) {
	rx, pc, dst := loopbackPair(t)
	const wantSrc = "127.0.0.7"
	cm := &ipv4.ControlMessage{Src: net.ParseIP(wantSrc)}

	payload := bytes.Repeat([]byte("x"), 3*200)
	if _, err := writeSegments(pc, payload, 200, cm.Marshal(), dst); err != nil {
		t.Fatalf("writeSegments with control message: %v", err)
	}
	assertAllFrom(t, rx, 3, wantSrc)
}

// TestMulticastConnWriteSegmentsAppliesControlMessage is the method-level
// counterpart: it proves WriteSegments marshals the caller's control message
// rather than discarding it on the way to the syscall.
func TestMulticastConnWriteSegmentsAppliesControlMessage(t *testing.T) {
	rx, pc, dst := loopbackPair(t)
	mc := &MulticastConn{conn4: pc, IFace: &net.Interface{MTU: 1500}}
	const wantSrc = "127.0.0.9"

	payload := bytes.Repeat([]byte("y"), 4*300)
	if _, err := mc.WriteSegments(payload, 300, &ipv4.ControlMessage{Src: net.ParseIP(wantSrc)}, dst); err != nil {
		t.Fatalf("WriteSegments: %v", err)
	}
	assertAllFrom(t, rx, 4, wantSrc)
}

// assertAllFrom drains want datagrams and requires every one to originate from
// wantSrc, then requires that no more follow.
func assertAllFrom(t *testing.T, rx net.PacketConn, want int, wantSrc string) {
	t.Helper()
	buf := make([]byte, 1<<16)
	for i := 0; i < want; i++ {
		if err := rx.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
			t.Fatalf("set deadline: %v", err)
		}
		_, from, err := rx.ReadFrom(buf)
		if err != nil {
			t.Fatalf("datagram %d of %d: %v", i, want, err)
		}
		host, _, err := net.SplitHostPort(from.String())
		if err != nil {
			t.Fatalf("parse %s: %v", from, err)
		}
		if host != wantSrc {
			t.Fatalf("datagram %d came from %s, want %s: the control message did "+
				"not reach the kernel", i, host, wantSrc)
		}
	}
	assertNoMoreDatagrams(t, rx)
}

// TestWriteSegmentsRejectionEmitsNothing is the test the fallback rests on.
// The whole duplicate-free fallback argument is that a refused segmented send
// puts ZERO frames on the wire, so re-sending the same buffer per datagram
// cannot double-deliver. If the kernel ever emitted a prefix before failing,
// the fallback would silently duplicate traffic on a live group -- so this
// asserts the atomicity directly rather than trusting the measurement.
func TestWriteSegmentsRejectionEmitsNothing(t *testing.T) {
	rx, pc, dst := loopbackPair(t)

	// Over the segment cap: measured to return EINVAL. writeSegments is called
	// directly so the pre-check cannot mask the kernel's behaviour.
	segments := UDPMaxSegments + 72
	payload := make([]byte, segments*100)

	n, err := writeSegments(pc, payload, 100, nil, dst)
	if err == nil {
		t.Fatalf("writeSegments accepted %d segments, want a refusal", segments)
	}
	if !errors.Is(err, ErrSegmentsUnsupported) {
		t.Fatalf("error %v does not wrap ErrSegmentsUnsupported, so the caller "+
			"would surface it instead of falling back", err)
	}
	if n != 0 {
		t.Fatalf("refused send reported %d bytes written, want 0", n)
	}
	assertNoMoreDatagrams(t, rx)
}

// TestUDPMaxSegmentsMatchesKernel pins the constant to the kernel's real cap
// instead of to itself. The table tests above all express their bounds in terms
// of UDPMaxSegments, so they move with the constant and cannot catch a wrong
// value -- "correcting" 128 to the widely-cited 64 left every one of them green
// while silently pushing 65..128-segment batches onto the slower fallback.
//
// So assert against the kernel: exactly UDPMaxSegments must be accepted, and one
// more must be refused. A failure here means the constant and the running kernel
// disagree -- if a newer kernel accepts more, the constant is stale and can be
// raised; if it accepts fewer, it must be lowered.
func TestUDPMaxSegmentsMatchesKernel(t *testing.T) {
	const segment = 100

	t.Run("cap is accepted", func(t *testing.T) {
		rx, pc, dst := loopbackPair(t)
		n, err := writeSegments(pc, make([]byte, UDPMaxSegments*segment), segment, nil, dst)
		if err != nil {
			t.Fatalf("kernel refused %d segments, which UDPMaxSegments claims is allowed: %v",
				UDPMaxSegments, err)
		}
		if n != UDPMaxSegments*segment {
			t.Fatalf("wrote %d bytes, want %d", n, UDPMaxSegments*segment)
		}
		readDatagrams(t, rx, UDPMaxSegments)
	})

	t.Run("one over the cap is refused", func(t *testing.T) {
		rx, pc, dst := loopbackPair(t)
		if _, err := writeSegments(pc, make([]byte, (UDPMaxSegments+1)*segment), segment, nil, dst); err == nil {
			t.Fatalf("kernel accepted %d segments, so UDPMaxSegments (%d) understates its "+
				"real cap and batches are falling back needlessly",
				UDPMaxSegments+1, UDPMaxSegments)
		}
		assertNoMoreDatagrams(t, rx)
	})
}

// TestMaxSegmentedPayloadBytesMatchesKernel is TestUDPMaxSegmentsMatchesKernel
// for the other cap, and exists for the same reason: every table row in
// gso_test.go expresses its bound as maxSegmentedPayloadBytes or +1, so they
// move with the constant and assert only that checkSegmentBatch agrees with
// itself. The constant shipped at 65535, one recorded probe above the highest
// total ever measured as accepted (45 x 1366 = 61470), and the real ceiling is
// 28 bytes below it -- a gap no table test could see.
//
// As with the segment cap, being wrong here is a cost bug rather than a
// correctness one: the kernel refuses with EMSGSIZE, that is classified as
// ErrSegmentsUnsupported, and nothing reaches the wire. But an overstated
// ceiling means every batch in the gap pays a doomed syscall before falling
// back, which is the syscall this whole path exists to avoid. So assert
// against the kernel in both directions and fail, do not skip.
func TestMaxSegmentedPayloadBytesMatchesKernel(t *testing.T) {
	// Picked so segmentCount stays well under UDPMaxSegments at both totals;
	// otherwise the segment cap refuses first and this test would pass without
	// the byte cap ever being reached. 1366 x 47 = 64202 and 1366 x 48 = 65568,
	// so 65507 and 65508 both fall in the same bucket and segmentCount returns
	// 48 for each -- well under the 128-segment cap, so it cannot bind first.
	const segment = 1366

	// Assert the premise rather than only stating it. If segment is ever retuned
	// so the segment cap binds first, the subtests below do not pass vacuously --
	// they fail, but they MISATTRIBUTE: "cap is accepted" reports that
	// maxSegmentedPayloadBytes overstates the real ceiling, when the kernel
	// actually returned EINVAL for too many segments and never evaluated the byte
	// ceiling at all. Measured at segment=400: the bare failure reads "kernel
	// refused 65507 bytes ... the constant overstates the real ceiling",
	// wrapping "invalid argument". That sends the next reader to change a correct
	// constant. This loop names the real cause instead.
	for _, total := range []int{maxSegmentedPayloadBytes, maxSegmentedPayloadBytes + 1} {
		if got := segmentCount(total, segment); got > UDPMaxSegments {
			t.Fatalf("segment=%d puts %d bytes at %d segments, over the %d cap: "+
				"the kernel refuses on the segment cap before the byte ceiling is "+
				"reached, so a failure below would blame maxSegmentedPayloadBytes "+
				"for this test's own parameter", segment, total, got, UDPMaxSegments)
		}
	}

	t.Run("cap is accepted", func(t *testing.T) {
		rx, pc, dst := loopbackPair(t)
		n, err := writeSegments(pc, make([]byte, maxSegmentedPayloadBytes), segment, nil, dst)
		if err != nil {
			t.Fatalf("kernel refused %d bytes, which maxSegmentedPayloadBytes claims "+
				"is allowed, so the constant overstates the real ceiling and every "+
				"batch in the gap pays a doomed syscall: %v", maxSegmentedPayloadBytes, err)
		}
		if n != maxSegmentedPayloadBytes {
			t.Fatalf("wrote %d bytes, want %d", n, maxSegmentedPayloadBytes)
		}
		readDatagrams(t, rx, segmentCount(maxSegmentedPayloadBytes, segment))
	})

	t.Run("one over the cap is refused", func(t *testing.T) {
		rx, pc, dst := loopbackPair(t)
		if _, err := writeSegments(pc, make([]byte, maxSegmentedPayloadBytes+1), segment, nil, dst); err == nil {
			t.Fatalf("kernel accepted %d bytes, so maxSegmentedPayloadBytes (%d) "+
				"understates its real cap and batches are falling back needlessly",
				maxSegmentedPayloadBytes+1, maxSegmentedPayloadBytes)
		}
		assertNoMoreDatagrams(t, rx)
	})
}

// TestRetrySegmentedSend covers the other branch no socket can reach. EAGAIN
// needs a full send buffer and EINTR needs a signal landing mid-call, so the
// predicate is untestable end-to-end -- and getting it wrong is silent in both
// directions: too narrow and an interrupted send surfaces as a bare error that
// wraps nothing, so the caller fails instead of falling back; too wide and a
// real refusal is reissued forever.
func TestRetrySegmentedSend(t *testing.T) {
	for _, tc := range []struct {
		name  string
		opErr error
		want  bool
	}{
		// Neither put a byte on the wire -- sendmsg(2) on a datagram socket is
		// all-or-nothing -- so reissuing cannot duplicate.
		{"eagain parks for writability", unix.EAGAIN, true},
		{"eintr is reissued", unix.EINTR, true},
		{"wrapped eintr still matches", fmt.Errorf("sendmsg: %w", unix.EINTR), true},

		// Refusals: these must surface so classifySendResult can map them onto
		// ErrSegmentsUnsupported and the caller can fall back.
		{"einval surfaces", unix.EINVAL, false},
		{"emsgsize surfaces", unix.EMSGSIZE, false},
		{"success surfaces", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := retrySegmentedSend(tc.opErr); got != tc.want {
				t.Fatalf("retrySegmentedSend(%v) = %v, want %v", tc.opErr, got, tc.want)
			}
		})
	}
}

func TestWriteSegmentsRejectsNonIPv4Destination(t *testing.T) {
	_, pc, _ := loopbackPair(t)
	dst := &net.UDPAddr{IP: net.ParseIP("::1"), Port: 9}
	if _, err := writeSegments(pc, make([]byte, 100), 100, nil, dst); !errors.Is(err, ErrSegmentsUnsupported) {
		t.Fatalf("got %v, want an error wrapping ErrSegmentsUnsupported", err)
	}
}

// TestMulticastConnWriteSegmentsRefusals covers the paths where the method
// declines before touching a socket. Each must wrap ErrSegmentsUnsupported so
// the caller falls back rather than failing the send.
//
// Every fixture sets a socket, including the tunnel case. That is deliberate:
// with no socket the "not open" check refuses first and masks the guard under
// test, so deleting the tunnel branch entirely left this test green. Each case
// must be refused by its own branch.
func TestMulticastConnWriteSegmentsRefusals(t *testing.T) {
	_, pc, dst := loopbackPair(t)
	_, pc6, dst6 := loopbackPair6(t)
	payload := make([]byte, 400)
	zoned := *dst6
	zoned.Zone = "lo"

	for _, tc := range []struct {
		name string
		conn *MulticastConn
		dst  net.Addr
	}{
		{"amt tunnel", &MulticastConn{conn4: pc, activeTunnel: true}, dst},
		{"amt tunnel over v6", &MulticastConn{conn6: pc6, activeTunnel: true}, dst6},
		{"not open", &MulticastConn{}, dst},
		{"destination is not a udp addr", &MulticastConn{conn4: pc},
			&net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9}},
		{"v4 destination on the v6 socket", &MulticastConn{conn6: pc6}, dst},
		{"v6 destination on the v4 socket", &MulticastConn{conn4: pc}, dst6},
		// The per-datagram path resolves a zone; the segmented one declines.
		{"zoned v6 destination", &MulticastConn{conn6: pc6}, &zoned},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n, err := tc.conn.WriteSegments(payload, 200, nil, tc.dst)
			if !errors.Is(err, ErrSegmentsUnsupported) {
				t.Fatalf("got %v, want an error wrapping ErrSegmentsUnsupported", err)
			}
			if n != 0 {
				t.Fatalf("declined send reported %d bytes written, want 0", n)
			}
		})
	}
}

// TestClassifySendResult covers the branch no socket can reach. sendmsg(2) on a
// datagram socket is all-or-nothing, so the short-accept case is unreachable
// end-to-end -- but the analogous partial accept on sendmmsg(2) is real, and
// treating one as success would hide datagrams that never went out while
// treating it as retryable would duplicate the ones that did.
func TestClassifySendResult(t *testing.T) {
	for _, tc := range []struct {
		name            string
		n, total        int
		opErr           error
		wantN           int
		wantUnsupported bool
		wantPartial     bool
		wantRaw         error
	}{
		{name: "full accept", n: 1200, total: 1200, wantN: 1200},
		// n is deliberately non-zero on every error case: a failed send must
		// report 0 bytes written, or a caller that falls back would believe part
		// of the batch was already on the wire and skip it.
		{name: "emsgsize is retryable", n: 999, total: 1200, opErr: unix.EMSGSIZE, wantUnsupported: true},
		{name: "einval is retryable", n: 999, total: 1200, opErr: unix.EINVAL, wantUnsupported: true},
		{name: "eio is retryable", n: 999, total: 1200, opErr: unix.EIO, wantUnsupported: true},
		{
			name: "short accept is partial, not success",
			n:    800, total: 1200, wantN: 800, wantPartial: true,
		},
		{
			name: "unrelated errno is surfaced, not swallowed",
			n:    999, total: 1200, opErr: unix.EPERM, wantRaw: unix.EPERM,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n, err := classifySendResult(tc.n, tc.total, tc.opErr)
			if n != tc.wantN {
				t.Errorf("n = %d, want %d", n, tc.wantN)
			}
			switch {
			case tc.wantUnsupported:
				if !errors.Is(err, ErrSegmentsUnsupported) {
					t.Fatalf("got %v, want ErrSegmentsUnsupported so the caller falls back", err)
				}
			case tc.wantPartial:
				if !errors.Is(err, ErrSegmentsPartial) {
					t.Fatalf("got %v, want ErrSegmentsPartial", err)
				}
				if errors.Is(err, ErrSegmentsUnsupported) {
					t.Fatal("a partial accept must not read as retryable: falling back " +
						"would re-send the datagrams already on the wire")
				}
			case tc.wantRaw != nil:
				if !errors.Is(err, tc.wantRaw) {
					t.Fatalf("got %v, want %v", err, tc.wantRaw)
				}
				if errors.Is(err, ErrSegmentsUnsupported) {
					t.Fatal("an unrelated errno must not be classified as retryable")
				}
			default:
				if err != nil {
					t.Fatalf("got %v, want nil", err)
				}
			}
		})
	}
}

// TestMulticastConnWriteSegmentsUsesIFaceMTU proves the pre-check consults the
// interface MTU, and that it declines without a syscall rather than letting the
// kernel reject an oversized segment.
func TestMulticastConnWriteSegmentsUsesIFaceMTU(t *testing.T) {
	rx, pc, dst := loopbackPair(t)
	mc := &MulticastConn{conn4: pc, IFace: &net.Interface{MTU: 1500}}

	// 1473 + 28 > 1500.
	if _, err := mc.WriteSegments(make([]byte, 2*1473), 1473, nil, dst); !errors.Is(err, ErrSegmentsUnsupported) {
		t.Fatalf("oversized segment: got %v, want ErrSegmentsUnsupported", err)
	}
	assertNoMoreDatagrams(t, rx)

	// 1472 + 28 == 1500 exactly, which the staging probe measured as accepted.
	if _, err := mc.WriteSegments(make([]byte, 2*1472), 1472, nil, dst); err != nil {
		t.Fatalf("segment exactly at mtu-28: %v", err)
	}
	if got := readDatagrams(t, rx, 2); len(got) != 2 {
		t.Fatalf("got %d datagrams, want 2", len(got))
	}
}

// TestMulticastConnWriteSegmentsEndToEnd runs the exported method over a real
// socket on the shipping shape: a DS 74 block of 12 x 1366.
func TestMulticastConnWriteSegmentsEndToEnd(t *testing.T) {
	rx, pc, dst := loopbackPair(t)
	mc := &MulticastConn{conn4: pc, IFace: &net.Interface{MTU: 1500}}

	payload := make([]byte, 12*1366)
	for i := range payload {
		payload[i] = byte(i % 251)
	}
	n, err := mc.WriteSegments(payload, 1366, nil, dst)
	if err != nil {
		t.Fatalf("WriteSegments: %v", err)
	}
	if n != len(payload) {
		t.Fatalf("wrote %d bytes, want %d", n, len(payload))
	}
	got := readDatagrams(t, rx, 12)
	for i, d := range got {
		if len(d) != 1366 {
			t.Fatalf("datagram %d is %d bytes, want 1366", i, len(d))
		}
		if !bytes.Equal(d, payload[i*1366:(i+1)*1366]) {
			t.Fatalf("datagram %d differs from its slice of the payload", i)
		}
	}
}

// loopbackPair6 is loopbackPair over ::1. It skips only when the host has no
// IPv6 loopback at all.
func loopbackPair6(t *testing.T) (net.PacketConn, *ipv6.PacketConn, *net.UDPAddr) {
	t.Helper()
	rx, err := net.ListenPacket("udp6", "[::1]:0")
	if err != nil {
		t.Skipf("no IPv6 loopback on this host: %v", err)
	}
	t.Cleanup(func() { rx.Close() })
	tx, err := net.ListenPacket("udp6", "[::]:0")
	if err != nil {
		t.Fatalf("listen tx: %v", err)
	}
	t.Cleanup(func() { tx.Close() })
	return rx, ipv6.NewPacketConn(tx), rx.LocalAddr().(*net.UDPAddr)
}

// TestMulticastConnWriteSegmentsIPv6Multicast is the v6 twin-flow shape: a
// native v6 MulticastConn sends one block in ONE WriteSegments call to an
// interface-local group, and a receiver joined to that group must see N
// separate datagrams of the right sizes and bytes. Before the v6 branch this
// call was refused with ErrSegmentsUnsupported and every v6 datagram cost its
// own send.
//
// lo carries no IFF_MULTICAST on stock Linux, so a v6 group send there fails
// with ENETUNREACH; the test uses lo when it can and otherwise the first up,
// multicast-capable interface. The group is ff01:: (interface-local): the
// kernel loops it back to this host and never puts it on the wire.
func TestMulticastConnWriteSegmentsIPv6Multicast(t *testing.T) {
	ifi := multicastInterface6(t)
	group := net.ParseIP("ff01::114")
	rx, err := net.ListenMulticastUDP("udp6", ifi, &net.UDPAddr{IP: group})
	if err != nil {
		t.Skipf("host cannot join an IPv6 group on %s: %v", ifi.Name, err)
	}
	t.Cleanup(func() { rx.Close() })
	tx, err := net.ListenPacket("udp6", "[::]:0")
	if err != nil {
		t.Fatalf("listen tx: %v", err)
	}
	t.Cleanup(func() { tx.Close() })
	pc6 := ipv6.NewPacketConn(tx)
	if err := pc6.SetMulticastInterface(ifi); err != nil {
		t.Fatalf("set multicast interface: %v", err)
	}
	if err := pc6.SetMulticastLoopback(true); err != nil {
		t.Fatalf("set multicast loopback: %v", err)
	}
	dst := &net.UDPAddr{IP: group, Port: rx.LocalAddr().(*net.UDPAddr).Port}

	// One plain send first, so a skip means the host lacks v6 multicast
	// loopback, never that the segmented send failed.
	if _, err := pc6.WriteTo([]byte("probe"), nil, dst); err != nil {
		t.Skipf("host cannot send IPv6 multicast on %s: %v", ifi.Name, err)
	}
	_ = rx.SetReadDeadline(time.Now().Add(time.Second))
	if _, _, err := rx.ReadFrom(make([]byte, 64)); err != nil {
		t.Skipf("host does not loop IPv6 multicast back on %s: %v", ifi.Name, err)
	}

	mc := &MulticastConn{conn6: pc6, IFace: ifi}
	// The shipping 1366-byte symbol, shrunk only if the picked interface's MTU
	// cannot carry it with v6 headers (a 1280-byte tunnel, say).
	seg := min(1366, ifi.MTU-udpIPv6HeaderOverhead)
	wantSizes := append(repeat(seg, 11), 700)
	payload := make([]byte, 11*seg+700)
	for i := range payload {
		payload[i] = byte(i % 251)
	}
	// The v4 control message is ignored on the v6 socket, as in WriteTo.
	n, err := mc.WriteSegments(payload, seg, &ipv4.ControlMessage{Src: net.IPv4(127, 0, 0, 1)}, dst)
	if err != nil {
		t.Fatalf("WriteSegments on a native v6 group: %v", err)
	}
	if n != len(payload) {
		t.Fatalf("wrote %d bytes, want %d", n, len(payload))
	}
	got := readDatagrams(t, rx, len(wantSizes))
	off := 0
	for i, want := range wantSizes {
		if len(got[i]) != want {
			t.Fatalf("datagram %d is %d bytes, want %d", i, len(got[i]), want)
		}
		if !bytes.Equal(got[i], payload[off:off+want]) {
			t.Fatalf("datagram %d differs from payload[%d:%d]", i, off, off+want)
		}
		off += want
	}
}

// multicastInterface6 picks lo when it is multicast-capable, else the first up,
// multicast-capable interface, and skips when the host has none.
func multicastInterface6(t *testing.T) *net.Interface {
	t.Helper()
	ifs, err := net.Interfaces()
	if err != nil {
		t.Skipf("list interfaces: %v", err)
	}
	var pick *net.Interface
	for i := range ifs {
		f := ifs[i].Flags
		if f&net.FlagUp == 0 || f&net.FlagMulticast == 0 {
			continue
		}
		if f&net.FlagLoopback != 0 {
			return &ifs[i]
		}
		if pick == nil {
			pick = &ifs[i]
		}
	}
	if pick == nil {
		t.Skip("no up, multicast-capable interface on this host")
	}
	return pick
}

// TestWriteSegments6EmitsSeparateDatagrams is TestWriteSegmentsEmitsSeparate-
// DatagramsInOrder over v6 unicast loopback, which needs no group support.
func TestWriteSegments6EmitsSeparateDatagrams(t *testing.T) {
	rx, pc6, dst := loopbackPair6(t)
	payload := make([]byte, 5*400+137)
	for i := range payload {
		payload[i] = byte(i % 251)
	}
	if n, err := writeSegments6(pc6, payload, 400, dst); err != nil || n != len(payload) {
		t.Fatalf("writeSegments6 = %d, %v; want %d, nil", n, err, len(payload))
	}
	got := readDatagrams(t, rx, 6)
	for i, d := range got {
		want := payload[i*400 : min((i+1)*400, len(payload))]
		if !bytes.Equal(d, want) {
			t.Fatalf("datagram %d is %d bytes, want %d bytes of payload", i, len(d), len(want))
		}
	}
}

// TestMaxSegmentedPayloadBytes6MatchesKernel bisects the v6 aggregate cap
// against the running kernel in both directions, for the reason
// TestMaxSegmentedPayloadBytesMatchesKernel does for v4: a table test moves
// with the constant and cannot see it drift from the kernel.
func TestMaxSegmentedPayloadBytes6MatchesKernel(t *testing.T) {
	const segment = 1366 // 65527 and 65528 are both 48 segments, under the cap
	for _, total := range []int{maxSegmentedPayloadBytes6, maxSegmentedPayloadBytes6 + 1} {
		if got := segmentCount(total, segment); got > UDPMaxSegments {
			t.Fatalf("segment=%d puts %d bytes at %d segments, over the %d cap",
				segment, total, got, UDPMaxSegments)
		}
	}
	t.Run("cap is accepted", func(t *testing.T) {
		rx, pc6, dst := loopbackPair6(t)
		n, err := writeSegments6(pc6, make([]byte, maxSegmentedPayloadBytes6), segment, dst)
		if err != nil {
			t.Fatalf("kernel refused %d bytes, which maxSegmentedPayloadBytes6 claims is allowed: %v",
				maxSegmentedPayloadBytes6, err)
		}
		if n != maxSegmentedPayloadBytes6 {
			t.Fatalf("wrote %d bytes, want %d", n, maxSegmentedPayloadBytes6)
		}
		readDatagrams(t, rx, segmentCount(maxSegmentedPayloadBytes6, segment))
	})
	t.Run("one over the cap is refused", func(t *testing.T) {
		rx, pc6, dst := loopbackPair6(t)
		_, err := writeSegments6(pc6, make([]byte, maxSegmentedPayloadBytes6+1), segment, dst)
		if err == nil {
			t.Fatalf("kernel accepted %d bytes, so maxSegmentedPayloadBytes6 (%d) understates its real cap",
				maxSegmentedPayloadBytes6+1, maxSegmentedPayloadBytes6)
		}
		if !errors.Is(err, ErrSegmentsUnsupported) {
			t.Fatalf("refusal %v does not wrap ErrSegmentsUnsupported", err)
		}
		assertNoMoreDatagrams(t, rx)
	})
}

func repeat(v, n int) []int {
	out := make([]int, n)
	for i := range out {
		out[i] = v
	}
	return out
}
