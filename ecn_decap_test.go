package amt

import "testing"

// RFC 6040 section 4.2 normal mode, every outer/inner pair.
func TestDecapECNTable(t *testing.T) {
	type row struct {
		outer, inner, want ECN
		drop               bool
	}
	rows := []row{
		{NotECT, NotECT, NotECT, false}, {ECT0, NotECT, NotECT, false}, {ECT1, NotECT, NotECT, false}, {CE, NotECT, NotECT, true},
		{NotECT, ECT0, ECT0, false}, {ECT0, ECT0, ECT0, false}, {ECT1, ECT0, ECT0, false}, {CE, ECT0, CE, false},
		{NotECT, ECT1, ECT1, false}, {ECT0, ECT1, ECT1, false}, {ECT1, ECT1, ECT1, false}, {CE, ECT1, CE, false},
		{NotECT, CE, CE, false}, {ECT0, CE, CE, false}, {ECT1, CE, CE, false}, {CE, CE, CE, false},
	}
	for _, r := range rows {
		if got, drop := DecapECN(r.outer, r.inner); got != r.want || drop != r.drop {
			t.Errorf("outer=%d inner=%d: got (%d,%v) want (%d,%v)", r.outer, r.inner, got, drop, r.want, r.drop)
		}
	}
}

func TestRequestECNSetsOnlyTheEFlag(t *testing.T) {
	in := []byte{0x03, 0x80, 0, 0, 1, 2, 3, 4} // P set
	out := requestECN(in)
	if out[1] != 0x82 || in[1] != 0x80 {
		t.Fatalf("out[1]=%#x in[1]=%#x", out[1], in[1])
	}
	for i := range in {
		if i != 1 && in[i] != out[i] {
			t.Fatalf("byte %d changed", i)
		}
	}
}

func TestInnerECNV4AndV6(t *testing.T) {
	for e := ECN(0); e < 4; e++ {
		v4 := []byte{0x45, 0xb8&^3 | byte(e)}
		v6 := []byte{0x60, byte(e) << 4}
		if innerECN(v4) != e || innerECN(v6) != e {
			t.Errorf("ecn %d: v4=%d v6=%d", e, innerECN(v4), innerECN(v6))
		}
	}
}
