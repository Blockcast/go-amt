package amt

// MarkedDatagrams returns how many datagrams one ReadBatch slot carries, for
// counting a CE mark per datagram instead of per read. oob is
// ms[i].OOB[:ms[i].NN], n the bytes read. With GRO the kernel coalesces
// ceil(n/segment) datagrams under one cmsg set, so the slot's single ECN value
// applies to each. ok is false when the segment size is unreadable; the caller
// must not count then.
func MarkedDatagrams(oob []byte, n int) (count int, ok bool) {
	seg := SegmentSize(oob)
	switch {
	case seg == SegmentSizeUnreadable:
		return 0, false
	case seg == 0 || n <= 0:
		return 1, n > 0
	}
	return (n + seg - 1) / seg, true
}
