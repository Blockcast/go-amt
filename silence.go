package amt

import (
	"math/rand/v2"
	"time"

	"go.uber.org/atomic"
)

// A live flow that falls silent is probed within seconds instead of waiting for the
// keepalive interval, which is the relay's Query interval (100 to 115 s, BLO-70735).
const (
	// DefaultSilenceLimit is how long a flow that has had data may be silent before
	// the gateway sends a Request.
	DefaultSilenceLimit = 2 * time.Second
	// DefaultSilenceAnswer is how long after that Request the relay has to answer
	// with a Query before it is taken for dead.
	DefaultSilenceAnswer = 3 * time.Second
	// silenceTick is how often a gateway looks at its silence watch.
	silenceTick = 250 * time.Millisecond
	// silenceJitter spreads the give-up, so gateways that lose one relay do not send
	// their Discoveries in the same instant. It only shortens the wait.
	silenceJitter = time.Second
	// readerAway is how long nobody has to have read from the relay's socket before silence
	// no longer counts against the relay: its data and its Query then lie there unread.
	// A give-up comes later than this after the last data, whatever the limits are.
	readerAway = time.Second
)

// readGauge tells whether somebody reads from a relay's socket.
type readGauge struct {
	waiting atomic.Int32 // reads that are at the socket now
	left    atomic.Time  // when the last one came back from it
}

func (r *readGauge) enter() { r.waiting.Add(1) }

func (r *readGauge) leave() {
	r.left.Store(time.Now())
	r.waiting.Add(-1)
}

func (r *readGauge) away(now time.Time) bool {
	return r.waiting.Load() == 0 && now.Sub(r.left.Load()) > readerAway
}

type silenceAction int

const (
	silenceNone      silenceAction = iota
	silenceRequest                 // send a new Request
	silenceResend                  // send the same Request again
	silenceReconnect               // the relay is dead: discover again
)

// silenceWatch decides what a gateway does when a flow that was live goes quiet.
// A relay that answers the Request lives and only the source is silent, so after
// that nothing happens until data comes back. Not safe for concurrent use.
type silenceWatch struct {
	limit, answer time.Duration

	count   uint64    // data messages seen when last looked
	armed   bool      // data has come since the watch began or the last reconnect
	heldAt  time.Time // silence before this does not count; see hold
	probeAt time.Time // zero until a Request is sent for this silence
	resent  bool
	giveUp  time.Duration
	wait    time.Duration // from the last call on, how long nothing can become due
}

// newSilenceWatch returns a watch that treats data seen so far as before its time:
// a flow that never had data behaves as before. A zero limit or answer takes the
// default; a negative limit turns the watch off.
func newSilenceWatch(limit, answer time.Duration, count uint64) *silenceWatch {
	limit, answer = silenceTimes(limit, answer)
	return &silenceWatch{limit: limit, answer: answer, count: count}
}

// unsent takes back a Request that could not be sent, so the next step tries again
// and the give-up clock starts only once a probe is out.
func (s *silenceWatch) unsent() { s.probeAt, s.resent, s.wait = time.Time{}, false, 0 }

// hold starts the silence anew at now, without a Request for it.
func (s *silenceWatch) hold(now time.Time) {
	s.heldAt, s.probeAt, s.resent, s.wait = now, time.Time{}, false, s.limit
}

// disarm ends the watch until data comes again.
func (s *silenceWatch) disarm() {
	s.armed, s.probeAt, s.resent, s.wait = false, time.Time{}, false, s.limit
}

// next is when to call step again: on a phone each look wakes the CPU.
func (s *silenceWatch) next() time.Duration {
	if s.limit < 0 {
		return time.Hour
	}
	return max(s.wait, silenceTick)
}

// step is called every silenceTick, or after next, with the number of data messages so
// far, when the last one came, and answered, which tells whether the relay has spoken
// since probeAt.
func (s *silenceWatch) step(now, lastData time.Time, count uint64, answered func(probeAt time.Time) bool) silenceAction {
	if s.limit < 0 {
		return silenceNone
	}
	if count != s.count { // data came: the flow is live and the relay answers
		s.count, s.armed, s.probeAt, s.resent = count, true, time.Time{}, false
		s.wait = s.limit - now.Sub(lastData)
		return silenceNone
	}
	if !s.armed {
		s.wait = s.limit
		return silenceNone
	}
	if s.probeAt.IsZero() {
		if quiet := min(now.Sub(lastData), now.Sub(s.heldAt)); quiet < s.limit {
			s.wait = s.limit - quiet
			return silenceNone
		}
		s.probeAt, s.wait = now, 0
		// Never before the resend, or the second Request would have no chance.
		s.giveUp = max(s.answer-rand.N(silenceJitter), time.Second+silenceTick)
		return silenceRequest
	}
	if answered(s.probeAt) {
		s.wait = s.limit
		return silenceNone
	}
	waited := now.Sub(s.probeAt)
	if waited >= s.giveUp {
		s.disarm()
		return silenceReconnect
	}
	if !s.resent && waited >= time.Second {
		s.resent = true
		return silenceResend
	}
	return silenceNone
}

// silenceTimes applies the defaults for zero, so that two configs can be compared by
// what they do.
func silenceTimes(limit, answer time.Duration) (time.Duration, time.Duration) {
	if limit == 0 {
		limit = DefaultSilenceLimit
	}
	if answer == 0 {
		answer = DefaultSilenceAnswer
	}
	return limit, answer
}
