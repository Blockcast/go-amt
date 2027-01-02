package amt

import (
	"math/rand/v2"
	"time"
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
)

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
	probeAt time.Time // zero until a Request is sent for this silence
	resent  bool
	giveUp  time.Duration
}

// newSilenceWatch returns a watch that treats data seen so far as before its time:
// a flow that never had data behaves as before. A zero limit or answer takes the
// default; a negative limit turns the watch off.
func newSilenceWatch(limit, answer time.Duration, count uint64) *silenceWatch {
	if limit == 0 {
		limit = DefaultSilenceLimit
	}
	if answer == 0 {
		answer = DefaultSilenceAnswer
	}
	return &silenceWatch{limit: limit, answer: answer, count: count}
}

// unsent takes back a Request that could not be sent, so the next step tries again
// and the give-up clock starts only once a probe is out.
func (s *silenceWatch) unsent() { s.probeAt, s.resent = time.Time{}, false }

// step is called every silenceTick with the number of data messages so far, when the
// last one came, and answered, which tells whether the relay has spoken since probeAt.
func (s *silenceWatch) step(now, lastData time.Time, count uint64, answered func(probeAt time.Time) bool) silenceAction {
	if s.limit < 0 {
		return silenceNone
	}
	if count != s.count { // data came: the flow is live and the relay answers
		s.count, s.armed, s.probeAt, s.resent = count, true, time.Time{}, false
		return silenceNone
	}
	if !s.armed {
		return silenceNone
	}
	if s.probeAt.IsZero() {
		if now.Sub(lastData) < s.limit {
			return silenceNone
		}
		s.probeAt = now
		// Never before the resend, or the second Request would have no chance.
		s.giveUp = max(s.answer-rand.N(silenceJitter), time.Second+silenceTick)
		return silenceRequest
	}
	if answered(s.probeAt) {
		return silenceNone
	}
	waited := now.Sub(s.probeAt)
	if waited >= s.giveUp {
		s.armed, s.probeAt, s.resent = false, time.Time{}, false
		return silenceReconnect
	}
	if !s.resent && waited >= time.Second {
		s.resent = true
		return silenceResend
	}
	return silenceNone
}
