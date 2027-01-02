package amt

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"time"

	m "github.com/blockcast/go-amt/messages"
	"github.com/cenkalti/backoff/v4"
	"github.com/puzpuzpuz/xsync/v3"
	"go.uber.org/atomic"
)

// SubscriptionKey uniquely identifies a multicast subscription
type SubscriptionKey struct {
	Source netip.Addr
	Group  netip.Addr
	Port   uint16
}

func (k SubscriptionKey) String() string {
	return fmt.Sprintf("(%s,%s):%d", k.Source, k.Group, k.Port)
}

// RelayState represents the AMT relay connection state
type RelayState int

const (
	RelayStateIdle RelayState = iota
	RelayStateDiscovering
	RelayStateRequesting
	RelayStateQuerying
	RelayStateActive
	RelayStateReconnecting
	RelayStateClosed
	RelayStateError
)

func (s RelayState) String() string {
	switch s {
	case RelayStateIdle:
		return "Idle"
	case RelayStateDiscovering:
		return "Discovering"
	case RelayStateRequesting:
		return "Requesting"
	case RelayStateQuerying:
		return "Querying"
	case RelayStateActive:
		return "Active"
	case RelayStateReconnecting:
		return "Reconnecting"
	case RelayStateClosed:
		return "Closed"
	case RelayStateError:
		return "Error"
	default:
		return "Unknown"
	}
}

// SubscriptionState represents a subscription's state
type SubscriptionState int

const (
	SubscriptionStateInitializing SubscriptionState = iota
	SubscriptionStateJoining
	SubscriptionStateActive
	SubscriptionStateSuspended
	SubscriptionStateClosed
	SubscriptionStateError
)

func (s SubscriptionState) String() string {
	switch s {
	case SubscriptionStateInitializing:
		return "Initializing"
	case SubscriptionStateJoining:
		return "Joining"
	case SubscriptionStateActive:
		return "Active"
	case SubscriptionStateSuspended:
		return "Suspended"
	case SubscriptionStateClosed:
		return "Closed"
	case SubscriptionStateError:
		return "Error"
	default:
		return "Unknown"
	}
}

// DataPacket represents a received multicast data packet
type DataPacket struct {
	Data      []byte
	Source    net.Addr
	Timestamp time.Time
	// ECN is the RFC 6040 decapsulated ECN field. ECNOK is false when the
	// field is unknown, which a caller must not read as Not-ECT.
	ECN   ECN
	ECNOK bool
}

// SubscriptionCallbacks defines callbacks for subscription events. They may run on
// the read loop, which RelayManager.Close waits for, so none of them may call Close
// directly. Nor may they ask GetOrCreateRelayManager, which ManagedConn's Open and
// MoveToTunnel call, for their own relay: during a reconnect it waits, and the
// reconnect waits for them.
//
// OnStateChange runs before its subscription's DataChan closes, so it must not wait
// for a DataChan reader. The manager fails when Open's ctx ends. It then makes these
// calls for one subscription after another, so OnError may wait only for the reader
// of its own subscription's DataChan. A data callback already under way can still
// run during or after that OnError. OnError may run after the holder's Unsubscribe
// has returned. If it unsubscribed in OnStateChange, the holder that took over gets
// OnError as well.
type SubscriptionCallbacks struct {
	// OnPacket is called when data is received for this subscription
	OnPacket func(data []byte, src net.Addr) error

	// OnPacketECN, when set, is called in place of OnPacket and also gets the
	// RFC 6040 decapsulated ECN field. ecnOK false means unknown, not Not-ECT.
	OnPacketECN func(data []byte, src net.Addr, ecn ECN, ecnOK bool) error

	// OnStateChange is called when subscription state changes
	OnStateChange func(old, new SubscriptionState)

	// OnError is called when an error occurs
	OnError func(err error)
}

// Subscription represents a single (S,G) multicast subscription
type Subscription struct {
	key   SubscriptionKey
	state atomic.Value // SubscriptionState
	// holderMu guards holders: Subscribe calls on this key not yet matched by an
	// Unsubscribe (BLO-58854, E11). The first holder's callbacks are the one
	// delivery target; later ones wait behind it and take over, in order, as
	// holders close.
	holderMu sync.Mutex
	holders  []holder
	dataChan chan *DataPacket
	// dataMu orders sends on dataChan against its close. The read loop sends
	// under the read lock and skips once dataClosed is set; Unsubscribe and
	// Close close the channel once, under the write lock. Without it a teardown
	// could close the channel between the read loop's Active check and its
	// send, and a send on a closed channel panics even in a select with a
	// default case (BLO-45585).
	dataMu     sync.RWMutex
	dataClosed bool
	ctx        context.Context
	cancel     context.CancelFunc
	manager    *RelayManager

	// Statistics
	packetsReceived atomic.Uint64
	bytesReceived   atomic.Uint64
	lastPacketTime  atomic.Time
}

type holder struct {
	id uint64
	cb SubscriptionCallbacks
}

var holderSeq atomic.Uint64

// target returns the current delivery target, or a zero holder when none is left.
func (s *Subscription) target() holder {
	s.holderMu.Lock()
	defer s.holderMu.Unlock()
	if len(s.holders) == 0 {
		return holder{}
	}
	return s.holders[0]
}

// addHolder registers another holder of the key and returns its id.
func (s *Subscription) addHolder(c SubscriptionCallbacks) uint64 {
	id := holderSeq.Add(1)
	s.holderMu.Lock()
	s.holders = append(s.holders, holder{id, c})
	s.holderMu.Unlock()
	return id
}

// dropHolder removes holder id (0 means the current delivery target) and
// reports whether holders remain. An unknown id removes nothing.
func (s *Subscription) dropHolder(id uint64) bool {
	s.holderMu.Lock()
	defer s.holderMu.Unlock()
	for i, h := range s.holders {
		if id == 0 && i == 0 || h.id == id {
			s.holders = append(s.holders[:i:i], s.holders[i+1:]...)
			break
		}
	}
	return len(s.holders) > 0
}

// Key returns the subscription key
func (s *Subscription) Key() SubscriptionKey {
	return s.key
}

// State returns the current subscription state
func (s *Subscription) State() SubscriptionState {
	return s.state.Load().(SubscriptionState)
}

// Stats returns subscription statistics
func (s *Subscription) Stats() SubscriptionStats {
	return SubscriptionStats{
		PacketsReceived: s.packetsReceived.Load(),
		BytesReceived:   s.bytesReceived.Load(),
		LastPacketTime:  s.lastPacketTime.Load(),
		State:           s.State(),
	}
}

// SubscriptionStats contains subscription statistics
type SubscriptionStats struct {
	PacketsReceived uint64
	BytesReceived   uint64
	LastPacketTime  time.Time
	State           SubscriptionState
}

// DataChan returns the channel for receiving data packets
func (s *Subscription) DataChan() <-chan *DataPacket {
	return s.dataChan
}

// deliver queues p without blocking. It drops p when the channel is full or the
// subscription has been torn down.
func (s *Subscription) deliver(p *DataPacket) {
	s.dataMu.RLock()
	defer s.dataMu.RUnlock()
	if s.dataClosed {
		return
	}
	select {
	case s.dataChan <- p:
	default:
		// Channel full, drop packet
	}
}

// closeData closes dataChan once, after any in-flight deliver has returned.
func (s *Subscription) closeData() {
	s.dataMu.Lock()
	defer s.dataMu.Unlock()
	if !s.dataClosed {
		s.dataClosed = true
		close(s.dataChan)
	}
}

// setState moves the subscription to state and returns the holder it told: none when
// it was Closed, which is final.
func (s *Subscription) setState(state SubscriptionState) holder {
	for old := s.State(); old != SubscriptionStateClosed; old = s.State() {
		if told, moved := s.moveState(old, state); moved {
			return told
		}
	}
	return holder{}
}

// moveState moves the subscription to state if it is still in old, and returns the
// holder it told and whether it did.
func (s *Subscription) moveState(old, state SubscriptionState) (told holder, moved bool) {
	if !s.state.CompareAndSwap(old, state) {
		return told, false
	}
	told = s.target()
	if told.cb.OnStateChange != nil && old != state {
		told.cb.OnStateChange(old, state)
	}
	return told, true
}

// RelayManagerConfig contains configuration for RelayManager
type RelayManagerConfig struct {
	// RelayAddr is the AMT relay address (can be empty if EnableDRIAD is true)
	RelayAddr net.UDPAddr

	// EnableDRIAD enables DRIAD discovery (RFC 8777) when RelayAddr is empty
	EnableDRIAD bool

	// SourceAddr is the multicast source address (required for DRIAD discovery)
	SourceAddr netip.Addr

	// DoHServers overrides the DNS-over-HTTPS resolvers DRIAD queries; empty
	// means the built-in validating list (see DRIADConfig.DoHServers).
	DoHServers []string

	// DNSServers replaces DoH with plain DNS to these servers for DRIAD
	// discovery, for labs and tests (see DRIADConfig.DNSServers).
	DNSServers []string

	// DNSTimeout is the timeout for DRIAD DNS queries
	DNSTimeout time.Duration

	// DRIADAllowUnauthenticated accepts DRIAD answers without DNSSEC
	// validation (AD bit). Default false: fail closed, caller falls back.
	DRIADAllowUnauthenticated bool

	// MTU is the maximum transmission unit. It sizes the handshake's read
	// buffer; the data read loop uses tunnelReadBuffer, since the relay's
	// fragmented data messages reach it reassembled past any MTU.
	MTU int

	// TransportConfig for transport layer
	TransportConfig TransportConfig

	// BackoffConfig for reconnection
	InitialBackoff    time.Duration
	MaxBackoff        time.Duration
	BackoffMultiplier float64

	// DataChannelSize is the buffer size for subscription data channels
	DataChannelSize int

	// KeepaliveInterval is the interval for sending keepalive requests
	KeepaliveInterval time.Duration

	// SilenceLimit and SilenceAnswer time the check on a live flow that goes quiet:
	// after SilenceLimit without data a Request is sent, and again after 1s; a relay
	// that has not answered SilenceAnswer after the first one is taken for dead and the
	// manager reconnects, which begins with a Discovery. Zero takes the defaults (2s and
	// 3s), a negative SilenceLimit turns the check off. A flow that never had data is not
	// checked, nor one while nobody reads from the relay's socket. The keepalive interval,
	// which the relay's Query replaces, does not matter.
	SilenceLimit  time.Duration
	SilenceAnswer time.Duration

	// RequestECN sets the AMT E flag on Requests (RFC 9601 section 6.1.4), so a
	// relay that understands it carries ECN through the tunnel. Off by default:
	// a caller that sets nothing gets the Requests it always sent (BLO-58854, E8).
	RequestECN bool

	// TransportFactory, when non-nil, constructs the Transport in place of
	// CreatePlatformTransport. Production callers leave it nil; it exists so a
	// test can wrap or replace the transport, which is otherwise unreachable
	// because Open assigns rm.transport itself and swapping the field afterwards
	// races the running readLoop.
	//
	// Open calls it once per relay candidate it tries, so a DRIAD config whose
	// first relay is unreachable calls it again for the next one. Reconnection to
	// the same relay reuses the Transport that succeeded through its Close/Open
	// methods rather than building a new one; one that moves to another relay
	// DRIAD found calls this again, from its own goroutine. So a decorator
	// installed here observes every generation, including the reconnect handshake.
	TransportFactory func(TransportConfig) (Transport, error)
}

// DefaultRelayManagerConfig returns a config with sensible defaults
func DefaultRelayManagerConfig(relayAddr net.UDPAddr) RelayManagerConfig {
	return RelayManagerConfig{
		RelayAddr:         relayAddr,
		EnableDRIAD:       false,
		DNSTimeout:        DefaultDNSDTimeout,
		MTU:               1500,
		TransportConfig:   DefaultTransportConfig(relayAddr),
		InitialBackoff:    1 * time.Second,
		MaxBackoff:        30 * time.Second,
		BackoffMultiplier: 2.0,
		DataChannelSize:   100,
		KeepaliveInterval: 10 * time.Second,
	}
}

// DefaultRelayManagerConfigWithDRIAD returns a config with DRIAD discovery enabled
func DefaultRelayManagerConfigWithDRIAD(sourceAddr netip.Addr) RelayManagerConfig {
	return RelayManagerConfig{
		EnableDRIAD: true,
		SourceAddr:  sourceAddr,
		DNSTimeout:  DefaultDNSDTimeout,
		MTU:         1500,
		// Open overwrites RelayAddr with whatever DRIAD discovers, but the rest
		// of the transport config has to come from somewhere: left zero-valued
		// a discovered relay got a transport with no read timeout and MTU 0.
		TransportConfig:   DefaultTransportConfig(net.UDPAddr{}),
		InitialBackoff:    1 * time.Second,
		MaxBackoff:        30 * time.Second,
		BackoffMultiplier: 2.0,
		DataChannelSize:   100,
		KeepaliveInterval: 10 * time.Second,
	}
}

// RelayManagerStats contains relay manager statistics
type RelayManagerStats struct {
	State             RelayState
	SubscriptionCount int
	TotalPackets      uint64
	TotalBytes        uint64
	ReconnectCount    uint64
	LastReconnectTime time.Time
	TransportType     TransportType
	ProtocolType      ProtocolType
	Decap             DecapStats
	// SenderDrops is how many messages were ignored because they did not come
	// from the address and port of the relay in use. A reconnect keeps the count,
	// also one that moves to another relay.
	SenderDrops uint64
}

// RelayManager manages a shared AMT relay connection for multiple subscriptions
type RelayManager struct {
	subMu     sync.Mutex // orders holder add/drop against map delete
	config    RelayManagerConfig
	state     atomic.Value // RelayState
	transport Transport
	// outerECN is the outer-header ECN of the datagram the read loop is
	// routing; only that loop writes it.
	outerECN      ECN
	outerECNOK    bool
	protocol      AMTProtocol
	subscriptions *xsync.MapOf[SubscriptionKey, *Subscription]
	pendingJoins  *xsync.MapOf[SubscriptionKey, *Subscription]

	ctx             context.Context
	cancel          atomic.Pointer[context.CancelFunc] // Close reads it before it takes mu
	mu              sync.RWMutex
	reconnectMu     sync.Mutex    // orders a reconnect's restore before the next one's suspend
	wake            chan struct{} // ends a reconnect's backoff sleep, the current or the next
	handshakeMu     sync.Mutex
	receiveMu       sync.Mutex
	queryMu         sync.Mutex     // keeps a Teardown and a keepalive out of a Query's answer
	joinMu          sync.Mutex     // keeps a Teardown out of a join or leave being sent
	tunnelUp        bool           // guarded by joinMu: the relay has our Update and no Teardown
	owed            []owedTeardown // guarded by joinMu: see settleOwed
	loopsMu         sync.Mutex
	loopsCancel     context.CancelFunc
	loopsWG         sync.WaitGroup
	loopGeneration  uint64
	intervalTime    time.Duration
	lastAnyMessage  atomic.Time
	lastDataMessage atomic.Time
	// dataMsgs counts Multicast Data messages, for the silence watch: lastDataMessage
	// is also set when a tunnel comes up.
	dataMsgs       atomic.Uint64
	reads          readGauge // readLoop's, which a callback can hold up
	reconnectCount atomic.Uint64
	// starved counts the reconnects for want of data since data last came or the
	// other relays were asked, unless the silence watch was why; quietMoves how
	// often they were asked for that since data last came; see forgetStarved.
	starved    atomic.Uint64
	quietMoves atomic.Uint64
	// silentDead counts the silence watch's reconnects, which data does not reset: a
	// relay that bursts after each one is still dead. It ends at a move to another
	// relay, at the last unsubscribe, or when silentDeadAt is over silentDeadWindow old;
	// a sweep that finds no other relay leaves it, but an old count no longer counts.
	silentDead   atomic.Uint64
	silentDeadAt atomic.Time

	// relayAddrs is where the relay may answer from: the address the Discovery
	// went to and the one its Advertisement named; see fromRelay. Only
	// performHandshake writes it, before the read loop of its generation starts.
	relayAddrs []net.Addr
	drops      senderDrops

	// For batched IGMP
	joinPending atomic.Bool

	// All guarded by joinMu. requestOut is set from each Request to its Query: until
	// then Linux before 7.4 refuses any Update, as it takes only the last Request's
	// nonce. left holds the leaves that the next Query repeats, leavesPending counts the
	// retransmissions not yet sent or abandoned, and heldRequest goes out after the
	// next joins, once the loops run.
	requestOut  bool
	heldRequest []byte
	// request is the last one built. While requestOut, keepaliveLoop sends it again
	// at resendAt; resent says it has. resendWait is the longest the back-off can
	// be, and doubles with each copy.
	request       []byte
	resendAt      time.Time
	resendWait    time.Duration
	resent        bool
	left          map[SubscriptionKey]struct{}
	leavesPending int

	// reportRetransmitDelay picks the delay before a state-change report is
	// sent again (RFC 3376 §5.1). A test replaces it before Open.
	reportRetransmitDelay func() time.Duration

	// decap parses the inner packet of each data message, reassembling IPv4
	// fragments.
	decap decapsulator
}

// NewRelayManager creates a new RelayManager
func NewRelayManager(config RelayManagerConfig) *RelayManager {
	rm := &RelayManager{
		config:        config,
		subscriptions: xsync.NewMapOf[SubscriptionKey, *Subscription](),
		pendingJoins:  xsync.NewMapOf[SubscriptionKey, *Subscription](),
		intervalTime:  config.KeepaliveInterval,
		wake:          make(chan struct{}, 1),
		reportRetransmitDelay: func() time.Duration {
			return rand.N(unsolicitedReportInterval)
		},
		left: make(map[SubscriptionKey]struct{}),
	}
	rm.state.Store(RelayStateIdle)
	return rm
}

// errTunnelClosed reports a step dropped because the tunnel it was for has been
// given up, by Close or by a reconnect.
var errTunnelClosed = errors.New("tunnel closed")

// setState moves the manager to state and reports whether it did. Closed is final.
func (rm *RelayManager) setState(state RelayState) bool {
	for old := rm.State(); old != RelayStateClosed; old = rm.State() {
		if rm.state.CompareAndSwap(old, state) {
			return true
		}
	}
	return false
}

// Open initializes and connects the relay manager. When ctx ends, the manager
// gives up its tunnel, after the same wait as Close: it goes to Error, and each
// subscription is told and closed.
func (rm *RelayManager) Open(ctx context.Context) error {
	rm.mu.Lock()
	defer rm.mu.Unlock()

	if rm.State() != RelayStateIdle {
		return fmt.Errorf("relay manager not in idle state: %s", rm.State())
	}

	ctx, cancel := context.WithCancel(ctx)
	rm.ctx = ctx
	rm.cancel.Store(&cancel)
	if rm.State() == RelayStateClosed {
		cancel() // that Close may have come before the Store
	}

	// Subscribe takes a ctx to mean that Open ran, so a failed one leaves none.
	fail := func(err error) error {
		cancel()
		rm.ctx = nil
		rm.setState(RelayStateIdle) // a failed handshake left its own; Open again must work
		return err
	}

	candidates, err := rm.relayCandidates()
	if err != nil {
		return fail(err)
	}

	// Try the relays in order. A source that publishes several AMTRELAY records
	// expects a gateway to fall through to the next one when a relay is down;
	// stopping at the first is what turned one unreachable relay into a dead
	// subscription even though the other relays were answering.
	var lastErr error
	for _, relayAddr := range candidates {
		err := rm.openRelay(relayAddr)
		if err == nil {
			if !rm.setState(RelayStateActive) {
				return errTunnelClosed // Close is waiting for mu, and tears it down
			}
			now := time.Now()
			rm.lastAnyMessage.Store(now)
			rm.lastDataMessage.Store(now)

			// Start exactly one read/keepalive pair for the initial generation.
			rm.startLoops()
			// The loops do not end with ctx. This gives the tunnel up then.
			context.AfterFunc(ctx, rm.reconnectWithBackoff)

			return nil
		}
		lastErr = fmt.Errorf("relay %s: %w", relayAddr.String(), err)
		if len(candidates) > 1 {
			slog.Warn("amt: relay candidate failed, trying next",
				"relay", relayAddr.String(), "error", err)
		}
	}

	return fail(lastErr)
}

// relayCandidates lists the relays to try, in order: the configured one or, when
// none is, those that DRIAD discovers.
func (rm *RelayManager) relayCandidates() ([]net.UDPAddr, error) {
	candidates := []net.UDPAddr{rm.config.RelayAddr}
	if len(rm.config.RelayAddr.IP) == 0 && rm.config.EnableDRIAD {
		if !rm.config.SourceAddr.IsValid() {
			return nil, fmt.Errorf("DRIAD enabled but no source address provided")
		}

		discovered, err := DiscoverRelays(rm.ctx, DRIADConfig{
			SourceAddr: rm.config.SourceAddr,
			DoHServers: rm.config.DoHServers,
			DNSServers: rm.config.DNSServers,
			Timeout:    rm.config.DNSTimeout,

			AllowUnauthenticated: rm.config.DRIADAllowUnauthenticated,
		})
		if err != nil {
			return nil, fmt.Errorf("DRIAD discovery failed: %w", err)
		}

		candidates = candidates[:0]
		for _, relay := range discovered {
			candidates = append(candidates, *relay)
		}
	}

	if len(candidates) == 0 || len(candidates[0].IP) == 0 {
		return nil, fmt.Errorf("no relay address provided and DRIAD discovery not enabled")
	}
	return candidates, nil
}

// openRelay brings up transport and protocol against one relay and runs the
// handshake. Everything it allocates is released again on failure so the next
// candidate starts clean.
func (rm *RelayManager) openRelay(relayAddr net.UDPAddr) error {
	opened := false
	defer func() {
		if opened {
			return
		}
		if rm.protocol != nil {
			rm.protocol.Close()
			rm.protocol = nil
		}
		if rm.transport != nil {
			rm.transport.Close()
			rm.transport = nil
		}
	}()

	if err := rm.setRelay(relayAddr); err != nil {
		return err
	}

	// Open transport
	if err := rm.transport.Open(rm.ctx); err != nil {
		return fmt.Errorf("failed to open transport: %w", err)
	}

	// Perform discovery handshake
	if err := rm.performHandshake(); err != nil {
		return fmt.Errorf("handshake failed: %w", err)
	}

	opened = true
	return nil
}

// setRelay points transport and protocol at relayAddr. The transport is a new one,
// not open yet; the caller holds mu and has closed the last.
func (rm *RelayManager) setRelay(relayAddr net.UDPAddr) error {
	// Create transport
	cfg := rm.config.TransportConfig
	cfg.RelayAddr = relayAddr
	newTransport := rm.config.TransportFactory
	if newTransport == nil {
		newTransport = CreatePlatformTransport
	}
	transport, err := newTransport(cfg)
	if err != nil {
		return fmt.Errorf("failed to create transport: %w", err)
	}
	rm.config.TransportConfig, rm.transport = cfg, transport

	// Create protocol
	if rm.protocol == nil {
		protocol, err := DefaultProtocol()
		if err != nil {
			return fmt.Errorf("failed to create protocol: %w", err)
		}
		rm.protocol = protocol
	}

	// Initialize protocol
	if err := rm.protocol.Initialize(
		relayAddr.IP.String(),
		uint16(relayAddr.Port),
	); err != nil {
		return fmt.Errorf("failed to initialize protocol: %w", err)
	}
	return nil
}

// Close shuts down the relay manager. If a keepalive's Request is unanswered, it first
// resends it and waits up to 2 s for the Query, and data is still delivered then. While
// another Close runs, a second one, also one from a callback that the first one calls,
// may return before the first has finished its callbacks.
func (rm *RelayManager) Close() error {
	rm.state.Store(RelayStateClosed)
	rm.awaitQuery(goodbyeWait)
	// Before mu, which is locked while the transport opens and during the first
	// handshake: ctx ends both.
	if cancel := rm.cancel.Load(); cancel != nil {
		(*cancel)()
	}

	// Nothing opens or starts loops once this has been taken. Released before the
	// rest, which runs callbacks and waits for the read loop's: they may Subscribe.
	rm.mu.Lock()
	rm.stopLoops()
	rm.mu.Unlock()

	// Send teardown if connected, while the subscriptions it may have to leave
	// are still listed
	if rm.protocol != nil && rm.transport != nil {
		rm.sendTeardown()
		rm.protocol.Close()
	}

	// Close all subscriptions, those not joined yet too
	rm.subMu.Lock()
	subs := rm.allSubscriptions()
	rm.pendingJoins.Clear()
	rm.subscriptions.Clear()
	rm.subMu.Unlock()
	for _, sub := range subs {
		sub.setState(SubscriptionStateClosed)
		if sub.cancel != nil {
			sub.cancel()
		}
		sub.closeData()
	}

	if rm.transport != nil {
		err := rm.transport.Close()
		rm.waitLoops()
		if errors.Is(err, net.ErrClosed) {
			return nil // a reconnect that gave up closed it
		}
		return err
	}

	return nil
}

// allSubscriptions lists every subscription, those still waiting for their batch
// too. The caller holds subMu.
func (rm *RelayManager) allSubscriptions() (subs []*Subscription) {
	collect := func(_ SubscriptionKey, sub *Subscription) bool {
		subs = append(subs, sub)
		return true
	}
	rm.pendingJoins.Range(collect)
	rm.subscriptions.Range(collect)
	return subs
}

// sendTeardown ends the tunnel at the relay, if one is up. A relay that does
// not support Teardown gets a leave for each subscription instead (RFC 7450
// section 5.2.3.8).
func (rm *RelayManager) sendTeardown() {
	rm.queryMu.Lock()
	defer rm.queryMu.Unlock()
	rm.joinMu.Lock()
	defer rm.joinMu.Unlock()
	rm.tunnelUp = false
	teardown, err := rm.protocol.CreateTeardownMessage()
	if err == nil {
		rm.owed = append(rm.owed, owedTeardown{teardown, rm.transport.RelayAddr()})
		_ = rm.transport.Send(teardown)
	}
	if !errors.Is(err, ErrTeardownUnsupported) {
		return
	}
	leave := func(key SubscriptionKey, _ *Subscription) bool {
		_ = rm.sendLeave(key)
		return true
	}
	// One that waits for its batch may have kept Unsubscribe from leaving its (S,G).
	rm.pendingJoins.Range(leave)
	rm.subscriptions.Range(leave)
}

// owedTeardown is a Teardown that may not have arrived, and the relay it is for.
type owedTeardown struct {
	msg   []byte
	relay net.Addr
}

// settleOwed sends the Teardowns of the tunnels that were given up again, now that a
// relay has answered with query, and once more a second later (RFC 7450 section
// 5.2.3.7.2). What made the tunnel silent can be a dead link, which takes the first copy
// with it, and the relay would feed the old tunnel beside the new one for minutes. Not one
// for the endpoint in query: that is the new tunnel's too, and the relay would end it.
func (rm *RelayManager) settleOwed(query []byte) {
	rm.joinMu.Lock()
	defer rm.joinMu.Unlock()
	owed := rm.owed
	rm.owed = nil
	owed = slices.DeleteFunc(owed, func(o owedTeardown) bool {
		return bytes.HasSuffix(query, o.msg[len(o.msg)-18:]) // both end in port and address
	})
	if len(owed) == 0 {
		return
	}
	send := func() {
		for _, o := range owed {
			if t, ok := rm.transport.(interface{ SendTo([]byte, net.Addr) error }); ok {
				_ = t.SendTo(o.msg, o.relay)
			} else {
				_ = rm.transport.Send(o.msg)
			}
		}
	}
	send()
	time.AfterFunc(rm.reportRetransmitDelay(), func() {
		rm.joinMu.Lock()
		defer rm.joinMu.Unlock()
		if rm.tunnelUp { // else the socket may be another's by now
			send()
		}
	})
}

// sendLeave sends a leave for key's (S,G). The next Query repeats it if that fails
// or a Request is outstanding. The caller holds joinMu.
func (rm *RelayManager) sendLeave(key SubscriptionKey) error {
	rm.left[key] = struct{}{}
	var report []byte
	var err error
	// An SSM membership is INCLUDE({S}), and RFC 3376 §5.1 reports leaving it
	// as BLOCK_OLD_SOURCES({S}), which also keeps any other source in the group
	// joined. The empty CHANGE_TO_INCLUDE_MODE form is only a fallback: a relay
	// that keys its forwarding on (S,G) discards a record with no source, and
	// streams on to an exited gateway until the membership times out.
	if key.Source.Is6() {
		// MLDv2 spells the source-specific leave the same way
		// (RFC 3810 §6.1).
		report, err = buildMLDReport(m.IGMPv3BlockOldSources, key.Source, []netip.Addr{key.Group})
	} else if sourceLeaver, ok := rm.protocol.(SourceSpecificLeaveReporter); ok {
		report, err = sourceLeaver.CreateIGMPSourceLeaveReport(key.Source, key.Group)
	} else {
		// A group-wide leave is safer than reporting an error after
		// teardown: the removed source must not remain subscribed.
		report, err = rm.protocol.CreateIGMPLeaveReport(key.Source, key.Group)
	}
	if err != nil {
		return fmt.Errorf("failed to build leave report for %s: %w", key.String(), err)
	}
	update, err := rm.protocol.CreateMembershipUpdate(report)
	if err != nil {
		return fmt.Errorf("failed to build membership update for %s: %w", key.String(), err)
	}
	if err := rm.transport.Send(update); err != nil {
		return fmt.Errorf("failed to send leave for %s: %w", key.String(), err)
	}
	if !rm.requestOut {
		delete(rm.left, key)
	}
	return nil
}

// Subscribe creates a new subscription for the given (S,G,Port)
// canonicalSubscriptionKey normalises a v4-mapped IPv6 address (::ffff:a.b.c.d)
// down to canonical IPv4. Subscribe accepts both forms, but the IGMP report
// builders require strictly Is4(); storing the mapped form lets a subscription
// join successfully and then fail to build its leave report, which strands the
// membership on the relay. Normalising at the boundary keeps one representation
// in the maps so every downstream Is4() holds. Unmap leaves an IPv6 address as
// it is, but its zone goes: a tunnelled packet's addresses carry none, so a
// zoned key would join and then match no packet.
func canonicalSubscriptionKey(key SubscriptionKey) SubscriptionKey {
	key.Source = key.Source.Unmap().WithZone("")
	key.Group = key.Group.Unmap().WithZone("")
	return key
}

func (rm *RelayManager) Subscribe(key SubscriptionKey, callbacks SubscriptionCallbacks) (*Subscription, error) {
	sub, _, err := rm.SubscribeHolder(key, callbacks)
	return sub, err
}

// SubscribeHolder is Subscribe that also returns this holder's id for
// UnsubscribeHolder, so closing one holder never drops another's callbacks.
func (rm *RelayManager) SubscribeHolder(key SubscriptionKey, callbacks SubscriptionCallbacks) (*Subscription, uint64, error) {
	// Reject an (S,G) no report can join, synchronously. An IPv4 pair is
	// joined with IGMPv3 and an IPv6 one with MLDv2, from the batched
	// membership time.AfterFunc goroutine where no caller sees the error and no
	// recover() catches the panic netip.Addr.As4 raises on a v6 address. A pair
	// that mixes the families is neither.
	key = canonicalSubscriptionKey(key)
	if !key.Source.IsValid() || !key.Group.IsValid() || key.Source.Is4() != key.Group.Is4() {
		return nil, 0, fmt.Errorf("subscription source and group must be addresses of one family: (%s,%s)", key.Source, key.Group)
	}

	// Locked to the end, so that Close finds the subscription or this finds Closed.
	rm.mu.RLock()
	defer rm.mu.RUnlock()
	state := rm.State()

	// Only Open sets ctx, which the subscription's derives from.
	if rm.ctx == nil || state == RelayStateClosed || state == RelayStateError {
		return nil, 0, fmt.Errorf("relay manager not active: %s", state)
	}

	// subMu makes the holder decision and the map change one step against
	// UnsubscribeHolder, so a join never lands on a subscription mid-teardown.
	rm.subMu.Lock()
	defer rm.subMu.Unlock()
	if existing, ok := rm.subscriptions.Load(key); ok {
		return existing, existing.addHolder(callbacks), nil
	}
	if existing, ok := rm.pendingJoins.Load(key); ok {
		return existing, existing.addHolder(callbacks), nil
	}

	ctx, cancel := context.WithCancel(rm.ctx)
	sub := &Subscription{
		key:      key,
		dataChan: make(chan *DataPacket, rm.config.DataChannelSize),
		ctx:      ctx,
		cancel:   cancel,
		manager:  rm,
	}
	id := holderSeq.Add(1)
	sub.holders = []holder{{id, callbacks}}
	sub.state.Store(SubscriptionStateInitializing)

	// Add to pending joins
	rm.pendingJoins.Store(key, sub)

	// Schedule batched join
	rm.scheduleBatchedJoin()

	return sub, id, nil
}

// Unsubscribe removes a subscription.
//
// The subscription is always torn down and removed, regardless of the returned
// error: a non-nil return reports that the leave could not be delivered to the
// relay, not that the caller still holds the subscription. Retrying is
// pointless — a second call short-circuits to nil because the entry is already
// gone. Callers should log the error (the relay will keep forwarding until the next
// Query repeats the leave or its membership times out) rather than loop on it.
func (rm *RelayManager) Unsubscribe(key SubscriptionKey) error {
	return rm.UnsubscribeHolder(key, 0)
}

// UnsubscribeHolder removes one holder (id from SubscribeHolder; 0 is the
// current delivery target). The subscription is torn down and the leave sent
// only when the last holder goes.
func (rm *RelayManager) UnsubscribeHolder(key SubscriptionKey, id uint64) error {
	// Match the normalisation Subscribe applied, or a caller passing the
	// v4-mapped form it subscribed with would miss the stored entry.
	key = canonicalSubscriptionKey(key)

	// Before the removal, or a Teardown that comes in between loses the leave. No
	// callback can run under it: they went with the last holder.
	rm.joinMu.Lock()
	defer rm.joinMu.Unlock()

	// Another holder of the key keeps reception alive: hand it the delivery
	// target and send no leave until the last holder closes (BLO-58854, E11).
	rm.subMu.Lock()
	cur, ok := rm.subscriptions.Load(key)
	if !ok {
		cur, ok = rm.pendingJoins.Load(key)
	}
	if !ok {
		rm.subMu.Unlock()
		return nil // Already unsubscribed
	}
	if cur.dropHolder(id) {
		rm.subMu.Unlock()
		return nil
	}
	sub, _ := rm.subscriptions.LoadAndDelete(key)
	if sub == nil {
		sub, _ = rm.pendingJoins.LoadAndDelete(key)
	}
	rm.subMu.Unlock()
	if sub == nil {
		return nil
	}

	sub.setState(SubscriptionStateClosed)
	if sub.cancel != nil {
		sub.cancel()
	}
	sub.closeData()
	if rm.subscriptions.Size() == 0 && rm.pendingJoins.Size() == 0 {
		rm.forgetStarved()
		rm.forgetSilentDead()
	}

	// A relay keeps the previous membership until it receives a leave report.
	// Preserve other sources in the same group with a source-specific leave.
	var leaveErr error
	if rm.tunnelUp {
		if !rm.sourceGroupSubscribed(key) {
			// Do not swallow this. A leave that is never sent leaves the relay
			// forwarding the stream for the life of the session while the caller
			// believes it detached, which is indistinguishable from success.
			leaveErr = rm.sendLeave(key)
			if leaveErr == nil {
				rm.retransmitLeave(key)
			}
		}
	}

	// Re-send batched membership update without this subscription
	rm.scheduleBatchedJoin()

	return leaveErr
}

// sourceGroupSubscribed reports whether any subscription, promoted or still
// pending, wants key's (S,G), whatever its port.
func (rm *RelayManager) sourceGroupSubscribed(key SubscriptionKey) bool {
	subscribed := false
	// Both maps must be consulted. Subscribe parks a new subscription in
	// pendingJoins until the debounced batch promotes it, so scanning only
	// subscriptions misses a same-(S,G) subscription made within that
	// window and leaves the membership it still needs.
	scan := func(otherKey SubscriptionKey, _ *Subscription) bool {
		if otherKey.Source == key.Source && otherKey.Group == key.Group {
			subscribed = true
		}
		return true
	}
	// Scan order is load-bearing, not stylistic. Promotion in
	// sendBatchedMembershipUpdate stores into subscriptions before it
	// clears pendingJoins, so scanning in the opposite direction to that
	// transfer observes a concurrently-promoted entry in at least one
	// map: absence from pendingJoins implies the clear already ran, which
	// implies the store landed, and subscriptions is scanned strictly
	// later. Scanning subscriptions first leaves the entry invisible to
	// both ranges and sends a leave for a membership still in use.
	rm.pendingJoins.Range(scan)
	rm.subscriptions.Range(scan)
	return subscribed
}

// RFC 3376 §5.1 sends a state-change report [Robustness Variable] - 1 more
// times, each after a random delay within the [Unsolicited Report Interval]
// (§8.11, default 1 s). With the default Robustness Variable of 2 that is one
// retransmission. The relay's QRV is not read.
const unsolicitedReportInterval = time.Second

// retransmitLeave sends key's leave once more, after reportRetransmitDelay. One
// leave is one datagram: if it is lost, the relay keeps streaming to this
// gateway until the membership times out, minutes later (BLO-45585). The
// retransmission is dropped if key's (S,G) has been subscribed again, since it
// would undo that join, or if the tunnel is no longer active. The caller holds joinMu.
func (rm *RelayManager) retransmitLeave(key SubscriptionKey) {
	delay := rm.reportRetransmitDelay()
	rm.leavesPending++
	go func() {
		timer := time.NewTimer(delay)
		select {
		case <-rm.ctx.Done():
			timer.Stop()
		case <-timer.C:
		}
		rm.joinMu.Lock()
		defer rm.joinMu.Unlock()
		rm.leavesPending--
		if rm.ctx.Err() != nil || !rm.tunnelUp || rm.sourceGroupSubscribed(key) {
			return
		}
		_ = rm.sendLeave(key)
	}()
}

// WaitLeaves blocks until every leave retransmission Unsubscribe scheduled has
// been sent or abandoned, or ctx is done. A leave sent while a Request was
// outstanding goes out again after its Query, so it waits for that Query too. A
// process that exits right after unsubscribing calls it, or its retransmissions die
// with it.
func (rm *RelayManager) WaitLeaves(ctx context.Context) error {
	return rm.waitWhile(ctx, func() bool {
		return rm.leavesPending > 0 ||
			rm.requestOut && len(rm.left) > 0 && rm.tunnelUp && rm.ctx.Err() == nil
	})
}

// goodbyeWait bounds awaitQuery when the tunnel ends for good. The Request goes out once
// more halfway through, so one more lost datagram does not cost the goodbye.
const goodbyeWait = 2 * handshakeRetransmit

// awaitQuery resends an outstanding Request and waits up to limit for its Query, before
// the tunnel is ended. Until then a Teardown, or the leaves in its place, would have the
// nonce of an older Request. A relay that takes only the last one refuses that and sends
// on until the membership times out. The caller has set a state in which no newer Request
// is sent, see givingUp, and stops the loops after this: the read loop takes the Query.
func (rm *RelayManager) awaitQuery(limit time.Duration) {
	waiting := func() bool {
		// A held Request was never sent, so the relay's last one has been answered.
		return rm.requestOut && rm.heldRequest == nil && rm.loopsRunning()
	}
	rm.joinMu.Lock()
	if rm.tunnelUp && waiting() {
		// keepaliveLoop may be far into its back-off, or have started this reconnect and ended.
		_ = rm.transport.Send(rm.request)
		rm.resent, rm.resendAt = true, time.Now().Add(handshakeRetransmit)
	}
	rm.joinMu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	_ = rm.waitWhile(ctx, waiting)
}

// givingUp reports whether the current tunnel is about to end. A Request sent then
// would leave its goodbye with the nonce of an older one.
func (rm *RelayManager) givingUp() bool {
	state := rm.State()
	return state == RelayStateClosed || state == RelayStateReconnecting || state == RelayStateError
}

// waitWhile blocks while waiting, called with joinMu held, returns true, or until ctx
// is done.
func (rm *RelayManager) waitWhile(ctx context.Context, waiting func() bool) error {
	for {
		rm.joinMu.Lock()
		wait := waiting()
		rm.joinMu.Unlock()
		if !wait {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(10 * time.Millisecond):
		}
	}
}

// State returns the current relay state
func (rm *RelayManager) State() RelayState {
	return rm.state.Load().(RelayState)
}

// Stats returns relay manager statistics
func (rm *RelayManager) Stats() RelayManagerStats {
	var totalPackets, totalBytes uint64
	subCount := 0

	rm.subscriptions.Range(func(key SubscriptionKey, sub *Subscription) bool {
		subCount++
		totalPackets += sub.packetsReceived.Load()
		totalBytes += sub.bytesReceived.Load()
		return true
	})

	stats := RelayManagerStats{
		State:             rm.State(),
		SubscriptionCount: subCount,
		TotalPackets:      totalPackets,
		TotalBytes:        totalBytes,
		ReconnectCount:    rm.reconnectCount.Load(),
		Decap:             rm.decap.stats(),
		SenderDrops:       rm.drops.count.Load(),
	}

	rm.mu.RLock() // a reconnect may replace the transport
	defer rm.mu.RUnlock()
	if rm.transport != nil {
		stats.TransportType = rm.transport.Type()
	}

	return stats
}

// Handshake timing. handshakeTimeout bounds the whole exchange, unless
// TransportConfig.Timeout sets another bound. Within it, an
// unanswered Relay Discovery or Request is resent after a random timeout in
// [handshakeRetransmit, handshakeRetransmit*2^retries]: RFC 7450 sections
// 5.2.3.4.3 and 5.2.3.5.3 recommend a 1s initial timeout with random
// exponential back-off. Without it, one lost datagram among the four failed
// Open outright (BLO-41383, 2026-10-09).
const (
	handshakeTimeout    = 10 * time.Second
	handshakeRetransmit = time.Second
)

// handshakeBudget is how long one handshake may take.
func handshakeBudget(tc TransportConfig) time.Duration {
	if tc.Timeout > 0 {
		return tc.Timeout
	}
	return handshakeTimeout
}

// performHandshake performs the AMT discovery handshake
func (rm *RelayManager) performHandshake() error {
	rm.handshakeMu.Lock()
	defer rm.handshakeMu.Unlock()

	if !rm.setState(RelayStateDiscovering) {
		return errTunnelClosed
	}
	rm.relayAddrs = []net.Addr{rm.transport.RelayAddr()}

	// Send discovery
	discovery, err := rm.protocol.CreateDiscoveryMessage()
	if err != nil {
		return fmt.Errorf("failed to create discovery: %w", err)
	}
	if err := rm.transport.Send(discovery); err != nil {
		return fmt.Errorf("failed to send discovery: %w", err)
	}

	// outstanding is the message awaiting an answer. A retransmission resends
	// its exact bytes, so the relay sees the same nonce (RFC 7450 sections
	// 5.2.3.4.5 and 5.2.3.5.6).
	outstanding := discovery
	// retries drives the back-off and restarts with the Request leg;
	// retransmitted counts every resend, for the error.
	retries, retransmitted := 0, 0
	deadline := time.Now().Add(handshakeBudget(rm.config.TransportConfig))
	resendAt := time.Now().Add(handshakeRetransmit)
	advertised := false
	droppedBefore := rm.drops.count.Load()
	// lastRejected is why the last answer in this leg was not accepted, for the error.
	var lastRejected error

	transport := rm.transport // openRelay clears rm's when this returns an error
	defer context.AfterFunc(rm.ctx, func() { _ = transport.SetReadDeadline(time.Now()) })()

	// Wait for responses
	buffer := make([]byte, rm.config.MTU)
	for {
		if err := rm.transport.SetReadDeadline(earliest(resendAt, deadline)); err != nil {
			return err
		}
		// After the deadline, which may have replaced the one AfterFunc set.
		if err := rm.ctx.Err(); err != nil {
			return err
		}
		rm.receiveMu.Lock()
		n, from, err := rm.transport.Receive(buffer)
		rm.receiveMu.Unlock()
		if err != nil {
			if errors.Is(err, os.ErrDeadlineExceeded) && time.Now().Before(deadline) {
				if err := rm.transport.Send(outstanding); err != nil {
					return fmt.Errorf("failed to retransmit: %w", err)
				}
				retries++
				retransmitted++
				resendAt = time.Now().Add(handshakeRetransmit + rand.N(handshakeRetransmit<<retries-handshakeRetransmit+1))
				continue
			}
			err = rm.drops.explain(err, droppedBefore)
			if lastRejected != nil {
				err = fmt.Errorf("%w (last answer rejected: %v)", err, lastRejected)
			}
			return fmt.Errorf("failed to receive response in %v after %d retransmissions: %w", rm.State(), retransmitted, err)
		}
		// Without data there is no type byte: buffer[0] is an earlier message's.
		if n == 0 || !rm.drops.fromRelay(buffer[:n], from, rm.relayAddrs...) {
			continue
		}

		msgType := m.MessageType(buffer[0] & 0x0F)
		switch msgType {
		case m.RelayAdvertisementType:
			if advertised {
				// The answer to a retransmitted Discovery whose first copy
				// was only late. The handshake has already moved on.
				continue
			}
			if err := rm.protocol.HandleAdvertisement(buffer[:n]); err != nil {
				lastRejected = err
				continue
			}
			advertised, lastRejected = true, nil
			if !rm.setState(RelayStateRequesting) {
				return errTunnelClosed
			}
			// Only after the protocol has validated the nonce: the
			// advertisement names the relay that answered, and the Request
			// below must reach that relay and not the anycast address the
			// Discovery went to. See advertisedRelayDest.
			rm.relayAddrs = append(rm.relayAddrs, namedRelay(buffer[:n], rm.transport.RelayAddr()))
			rm.transport.AdoptAdvertisedRelay(buffer[:n])

			// Send request
			request, err := rm.createRequest()
			if err != nil {
				return fmt.Errorf("failed to create request: %w", err)
			}
			if err := rm.transport.Send(request); err != nil {
				return fmt.Errorf("failed to send request: %w", err)
			}
			outstanding, retries = request, 0
			resendAt = time.Now().Add(handshakeRetransmit)

		case m.MembershipQueryType:
			// A Teardown waits for the Update, as in answerQuery.
			rm.queryMu.Lock()
			_, interval, err := rm.protocol.HandleQuery(buffer[:n])
			if err != nil {
				rm.queryMu.Unlock()
				lastRejected = err
				continue
			}
			defer rm.queryMu.Unlock()
			if !rm.setState(RelayStateQuerying) {
				return errTunnelClosed
			}
			rm.intervalTime = interval
			rm.settleOwed(buffer[:n])

			// Answer the Query with a current-state Membership Update before
			// declaring the handshake complete. This is not optional bookkeeping:
			// the Query leaves the gateway in Querying, and that state can send
			// nothing further. On the cgo/Rust path -- the one production uses --
			// request_membership admits only Idle or Active
			// (amt-protocol@ef1bf21a `src/gateway.rs:264`), so a gateway parked in
			// Querying fails every keepalive with InvalidState. keepaliveLoop
			// discards that error and continues (see the comment there), so no
			// Request reaches the wire, no Query comes back, and the tunnel
			// reconnects every intervalTime*2 forever while still reporting
			// Active. send_update is the only transition into Active
			// (`gateway.rs:332`) and it accepts Querying (`gateway.rs:325`), so
			// this single Update is what makes the tunnel keepalive-capable.
			//
			// Sending it here rather than on first subscribe is what the wire
			// contract requires: Querying is designed to be zero-width, and
			// amt-protocol's reference driver answers every Query synchronously
			// with a current-state report, empty when it holds no groups
			// (`src/subscription/mod.rs:278`). A gateway with no subscriptions
			// still owes the relay that empty report. BLO-28805.
			if err := rm.sendCurrentState(); err != nil {
				return err
			}
			rm.joinMu.Lock()
			rm.tunnelUp, rm.requestOut = true, false
			rm.joinMu.Unlock()

			// Both copies of a resent Request can be answered, the newer one first.
			// The older answer would then pass for a new endpoint and end the live
			// tunnel. One more Request, with its own nonce, gets it refused, and asks
			// for the current endpoint in case the answer above was the older one.
			// A Query without the G flag names no endpoint, so none is needed then.
			// It goes out after the joins: until its Query, a relay that takes only the
			// last Request's nonce would refuse them.
			if _, ok := rm.protocol.(RebindTeardownReporter); ok && retries > 0 && buffer[1]&0x01 != 0 {
				if request, err := rm.createRequest(); err == nil {
					rm.joinMu.Lock()
					rm.heldRequest = request
					rm.joinMu.Unlock()
				}
			}

			// Clear deadline for normal operation
			_ = rm.transport.SetReadDeadline(time.Time{})
			return nil
		}
		// Any other message is ignored, not a failure (RFC 7450 section 5.2.3.2).
	}
}

// sendCurrentState answers a Membership Query with an empty current-state report.
func (rm *RelayManager) sendCurrentState() error {
	report, err := buildIGMPCurrentStateReport()
	if err != nil {
		return fmt.Errorf("failed to build current-state report: %w", err)
	}
	update, err := rm.protocol.CreateMembershipUpdate(report)
	if err != nil {
		return fmt.Errorf("failed to create current-state membership update: %w", err)
	}
	if err := rm.transport.Send(update); err != nil {
		return fmt.Errorf("failed to send current-state membership update: %w", err)
	}
	return nil
}

// earliest returns the earlier of two times.
func earliest(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

// scheduleBatchedJoin schedules a batched IGMP join
func (rm *RelayManager) scheduleBatchedJoin() {
	if rm.joinPending.CompareAndSwap(false, true) {
		// Debounce joins by 50ms to batch multiple subscriptions
		time.AfterFunc(50*time.Millisecond, func() {
			rm.joinPending.Store(false)
			joining := rm.pendingJoins.Size() > 0
			_ = rm.sendBatchedMembershipUpdate()
			// A join is a state-change report too (RFC 3376 §5.1). A lost
			// one left the gateway without data until the next keepalive
			// refresh, 12.5 s later against the production relay
			// (BLO-45585). The retransmission is rebuilt from the
			// subscriptions current when it fires, so it cannot rejoin
			// a group left in the meantime.
			if joining {
				time.AfterFunc(rm.reportRetransmitDelay(), func() {
					_ = rm.sendBatchedMembershipUpdate()
				})
			}
		})
	}
}

// sendBatchedMembershipUpdate sends a batched IGMP membership update
func (rm *RelayManager) sendBatchedMembershipUpdate() error {
	if rm.State() != RelayStateActive && rm.State() != RelayStateQuerying {
		return nil
	}

	// Process pending joins. subMu keeps a Subscribe or Unsubscribe out of the
	// move, and is released before the callbacks, which may call either.
	var pending []*Subscription
	rm.subMu.Lock()
	rm.pendingJoins.Range(func(key SubscriptionKey, sub *Subscription) bool {
		pending = append(pending, sub)
		rm.subscriptions.Store(key, sub)
		return true
	})
	rm.pendingJoins.Clear()
	rm.subMu.Unlock()
	for _, sub := range pending {
		sub.moveState(SubscriptionStateInitializing, SubscriptionStateJoining)
	}

	joined, err := rm.sendJoins()
	if err != nil {
		return err
	}
	for _, sub := range joined {
		sub.moveState(SubscriptionStateJoining, SubscriptionStateActive)
	}
	return nil
}

// sendJoins sends a join for every subscription and returns them, or drops it
// with errTunnelClosed when the tunnel has been given up: after the Teardown it
// would ask the relay for the tunnel again. What was Joining then stays so, and a
// reconnect joins it on the new tunnel.
func (rm *RelayManager) sendJoins() ([]*Subscription, error) {
	rm.joinMu.Lock()
	defer rm.joinMu.Unlock()
	if !rm.tunnelUp {
		return nil, errTunnelClosed
	}

	// Collect all subscriptions grouped by source
	var subs []*Subscription
	sourceGroups := make(map[netip.Addr][]netip.Addr)
	rm.subscriptions.Range(func(key SubscriptionKey, sub *Subscription) bool {
		subs = append(subs, sub)
		sourceGroups[key.Source] = append(sourceGroups[key.Source], key.Group)
		return true
	})

	// Create and send a report for each source: IGMPv3 for an IPv4 source,
	// MLDv2 for an IPv6 one. Subscribe keeps every group in its source's family.
	// The relay dispatches an Update's report on its IP version (linux-amt
	// amt_update_handler), not on the Query family the Request asked for, so
	// the IGMP Query the handshake asks for refreshes both.
	for source, groups := range sourceGroups {
		var report []byte
		var err error
		if source.Is6() {
			report, err = buildMLDReport(m.IGMPv3AllowNewSources, source, groups)
		} else {
			report, err = rm.protocol.CreateIGMPJoinReportMulti(source, groups)
		}
		if err != nil {
			return nil, fmt.Errorf("failed to create membership report: %w", err)
		}

		update, err := rm.protocol.CreateMembershipUpdate(report)
		if err != nil {
			return nil, fmt.Errorf("failed to create membership update: %w", err)
		}
		if err := rm.transport.Send(update); err != nil {
			return nil, fmt.Errorf("failed to send membership update: %w", err)
		}
	}
	rm.sendHeldRequest()
	return subs, nil
}

// sendHeldRequest sends the Request that waited for the joins, once the loops run: a
// Close before that could not wait for its Query. The caller holds joinMu.
func (rm *RelayManager) sendHeldRequest() {
	if rm.heldRequest != nil && rm.loopsRunning() && !rm.givingUp() {
		_ = rm.transport.Send(rm.heldRequest)
		rm.heldRequest = nil
		rm.resendAt = time.Now().Add(rm.resendWait)
	}
}

// startLoops launches one read/keepalive pair and records its generation.
func (rm *RelayManager) startLoops() {
	rm.loopsMu.Lock()
	defer rm.loopsMu.Unlock()
	if rm.loopsCancel != nil {
		return
	}
	// Not rm.ctx: the reconnect that its end starts may still wait for a Query.
	loopCtx, cancel := context.WithCancel(context.Background())
	rm.loopsCancel = cancel
	rm.loopGeneration++
	generation := rm.loopGeneration
	rm.loopsWG.Add(2)
	go rm.readLoop(loopCtx, generation)
	go rm.keepaliveLoop(loopCtx, generation, rm.drops.count.Load(), rm.lastDataMessage.Load())
}

// stopLoops cancels the current generation. Transport closure during reconnect
// releases any receive blocked by the old generation.
func (rm *RelayManager) stopLoops() {
	rm.loopsMu.Lock()
	defer rm.loopsMu.Unlock()
	if rm.loopsCancel != nil {
		rm.loopsCancel()
		rm.loopsCancel = nil
	}
}

func (rm *RelayManager) waitLoops() {
	rm.loopsWG.Wait()
}

func (rm *RelayManager) loopsRunning() bool {
	rm.loopsMu.Lock()
	defer rm.loopsMu.Unlock()
	return rm.loopsCancel != nil
}

func (rm *RelayManager) generationActive(generation uint64) bool {
	rm.loopsMu.Lock()
	defer rm.loopsMu.Unlock()
	return rm.loopGeneration == generation && rm.loopsCancel != nil
}

// readLoop continuously reads from the transport
func (rm *RelayManager) readLoop(ctx context.Context, generation uint64) {
	defer rm.loopsWG.Done()
	defer rm.stopLoops() // ends an awaitQuery, as nothing reads a Query any more
	buffer := make([]byte, tunnelReadBuffer)

	for {
		if !rm.generationActive(generation) {
			return
		}
		select {
		case <-ctx.Done():
			return
		default:
		}

		rm.receiveMu.Lock()
		rm.reads.enter()
		n, from, err := rm.transport.Receive(buffer)
		rm.reads.leave()
		rm.receiveMu.Unlock()
		if err != nil {
			if ctx.Err() != nil || rm.ctx.Err() != nil {
				return // Context cancelled
			}
			// Trigger reconnection
			go rm.reconnectWithBackoff()
			return
		}

		// Without data there is no type byte: buffer[0] is an earlier message's.
		if n == 0 || !rm.drops.fromRelay(buffer[:n], from, rm.relayAddrs...) {
			continue
		}

		rm.lastAnyMessage.Store(time.Now())
		rm.outerECN, rm.outerECNOK = outerECNOf(rm.transport)

		msgType := m.MessageType(buffer[0] & 0x0F)
		switch msgType {
		case m.MulticastDataType:
			rm.lastDataMessage.Store(time.Now())
			rm.dataMsgs.Add(1)
			rm.forgetStarved()
			rm.routeDataToSubscription(buffer[:n])

		case m.MembershipQueryType:
			rm.answerQuery(generation, buffer[:n])

			// A Relay Advertisement is ignored: no Discovery is outstanding here
			// (RFC 7450 section 5.2.3.4.4).
		}
	}
}

// answerQuery takes a keepalive's Query and re-sends the membership. The Rust
// library refuses a Teardown between the two, so sendTeardown waits for both;
// once the loops are stopped for it, a Query is left alone.
func (rm *RelayManager) answerQuery(generation uint64, query []byte) {
	rm.queryMu.Lock()
	defer rm.queryMu.Unlock()
	if !rm.generationActive(generation) {
		return
	}
	wait, err := rm.handleKeepaliveQuery(query)
	if err != nil {
		return
	}
	// With nothing subscribed this sends no Update, and a Query left unanswered
	// blocks the next Request and the Teardown: see performHandshake.
	_ = rm.sendBatchedMembershipUpdate()
	if rm.protocol.State() == AMTStateQuerying {
		_ = rm.sendCurrentState()
	}
	// The late answer to a resent Request would pass for a new endpoint: one more
	// Request, after the joins, as in performHandshake.
	if wait > 0 && query[1]&0x01 != 0 {
		if request, err := rm.createRequest(); err == nil {
			// With a fresh wait, a path slower than that would resend this one
			// too, and each further one, without end.
			rm.joinMu.Lock()
			rm.resendWait, rm.resendAt = wait, time.Now().Add(wait)
			rm.joinMu.Unlock()
			_ = rm.transport.Send(request)
		}
	}
}

// handleKeepaliveQuery hands the Query to the protocol and, when it reports a
// new gateway endpoint, tears the tunnel at the old one down. It holds joinMu:
// an Update built in between would replace the tunnel the Teardown must name.
// Then it repeats the leaves in left. The joins follow anyway. wait is zero, or
// the back-off the Query's Request reached if it went out more than once.
func (rm *RelayManager) handleKeepaliveQuery(query []byte) (wait time.Duration, _ error) {
	rm.joinMu.Lock()
	defer rm.joinMu.Unlock()
	if _, _, err := rm.protocol.HandleQuery(query); err != nil {
		return 0, err
	}
	if rebinder, ok := rm.protocol.(RebindTeardownReporter); ok {
		if teardown, err := rebinder.CreateRebindTeardownMessage(); err == nil && teardown != nil {
			_ = rm.transport.Send(teardown)
		}
	}
	if rm.resent {
		wait = rm.resendWait
	}
	rm.requestOut, rm.resent = false, false
	for key := range rm.left {
		if rm.sourceGroupSubscribed(key) {
			delete(rm.left, key)
		} else if rm.sendLeave(key) == nil {
			rm.retransmitLeave(key)
		}
	}
	return wait, nil
}

// routeDataToSubscription routes multicast data to the appropriate subscription
func (rm *RelayManager) routeDataToSubscription(data []byte) {
	if len(data) < m.DataMsgHdrLen {
		return
	}
	d, ok := rm.decap.decap(data[m.DataMsgHdrLen:], time.Now())
	if !ok {
		return
	}
	key := SubscriptionKey{
		Source: d.src,
		Group:  d.dst,
		Port:   d.dport,
	}

	sub, ok := rm.subscriptions.Load(key)
	if !ok {
		// Try without port (some subscriptions may not care about port)
		key.Port = 0
		sub, ok = rm.subscriptions.Load(key)
		if !ok {
			return
		}
	}

	// With the outer ECN unknown the CE-on-Not-ECT check cannot run, so the
	// inner mark is reported as unknown rather than trusted.
	ecnOK := !rm.config.RequestECN || rm.outerECNOK
	if rm.config.RequestECN && rm.outerECNOK {
		out, drop := DecapECN(rm.outerECN, d.ecn)
		if drop {
			return
		}
		d.ecn = out
	}

	if sub.State() != SubscriptionStateActive {
		return
	}

	// Own the payload before the read loop reuses its receive buffer.
	payloadData := append([]byte(nil), d.payload...)
	srcIP := net.IP(d.src.AsSlice())
	srcPort := int(d.sport)

	// Update stats
	sub.packetsReceived.Add(1)
	sub.bytesReceived.Add(uint64(len(payloadData)))
	sub.lastPacketTime.Store(time.Now())

	// Send to callback or channel
	cb := sub.target().cb
	if cb.OnPacket != nil || cb.OnPacketECN != nil {
		srcUDP := &net.UDPAddr{
			IP:   srcIP,
			Port: srcPort,
		}
		var err error
		if cb.OnPacketECN != nil {
			err = cb.OnPacketECN(payloadData, srcUDP, d.ecn, ecnOK)
		} else {
			err = cb.OnPacket(payloadData, srcUDP)
		}
		if err != nil && cb.OnError != nil {
			cb.OnError(err)
		}
	}

	// Also send to channel (non-blocking)
	sub.deliver(&DataPacket{
		Data:      payloadData,
		Source:    &net.UDPAddr{IP: srcIP, Port: srcPort},
		Timestamp: time.Now(),
		ECN:       d.ecn,
		ECNOK:     ecnOK,
	})
}

// keepaliveLoop sends periodic keepalive requests. droppedBefore is the drop count
// at the last tick that found new data, and dataBefore when that data came.
func (rm *RelayManager) keepaliveLoop(ctx context.Context, generation, droppedBefore uint64, dataBefore time.Time) {
	defer rm.loopsWG.Done()
	ticker := time.NewTicker(rm.intervalTime)
	defer ticker.Stop()
	resend := time.NewTimer(handshakeRetransmit)
	defer resend.Stop()
	watch := newSilenceWatch(rm.config.SilenceLimit, rm.config.SilenceAnswer, rm.dataMsgs.Load())
	silence := time.NewTimer(silenceTick)
	defer silence.Stop()

	for {
		if !rm.generationActive(generation) {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-silence.C:
			if rm.State() == RelayStateActive && rm.silenceStep(watch) {
				go rm.reconnectWithBackoff()
				return
			}
			silence.Reset(watch.next())
		case <-resend.C:
			resend.Reset(rm.resendRequest())
		case <-ticker.C:
			if rm.State() != RelayStateActive {
				continue
			}

			// Check if we've received data recently
			lastData := rm.lastDataMessage.Load()
			if time.Since(lastData) > rm.intervalTime*2 {
				// No data received: reconnectWithBackoff is the only recovery
				// path so the reader is stopped before the handshake begins.
				if dropped, from := rm.drops.since(droppedBefore); dropped > 0 {
					slog.Warn("amt: no data from relay, reconnecting",
						"relay", rm.config.TransportConfig.RelayAddr.String(),
						"dropped_for_sender", dropped, "sender", from)
				}
				if rm.subscriptions.Size() > 0 { // else there was no data to want
					rm.starved.Add(1)
				}
				go rm.reconnectWithBackoff()
				return
			} else {
				if !lastData.Equal(dataBefore) {
					droppedBefore, dataBefore = rm.drops.count.Load(), lastData
				}
				_, _ = rm.sendKeepalive()
			}
		}
	}
}

// silenceStep acts on the silence watch and reports whether the relay is dead.
func (rm *RelayManager) silenceStep(w *silenceWatch) bool {
	now := time.Now()
	switch {
	case rm.subscriptions.Size() == 0 && rm.pendingJoins.Size() == 0:
		w.disarm() // nobody wants data
		return false
	case rm.reads.away(now): // a callback holds readLoop up, which takes the relay's answers
		w.hold(now)
		return false
	}
	answered := func(probeAt time.Time) bool { return rm.lastAnyMessage.Load().After(probeAt) }
	switch w.step(now, rm.lastDataMessage.Load(), rm.dataMsgs.Load(), answered) {
	case silenceRequest:
		if _, err := rm.sendKeepalive(); err != nil {
			w.unsent() // a probe never sent must not count as unanswered
		}
	case silenceResend:
		rm.joinMu.Lock()
		// The guards resendRequest uses: a held or unsent Request is not to be repeated.
		if rm.request != nil && rm.requestOut && rm.tunnelUp && rm.heldRequest == nil {
			_ = rm.transport.Send(rm.request)
			rm.resent = true
			rm.resendAt = time.Now().Add(handshakeRetransmit)
		}
		rm.joinMu.Unlock()
	case silenceReconnect:
		slog.Warn("amt: live flow silent and relay not answering, reconnecting",
			"relay", rm.config.TransportConfig.RelayAddr.String())
		if at := rm.silentDeadAt.Load(); !at.IsZero() && time.Since(at) > silentDeadWindow {
			rm.silentDead.Store(0)
		}
		rm.silentDead.Add(1)
		rm.silentDeadAt.Store(time.Now())
		// The relay has had its chance: the reconnect need not wait for a Query.
		rm.joinMu.Lock()
		rm.requestOut = false
		rm.joinMu.Unlock()
		return true
	}
	return false
}

// sendKeepalive sends a new Request. It holds queryMu: the Rust library refuses a
// Request between a Query and its Update, and one that passes answerQuery's on the
// way out would leave a relay that takes only the last nonce with the older one.
func (rm *RelayManager) sendKeepalive() ([]byte, error) {
	rm.queryMu.Lock()
	defer rm.queryMu.Unlock()
	request, err := rm.createRequest()
	if err == nil {
		err = rm.transport.Send(request)
	}
	return request, err
}

// rediscoverAfter is how many attempts a reconnect makes at its relay before it
// also tries the others that DRIAD lists, and how many reconnects for want of data
// a relay is given before the others are asked first.
const rediscoverAfter = 3

// silentDeadWindow is how long after its last silence reconnect a relay is forgiven
// the ones before it.
const silentDeadWindow = 10 * time.Minute

// forgetStarved drops what was held against the relay for want of data.
func (rm *RelayManager) forgetStarved() {
	rm.starved.Store(0)
	rm.quietMoves.Store(0)
}

// silentDeadOut reports whether the silence reconnects held against the relay have
// reached rediscoverAfter and are still inside silentDeadWindow.
func (rm *RelayManager) silentDeadOut() bool {
	at := rm.silentDeadAt.Load()
	return rm.silentDead.Load() >= rediscoverAfter && !at.IsZero() && time.Since(at) <= silentDeadWindow
}

// forgetSilentDead drops the silence reconnects held against the relay.
func (rm *RelayManager) forgetSilentDead() { rm.silentDead.Store(0) }

// reconnectWithBackoff attempts to reconnect with exponential backoff
func (rm *RelayManager) reconnectWithBackoff() {
	// The loops start only in Active, so in any other state this is a second trigger.
	if !rm.state.CompareAndSwap(RelayStateActive, RelayStateReconnecting) {
		return
	}
	rm.reconnectMu.Lock()
	defer rm.reconnectMu.Unlock()
	limit := handshakeRetransmit // one round trip, as this adds to an outage
	if rm.ctx.Err() != nil {
		limit = goodbyeWait // as in Close
	}
	rm.awaitQuery(limit)
	rm.stopLoops()

	// Configure exponential backoff
	b := backoff.NewExponentialBackOff()
	b.InitialInterval = rm.config.InitialBackoff
	b.MaxInterval = rm.config.MaxBackoff
	b.Multiplier = rm.config.BackoffMultiplier
	b.MaxElapsedTime = 0 // Retry forever
	b.Reset()

	// The next tunnel joins from a new port. Silence does not mean the relay
	// dropped this one: when the source resumes it would send to both.
	giveUpTunnel := func() {
		rm.sendTeardown()
		// After it, as no join can make a subscription Active any more.
		rm.subscriptions.Range(func(key SubscriptionKey, sub *Subscription) bool {
			sub.setState(SubscriptionStateSuspended)
			return true
		})
	}

	connect := func(relay net.UDPAddr) error {
		// Close the transport and wait for the old reader before reopening it.
		// Otherwise a receive blocked in the old generation can consume the new
		// generation's handshake response after the socket is reopened.
		_ = rm.transport.Close()
		rm.waitLoops()
		rm.protocol.Reset() // after the old keepalive, whose Request would start the new exchange
		// Under mu, a Close has either cancelled ctx or will close the new socket.
		rm.mu.Lock()
		err := rm.ctx.Err()
		if err == nil && relay.String() != rm.config.TransportConfig.RelayAddr.String() {
			err = rm.setRelay(relay)
		}
		if err == nil {
			err = rm.transport.Open(rm.ctx)
		}
		rm.mu.Unlock()
		if err != nil {
			return err
		}

		// Re-perform handshake
		if err := rm.performHandshake(); err != nil {
			return err
		}

		// Re-send membership updates
		return rm.sendBatchedMembershipUpdate()
	}

	attempt := func(relay net.UDPAddr) bool {
		err := connect(relay)
		if err == nil {
			return true
		}
		if rm.ctx.Err() == nil && !errors.Is(err, errTunnelClosed) { // else Close ended it
			slog.Warn("amt: reconnect attempt failed", "relay", relay.String(), "error", err)
		}
		// The failed handshake left its own state behind. In Querying a join would
		// be sent, and its subscription made Active with no read loop running.
		rm.setState(RelayStateReconnecting)
		giveUpTunnel()
		rm.reconnectCount.Add(1)
		return false
	}

	// Only DRIAD can list others than failed.
	attemptOthers := func(failed net.UDPAddr, silent bool) bool {
		if !silent {
			rm.starved.Store(0) // the others are asked because this relay does not answer at all
		}
		candidates, err := rm.relayCandidates()
		if err != nil && rm.ctx.Err() == nil {
			slog.Warn("amt: cannot look up other relays", "relay", failed.String(), "error", err)
		}
		// A silent relay handshakes, so start after it, or two would hide a third.
		if i := slices.IndexFunc(candidates, func(c net.UDPAddr) bool { return c.String() == failed.String() }); silent && i >= 0 {
			candidates = slices.Concat(candidates[i+1:], candidates[:i])
		}
		for _, relay := range candidates {
			if relay.String() != failed.String() && attempt(relay) {
				rm.starved.Store(0)
				rm.forgetSilentDead() // only a move ends the count, and starts the starved one afresh
				slog.Warn("amt: left the relay for another",
					"relay", failed.String(), "new", relay.String())
				return true
			}
		}
		return false
	}

	retry := func() error {
		if err := rm.ctx.Err(); err != nil {
			return err
		}
		giveUpTunnel()
		relay := rm.config.TransportConfig.RelayAddr // attemptOthers changes it
		// A relay that handshakes and sends nothing passes attempt, so it comes last.
		// A quiet source looks the same, so each such move doubles the wait for the next.
		moves := rm.quietMoves.Load()
		starvedOut := rm.starved.Load() >= rediscoverAfter<<min(moves, 4)
		if starvedOut || rm.silentDeadOut() {
			if starvedOut { // a silence move is not a quiet source's, so it backs nothing off
				rm.quietMoves.Store(moves + 1)
				rm.starved.Store(0) // a starved relay that finds no other is asked again only after more starving
			}
			if attemptOthers(relay, true) {
				return nil
			}
		}
		for attempts := 1; ; attempts++ {
			select {
			case <-rm.wake: // its sender gets the attempt that starts here
			default:
			}
			if attempt(relay) || attempts >= rediscoverAfter && attemptOthers(relay, false) {
				return nil
			}
			select {
			case <-rm.ctx.Done():
				return rm.ctx.Err()
			case <-rm.wake:
			case <-time.After(b.NextBackOff()):
			}
		}
	}

	if err := retry(); err != nil {
		// Under mu, a Subscribe has either stored its subscription or will find Error.
		rm.mu.Lock()
		failed := rm.setState(RelayStateError)
		rm.mu.Unlock()
		if !failed {
			return
		}
		// The tunnel may still be up, or an attempt may have reopened the socket.
		if rm.transport != nil {
			rm.sendTeardown()
			_ = rm.transport.Close()
		}
		rm.subMu.Lock()
		subs := rm.allSubscriptions()
		rm.subMu.Unlock()
		for _, sub := range subs {
			// One holder gets both calls, also when it unsubscribes in between. The one
			// that then takes over has had neither.
			told := []holder{sub.setState(SubscriptionStateError)}
			if next := sub.target(); next.id != told[0].id {
				told = append(told, next)
			}
			// Closed first, or an OnError that waits for the DataChan reader never returns.
			sub.closeData()
			for _, h := range told {
				// Skipped once Close has begun. Close does not wait for a call that got past this.
				if h.cb.OnError != nil && rm.State() != RelayStateClosed {
					h.cb.OnError(err)
				}
			}
		}
		return
	}

	// Under mu, a Close has either set Closed or will stop these loops.
	rm.mu.Lock()
	if !rm.setState(RelayStateActive) {
		rm.mu.Unlock()
		return
	}
	now := time.Now()
	rm.lastAnyMessage.Store(now)
	rm.lastDataMessage.Store(now)
	rm.startLoops()
	rm.mu.Unlock()
	// ctx may have ended during the last attempt, when its AfterFunc found this
	// reconnect running.
	if rm.ctx.Err() != nil {
		go rm.reconnectWithBackoff()
		return
	}
	rm.joinMu.Lock()
	rm.sendHeldRequest()
	rm.joinMu.Unlock()

	// Restore the suspended subscriptions. The batch above restored any it found Joining.
	rm.subscriptions.Range(func(key SubscriptionKey, sub *Subscription) bool {
		sub.moveState(SubscriptionStateSuspended, SubscriptionStateActive)
		return true
	})
}

// Global registry for RelayManagers (one per relay address)
var (
	relayManagerRegistry = xsync.NewMapOf[string, *RelayManager]()
	registryMu           sync.Mutex
)

// GetOrCreateRelayManager returns the RelayManager registered for the relay
// address, or opens and registers one. A registered one that is reconnecting makes
// its next attempt at once and is waited for, as long as one handshake may take. It
// is returned if it is Active again, and else, or if CloseRelayManager removes it
// meanwhile, the result is an error. It is replaced only once it is Closed or in
// Error.
func GetOrCreateRelayManager(relayAddr net.UDPAddr, config *RelayManagerConfig) (*RelayManager, error) {
	key := relayAddr.String()
	cfg := DefaultRelayManagerConfig(relayAddr)
	if config != nil {
		cfg = *config
	}

	var awaited *RelayManager
	// Not under registryMu, which every other relay's caller needs.
	for deadline := time.Now().Add(handshakeBudget(cfg.TransportConfig)); ; time.Sleep(10 * time.Millisecond) {
		rm, ok := relayManagerRegistry.Load(key)
		if !ok {
			break
		}
		state := rm.State()
		if state == RelayStateActive {
			haveL, haveA := silenceTimes(rm.config.SilenceLimit, rm.config.SilenceAnswer)
			wantL, wantA := silenceTimes(cfg.SilenceLimit, cfg.SilenceAnswer)
			if haveL != wantL || haveA != wantA {
				slog.Warn("amt: this relay's tunnel keeps the silence times of its first connection", "relay", key,
					"limit", rm.config.SilenceLimit, "answer", rm.config.SilenceAnswer)
			}
			return rm, nil
		}
		if state == RelayStateClosed || state == RelayStateError {
			break
		}
		if rm != awaited { // once per caller, or failing attempts would follow each other without a pause
			awaited = rm
			select {
			case rm.wake <- struct{}{}:
			default:
			}
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("relay %s is reconnecting: %s", key, state)
		}
	}

	// Slow path: create new
	registryMu.Lock()
	defer registryMu.Unlock()

	// Double-check after acquiring lock
	if rm, ok := relayManagerRegistry.Load(key); ok {
		switch state := rm.State(); state {
		case RelayStateActive: // registered since the check above
			return rm, nil
		case RelayStateClosed, RelayStateError:
			relayManagerRegistry.Delete(key)
		default: // registered since, and already without its relay
			return nil, fmt.Errorf("relay %s is reconnecting: %s", key, state)
		}
	} else if awaited != nil {
		return nil, fmt.Errorf("relay %s was closed while reconnecting", key)
	}

	// Create new manager
	rm := NewRelayManager(cfg)
	if err := rm.Open(context.Background()); err != nil {
		return nil, err
	}

	relayManagerRegistry.Store(key, rm)
	return rm, nil
}

// WaitRelayLeaves runs WaitLeaves on every registered RelayManager.
func WaitRelayLeaves(ctx context.Context) error {
	var err error
	relayManagerRegistry.Range(func(_ string, rm *RelayManager) bool {
		err = rm.WaitLeaves(ctx)
		return err == nil
	})
	return err
}

// CloseRelayManager closes and removes a RelayManager from the registry. Close says
// how long that can take.
func CloseRelayManager(relayAddr net.UDPAddr) error {
	key := relayAddr.String()
	rm, ok := relayManagerRegistry.LoadAndDelete(key)
	if !ok {
		return nil
	}
	return rm.Close()
}

// createRequest builds a Request, with the E flag when the config asks for it, unless
// the tunnel is about to end. It holds joinMu, so that a leave is either sent ahead of
// the Request or finds requestOut set, and drops a held Request, whose nonce is no
// longer the last.
func (rm *RelayManager) createRequest() ([]byte, error) {
	rm.joinMu.Lock()
	defer rm.joinMu.Unlock()
	if rm.givingUp() {
		return nil, errTunnelClosed
	}
	req, err := rm.protocol.CreateRequestMessage(false)
	if err != nil {
		return nil, err // nothing to send, so requestOut stays as it is
	}
	if rm.config.RequestECN {
		req = requestECN(req)
	}
	rm.heldRequest = nil
	_, rm.requestOut = rm.protocol.(RebindTeardownReporter)
	rm.request, rm.resent, rm.resendWait = req, false, handshakeRetransmit
	rm.resendAt = time.Now().Add(rm.resendWait)
	return req, nil
}

// resendRequest writes an unanswered Request again, the same bytes, once its random
// back-off (see handshakeRetransmit) is over. With a nonce per Request, a relay that
// takes only the last one refuses joins until the Query for it arrives. It returns
// when to look again: within handshakeRetransmit, as a newer Request may be due then.
func (rm *RelayManager) resendRequest() time.Duration {
	rm.joinMu.Lock()
	defer rm.joinMu.Unlock()
	// A held Request has not been sent yet.
	if !rm.requestOut || !rm.tunnelUp || rm.heldRequest != nil {
		return handshakeRetransmit
	}
	if wait := time.Until(rm.resendAt); wait > 0 {
		return min(wait, handshakeRetransmit)
	}
	_ = rm.transport.Send(rm.request)
	rm.resent = true
	rm.resendWait *= 2
	rm.resendAt = time.Now().Add(handshakeRetransmit + rand.N(rm.resendWait-handshakeRetransmit+1))
	return handshakeRetransmit
}

// outerECNOf returns the outer ECN of the transport's last datagram, when the
// transport can report it.
func outerECNOf(t Transport) (ECN, bool) {
	if o, ok := t.(interface{ OuterECN() (ECN, bool) }); ok {
		return o.OuterECN()
	}
	return 0, false
}
