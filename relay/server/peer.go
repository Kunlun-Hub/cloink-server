package server

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/relay/metrics"
	"github.com/netbirdio/netbird/relay/server/listener"
	"github.com/netbirdio/netbird/relay/server/store"
	"github.com/netbirdio/netbird/shared/relay/healthcheck"
	"github.com/netbirdio/netbird/shared/relay/messages"
)

const (
	bufferSize = messages.MaxMessageSize

	// defaultSendQueueSize bounds the per-peer async transport send queue when
	// no explicit size is configured. It absorbs bursts toward a slow peer
	// without stalling the sender's read loop.
	defaultSendQueueSize = 1024
	sendQueueSize        = defaultSendQueueSize

	// activitySampleInterval caps how often a peer reports activity metrics.
	activitySampleInterval = time.Second

	errCloseConn = "failed to close connection to peer: %s"
)

var msgBufPool = sync.Pool{
	New: func() any {
		buf := make([]byte, bufferSize)
		return &buf
	},
}

// Peer represents a peer connection
type Peer struct {
	metrics *metrics.Metrics
	log     *log.Entry
	id      messages.PeerID
	version messages.ProtocolVersion
	enc     messages.Encoder
	// authenticated is set before the peer is stored and never changes after.
	authenticated bool
	conn          listener.Conn
	connMu        sync.RWMutex
	store         *store.Store
	notifier      *store.PeerNotifier

	ctx       context.Context
	ctxCancel context.CancelFunc

	// sendQueue carries pooled outbound transport buffers to the writer goroutine.
	// Only MsgTypeTransport packets go through the queue; control messages use
	// the synchronous Write path because they are low-frequency and must not
	// be dropped. When full, the oldest queued message is dropped to make room.
	sendQueue chan *[]byte
	writerWg  sync.WaitGroup

	// droppedPackets counts transport messages discarded because sendQueue was full.
	droppedPackets atomic.Uint64

	// lastActivityUnixNano throttles PeerActivity reports to activitySampleInterval per peer.
	lastActivityUnixNano atomic.Int64

	peersListener *store.Listener

	// between the online peer collection step and the notification sending should not be sent offline notifications from another thread
	notificationMutex sync.Mutex
}

// NewPeer creates a new Peer instance and prepares custom logging.
// Optional sendQueueSize overrides defaultSendQueueSize when positive.
func NewPeer(metrics *metrics.Metrics, id messages.PeerID, version messages.ProtocolVersion, conn listener.Conn, store *store.Store, notifier *store.PeerNotifier, sendQueueSize ...int) *Peer {
	qSize := defaultSendQueueSize
	if len(sendQueueSize) > 0 && sendQueueSize[0] > 0 {
		qSize = sendQueueSize[0]
	}
	ctx, cancel := context.WithCancel(context.Background())
	p := &Peer{
		metrics:   metrics,
		log:       log.WithField("peer_id", id.String()),
		id:        id,
		version:   version,
		enc:       messages.NewEncoder(version, conn.MaxMessageSize()),
		conn:      conn,
		store:     store,
		notifier:  notifier,
		ctx:       ctx,
		ctxCancel: cancel,
		sendQueue: make(chan *[]byte, qSize),
	}

	return p
}

// Work reads data from the connection
// It manages the protocol (healthcheck, transport, close). Read the message and determine the message type and handle
// the message accordingly.
func (p *Peer) Work() {
	p.peersListener = p.notifier.NewListener(p.sendPeersOnline, p.sendPeersWentOffline)

	// Drain outbound transport messages without blocking this read loop.
	p.writerWg.Add(1)
	go p.writeLoop()

	defer func() {
		p.ctxCancel()
		p.notifier.RemoveListener(p.peersListener)

		if err := p.conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			p.log.Errorf(errCloseConn, err)
		}
		// The close above unblocks the writer's in-flight write; wait for it
		// to exit and return any queued buffers to the pool.
		p.writerWg.Wait()
	}()

	ctx := p.ctx

	hc := healthcheck.NewSender(p.log)
	go hc.StartHealthCheck(ctx)
	go p.handleHealthcheckEvents(ctx, hc)

	bufPtr := msgBufPool.Get().(*[]byte)
	defer func() {
		msgBufPool.Put(bufPtr)
	}()

	for {
		buf := (*bufPtr)[:bufferSize]
		n, err := p.conn.Read(ctx, buf)
		if err != nil {
			if !errors.Is(err, net.ErrClosed) {
				p.log.Errorf("failed to read message: %s", err)
			}
			return
		}

		if n == 0 {
			p.log.Errorf("received empty message")
			return
		}

		msg := buf[:n]

		if err := messages.ValidateConnectionVersion(msg, p.version); err != nil {
			p.log.Tracef("drop message: %s", err)
			continue
		}

		msgType, err := messages.DetermineClientMessageType(msg)
		if err != nil {
			p.log.Tracef("drop message: %s", err)
			continue
		}

		if p.handleMsgType(ctx, msgType, hc, msg, bufPtr) {
			bufPtr = msgBufPool.Get().(*[]byte)
		}
	}
}

func (p *Peer) ID() messages.PeerID {
	return p.id
}

// Authenticated reports whether the peer presented a valid token bound to its keys with a proof.
func (p *Peer) Authenticated() bool {
	return p.authenticated
}

// Version returns the protocol version selected for this connection
func (p *Peer) Version() messages.ProtocolVersion {
	return p.version
}

func (p *Peer) handleMsgType(ctx context.Context, msgType messages.MsgType, hc *healthcheck.Sender, msg []byte, bufPtr *[]byte) bool {
	switch msgType {
	case messages.MsgTypeHealthCheck:
		hc.OnHCResponse()
	case messages.MsgTypeTransport:
		p.metrics.AddBytesRecv(int64(len(msg)))
		p.recordActivity()
		return p.handleTransportMsg(msg, bufPtr)
	case messages.MsgTypeClose:
		p.log.Infof("peer exited gracefully")
		if err := p.conn.Close(); err != nil {
			log.Errorf(errCloseConn, err)
		}
	case messages.MsgTypeSubscribePeerState:
		p.handleSubscribePeerState(msg)
	case messages.MsgTypeUnsubscribePeerState:
		p.handleUnsubscribePeerState(msg)
	default:
		p.log.Tracef("drop %s message: not allowed after authentication", msgType)
	}
	return false
}

// Write writes data to the connection
func (p *Peer) Write(ctx context.Context, b []byte) (int, error) {
	p.connMu.RLock()
	defer p.connMu.RUnlock()
	return p.conn.Write(ctx, b)
}

// EnqueueTransport queues a copy of msg for asynchronous delivery by the peer's
// writer goroutine. It never blocks: when the queue is full the oldest queued
// message is dropped and counted instead of stalling the sender's read loop.
func (p *Peer) EnqueueTransport(msg []byte) {
	bufPtr := msgBufPool.Get().(*[]byte)
	buf := (*bufPtr)[:cap(*bufPtr)]
	if len(msg) > cap(buf) {
		buf = make([]byte, len(msg))
	} else {
		buf = buf[:len(msg)]
	}
	copy(buf, msg)
	*bufPtr = buf
	p.enqueueTransport(bufPtr)
}

// writeLoop drains sendQueue with synchronous writes until the peer is closed.
func (p *Peer) writeLoop() {
	defer p.writerWg.Done()
	p.sendLoop(p.ctx)
}

// recordActivity reports peer activity at most once per activitySampleInterval.
// Low-rate peers are unaffected: a packet arriving after a quiet interval is always reported.
func (p *Peer) recordActivity() {
	now := time.Now().UnixNano()
	last := p.lastActivityUnixNano.Load()
	if now-last < int64(activitySampleInterval) {
		return
	}
	if p.lastActivityUnixNano.CompareAndSwap(last, now) {
		p.metrics.PeerActivity(p.String())
	}
}

// DroppedPackets returns the number of transport messages dropped because the send queue was full.
func (p *Peer) DroppedPackets() uint64 {
	return p.droppedPackets.Load()
}

// SendQueueLen returns the current number of queued outbound transport messages.
func (p *Peer) SendQueueLen() int {
	return len(p.sendQueue)
}

// SendQueueCap returns the capacity of the outbound transport send queue.
func (p *Peer) SendQueueCap() int {
	return cap(p.sendQueue)
}

// CloseGracefully closes the connection with the peer gracefully. Send a close message to the client and close the
// connection.
func (p *Peer) CloseGracefully(ctx context.Context) {
	p.connMu.Lock()
	defer p.connMu.Unlock()
	err := p.writeWithTimeout(ctx, p.enc.CloseMsg())
	if err != nil {
		p.log.Errorf("failed to send close message to peer: %s", p.String())
	}

	p.ctxCancel()
	if err := p.conn.Close(); err != nil {
		p.log.Errorf(errCloseConn, err)
	}
}

func (p *Peer) Close() {
	p.ctxCancel()
	if err := p.conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		p.log.Errorf(errCloseConn, err)
	}
}

// String returns the peer ID
func (p *Peer) String() string {
	return p.id.String()
}

func (p *Peer) writeWithTimeout(ctx context.Context, buf []byte) error {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	_, err := p.conn.Write(ctx, buf)
	return err
}

func (p *Peer) handleHealthcheckEvents(ctx context.Context, hc *healthcheck.Sender) {
	healthCheck := hc.HealthCheck
	for {
		select {
		case _, ok := <-healthCheck:
			if !ok {
				healthCheck = nil
				continue
			}
			if _, err := p.Write(ctx, p.enc.Healthcheck()); err != nil {
				p.log.Errorf("failed to send healthcheck message: %s", err)
				p.Close()
				return
			}
		case _, ok := <-hc.Timeout:
			if !ok {
				return
			}
			p.log.Errorf("peer healthcheck timeout")
			err := p.conn.Close()
			if err != nil {
				p.log.Errorf("failed to close connection to peer: %s", err)
			}
			p.log.Info("peer connection closed due healthcheck timeout")
			return
		case <-ctx.Done():
			return
		}
	}
}

func (p *Peer) handleTransportMsg(msg []byte, bufPtr *[]byte) bool {
	peerID, err := messages.UnmarshalTransportID(msg)
	if err != nil {
		p.log.Errorf("failed to unmarshal transport message: %s", err)
		return false
	}

	item, ok := p.store.PeerForRouting(*peerID)
	if !ok {
		p.log.Debugf("peer not found: %s", peerID)
		return false
	}
	dp := item.(*Peer)

	err = messages.UpdateTransportMsg(msg, dp.version, p.id)
	if err != nil {
		p.log.Errorf("failed to update transport message: %s", err)
		return false
	}

	*bufPtr = msg
	dp.enqueueTransport(bufPtr)
	return true
}

func (p *Peer) handleSubscribePeerState(msg []byte) {
	peerIDs, err := messages.UnmarshalSubPeerStateMsg(msg)
	if err != nil {
		p.log.Errorf("failed to unmarshal open connection message: %s", err)
		return
	}

	p.log.Debugf("received subscription message for %d peers", len(peerIDs))

	// collect online peers to response back to the caller
	p.notificationMutex.Lock()
	defer p.notificationMutex.Unlock()

	onlinePeers := p.store.GetOnlinePeersAndRegisterInterest(peerIDs, p.peersListener)
	if len(onlinePeers) == 0 {
		return
	}

	p.log.Debugf("response with %d online peers", len(onlinePeers))
	p.sendPeersOnline(onlinePeers)
}

func (p *Peer) handleUnsubscribePeerState(msg []byte) {
	peerIDs, err := messages.UnmarshalUnsubPeerStateMsg(msg)
	if err != nil {
		p.log.Errorf("failed to unmarshal open connection message: %s", err)
		return
	}

	p.peersListener.RemoveInterestedPeer(peerIDs)
}

func (p *Peer) sendPeersOnline(peers []messages.PeerID) {
	msgs, err := p.enc.PeersOnline(peers)
	if err != nil {
		p.log.Errorf("failed to marshal peers online message: %s", err)
		return
	}

	for n, msg := range msgs {
		if _, err := p.Write(p.ctx, msg); err != nil {
			p.log.Errorf("failed to write %d. peers online message: %s", n, err)
		}
	}
}

func (p *Peer) sendPeersWentOffline(peers []messages.PeerID) {
	p.notificationMutex.Lock()
	defer p.notificationMutex.Unlock()

	msgs, err := p.enc.PeersWentOffline(peers)
	if err != nil {
		p.log.Errorf("failed to marshal peers went offline message: %s", err)
		return
	}

	for n, msg := range msgs {
		if _, err := p.Write(p.ctx, msg); err != nil {
			p.log.Errorf("failed to write %d. peers went offline message: %s", n, err)
		}
	}
}

func (p *Peer) enqueueTransport(bufPtr *[]byte) {
	for {
		select {
		case p.sendQueue <- bufPtr:
			return
		default:
		}
		p.dropOldestQueued()
	}
}

func (p *Peer) dropOldestQueued() {
	select {
	case oldest := <-p.sendQueue:
		msgBufPool.Put(oldest)
		p.droppedPackets.Add(1)
		p.metrics.RecordDroppedTransportPacket()
		p.log.Tracef("drop the oldest queued transport message: send queue is full")
	default:
	}
}

func (p *Peer) sendLoop(ctx context.Context) {
	defer p.drainSendQueue()

	for {
		select {
		case bufPtr := <-p.sendQueue:
			n, err := p.Write(ctx, *bufPtr)
			msgBufPool.Put(bufPtr)
			if errors.Is(err, net.ErrClosed) {
				return
			}
			if err != nil {
				p.log.Error("failed to write transport message")
				p.log.Debugf("transport message write error: %s", err)
				continue
			}
			p.metrics.AddBytesSent(int64(n))
		case <-ctx.Done():
			return
		}
	}
}

func (p *Peer) drainSendQueue() {
	for {
		select {
		case bufPtr := <-p.sendQueue:
			msgBufPool.Put(bufPtr)
		default:
			return
		}
	}
}
