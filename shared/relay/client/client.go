package client

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"runtime"
	"strings"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/client/netevents/sweep"
	"github.com/netbirdio/netbird/shared/peerauth"
	auth "github.com/netbirdio/netbird/shared/relay/auth/hmac"
	"github.com/netbirdio/netbird/shared/relay/client/dialer"
	"github.com/netbirdio/netbird/shared/relay/messages"
)

const (
	bufferSize            = 8820
	serverResponseTimeout = 8 * time.Second
	connChannelSize       = 100
)

var (
	// relayLivenessProbeInterval is how often the client actively probes its
	// connected relay session to detect silent QUIC/WebSocket blackholes.
	relayLivenessProbeInterval = 2 * time.Second
	// relayLivenessProbeTimeout bounds each WebSocket Ping/Pong check.
	relayLivenessProbeTimeout = 2 * time.Second
	// relayLivenessFailureThreshold is the number of consecutive missed
	// liveness probes before the relay connection is declared dead and closed.
	relayLivenessFailureThreshold = 3
)

var (
	ErrConnAlreadyExists = fmt.Errorf("connection already exists")
	// ErrServerDisconnected is the cancellation cause of a relayed Conn when the
	// client lost the connection to the relay server.
	ErrServerDisconnected = fmt.Errorf("relay server disconnected")
	// ErrPeerDisconnected is the cancellation cause of a relayed Conn when the
	// remote peer went offline.
	ErrPeerDisconnected = fmt.Errorf("remote peer disconnected")
)

type internalStopFlag struct {
	sync.Mutex
	stop bool
}

func newInternalStopFlag() *internalStopFlag {
	return &internalStopFlag{}
}

func (isf *internalStopFlag) set() {
	isf.Lock()
	defer isf.Unlock()
	isf.stop = true
}

func (isf *internalStopFlag) isSet() bool {
	isf.Lock()
	defer isf.Unlock()
	return isf.stop
}

// Msg carry the payload from the server to the client. With this struct, the net.Conn can free the buffer.
type Msg struct {
	Payload []byte

	bufPool *sync.Pool
	bufPtr  *[]byte
}

func (m *Msg) Free() {
	m.bufPool.Put(m.bufPtr)
}

// connContainer is a container for the connection to the peer. It is responsible for managing the messages from the
// server and forwarding them to the upper layer content reader.
type connContainer struct {
	log         *log.Entry
	conn        *Conn
	messages    chan Msg
	msgChanLock sync.Mutex
	closed      bool // flag to check if channel is closed
	ctx         context.Context
	cancel      context.CancelCauseFunc
}

func newConnContainer(log *log.Entry, s *session, peerID messages.PeerID, instanceURL *RelayAddr) *connContainer {
	ctx, cancel := context.WithCancelCause(context.Background())
	msgChan := make(chan Msg, connChannelSize)
	cn := &Conn{
		dstID:        peerID,
		messageChan:  msgChan,
		reregistered: make(chan struct{}, 1),
		instanceURL:  instanceURL,
		ctx:          ctx,
	}
	cc := &connContainer{
		log:      log,
		conn:     cn,
		messages: msgChan,
		ctx:      ctx,
		cancel:   cancel,
	}

	// bind conn to the session
	cn.writeFn = func(dstID messages.PeerID, payload []byte) (int, error) {
		return s.writeTo(cc, dstID, payload)
	}
	cn.closeFn = func(dstID messages.PeerID) error {
		return s.closeConn(cc, dstID)
	}
	cn.localAddrFn = func() net.Addr {
		return s.conn.LocalAddr()
	}
	return cc
}

func (cc *connContainer) writeMsg(msg Msg) {
	cc.msgChanLock.Lock()
	defer cc.msgChanLock.Unlock()

	if cc.closed {
		msg.Free()
		return
	}

	select {
	case cc.messages <- msg:
	case <-cc.ctx.Done():
		msg.Free()
	default:
		msg.Free()
	}
}

func (cc *connContainer) notifyPeerReregistered() {
	select {
	case cc.conn.reregistered <- struct{}{}:
	default:
	}
}

func (cc *connContainer) close(cause error) {
	cc.cancel(cause)

	cc.msgChanLock.Lock()
	defer cc.msgChanLock.Unlock()

	if cc.closed {
		return
	}

	cc.closed = true
	close(cc.messages)

	for msg := range cc.messages {
		msg.Free()
	}
}

// transportConn is implemented by relay connections that know their transport.
type transportConn interface {
	Protocol() string
}

// wsPingConn is implemented by WebSocket relay connections that support
// control-frame Ping/Pong liveness checks.
type wsPingConn interface {
	Ping(ctx context.Context) error
}

// quicStatsConn is implemented by QUIC relay connections that report cumulative
// incoming UDP packet counts from the QUIC transport layer.
type quicStatsConn interface {
	PacketsReceived() uint64
}

// rttConn is implemented by transports that expose a live network RTT sample.
type rttConn interface {
	RTT() time.Duration
}

// rttPingConn is implemented by transports that measure one application-level
// round trip. WebSocket implements it via Ping/Pong.
type rttPingConn interface {
	PingRTT(ctx context.Context) (time.Duration, error)
}

type sizedConn interface {
	MaxMessageSize() int
}
// NetEvents is the OS network event view the relay consumes: availability
// gating for the reconnect guard and dial registration for the network change
// sweep.
type NetEvents interface {
	NetworkWatcher
	StartDial(ctx context.Context) *sweep.Dial
}

// Client is a client for the relay server. It is responsible for establishing a connection to the relay server and
// managing connections to other peers. All exported functions are safe to call concurrently. After close the connection,
// the client can be reused by calling Connect again. When the client is closed, all connections are closed too.
// While the Connect is in progress, the OpenConn function will block until the connection is established with relay server.
type Client struct {
	log            *log.Entry
	connectionURL  string
	serverIP       netip.Addr
	authTokenStore *auth.TokenStore
	hashedID       messages.PeerID
	// authKey signs the proof presented with the auth token. Shared via the manager.
	authKey ed25519.PrivateKey

	bufPool *sync.Pool

	session   *session
	mu        sync.Mutex // protect session
	connectMu sync.Mutex

	mtu uint16

	// transportFallback, when set, records datagram-too-large failures so a
	// datagram-sized transport is avoided on subsequent connects. Shared via
	// the manager.
	transportFallback *transportFallback

	// netEvents registers the relay dial for the network change sweep; the
	// read loop reports the disconnect and the guard reconnects. Shared via
	// the manager.
	netEvents NetEvents
	// transport is the negotiated relay transport of the
	// current connection, guarded by mu.
	transport string

	// liveQuality records liveness round trips and losses on the established
	// session, so failover decisions can distinguish a healthy probe from a
	// data plane that is already degraded.
	liveQuality relayLiveQualityTracker
}

// Transport returns the negotiated relay transport of the current connection,
// or an empty string when not connected.
func (c *Client) Transport() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.transport
}

// SetTransportFallback wires the shared datagram-transport fallback tracker.
func (c *Client) SetTransportFallback(tf *transportFallback) {
	c.transportFallback = tf
}

// NewClient creates a new client for the relay server. The client is not connected to the server until the Connect
// is called.
func NewClient(serverURL string, authTokenStore *auth.TokenStore, peerID string, mtu uint16) *Client {
	return NewClientWithServerIP(serverURL, netip.Addr{}, authTokenStore, peerID, mtu)
}

// NewClientWithServerIP creates a new client for the relay server with a known server IP. serverIP, when valid, is
// dialed directly first; the FQDN is only attempted if the IP-based dial fails. TLS verification still uses the
// FQDN from serverURL via SNI.
func NewClientWithServerIP(serverURL string, serverIP netip.Addr, authTokenStore *auth.TokenStore, peerID string, mtu uint16) *Client {
	hashedID := messages.HashID(peerID)
	relayLog := log.WithFields(log.Fields{"relay": serverURL})

	c := &Client{
		log:            relayLog,
		connectionURL:  serverURL,
		serverIP:       serverIP,
		authTokenStore: authTokenStore,
		hashedID:       hashedID,
		mtu:            mtu,
		bufPool: &sync.Pool{
			New: func() any {
				buf := make([]byte, bufferSize)
				return &buf
			},
		},
	}

	c.log.Infof("create new relay connection: local peerID: %s, local peer hashedID: %s", peerID, hashedID)
	return c
}

// Connect establishes a connection to the relay server. It blocks until the connection is established or an error occurs.
func (c *Client) Connect(ctx context.Context) error {
	_, err := c.ConnectSession(ctx)
	return err
}

// ProbeTransport measures the transport round trip to the relay server without
// establishing a relay session. It is the cheap counterpart to Connect for
// latency probing: no peer ID is registered server-side, no relay handshake
// messages are exchanged, and no read loop starts. QUIC returns a live packet
// RTT sample and WebSocket performs one Ping/Pong; the handshake duration is
// only used when the transport exposes neither.
func (c *Client) ProbeTransport(ctx context.Context) (time.Duration, error) {
	mode := transportModeFromEnv()
	dialers := c.getDialers(mode)

	rd := dialer.NewRaceDial(c.log, dialer.DefaultConnectionTimeout, c.connectionURL, dialers...)
	if mode.sequential() {
		rd.WithSequential()
	}
	start := time.Now()
	conn, err := rd.Dial(ctx)
	handshakeDuration := time.Since(start)
	if err != nil {
		return 0, err
	}

	rtt, rttErr := measureTransportRTT(ctx, conn, handshakeDuration)
	if cerr := conn.Close(); cerr != nil {
		c.log.Debugf("probe transport close: %v", cerr)
	}
	if rttErr != nil {
		return 0, rttErr
	}
	return rtt, nil
}

func measureTransportRTT(ctx context.Context, conn net.Conn, fallback time.Duration) (time.Duration, error) {
	if measured, ok := conn.(rttConn); ok {
		if rtt := measured.RTT(); rtt > 0 {
			return rtt, nil
		}
	}
	if runtime.GOOS == "js" {
		// The coder/websocket Ping implementation is a no-op in WASM.
		return fallback, nil
	}
	if pinger, ok := conn.(rttPingConn); ok {
		return pinger.PingRTT(ctx)
	}
	return fallback, nil
}

// OpenConn create a new Conn for the destination peer ID. In case if the connection is in progress
// to the relay server, the function will block until the connection is established or timed out. Otherwise,
// it will return immediately.
// It block until the server confirm the peer is online.
// todo: what should happen if call with the same peerID with multiple times?
func (c *Client) OpenConn(ctx context.Context, dstPeerID string) (*Conn, error) {
	c.connectMu.Lock()
	s := c.CurrentSession()
	c.connectMu.Unlock()
	if s == nil {
		return nil, fmt.Errorf("relay connection is not established")
	}
	return s.OpenConn(ctx, messages.HashID(dstPeerID))
}

// ServerInstanceURL returns the address of the relay server. It could change after the close and reopen the connection.
func (c *Client) ServerInstanceURL() (string, error) {
	s := c.CurrentSession()
	if s == nil {
		return "", fmt.Errorf("relay connection is not established")
	}
	return s.instanceURL.String(), nil
}

// HasConns returns true if there are connections.
func (c *Client) HasConns() bool {
	s := c.CurrentSession()
	return s != nil && s.HasConns()
}

func (c *Client) Ready() bool {
	return c.CurrentSession() != nil
}

// Close closes the connection to the relay server and all connections to other peers,
// and waits until the session has ended. It returns nil right away when the client has
// no current session. A session is detached as the first step of its teardown, so
// Close does not wait for a teardown that was started elsewhere and is still running.
func (c *Client) Close() error {
	c.connectMu.Lock()
	s := c.CurrentSession()
	c.connectMu.Unlock()
	if s == nil {
		return nil
	}

	err := s.Close(true)
	s.Wait(context.Background())
	return err
}

func (c *Client) ConnectSession(ctx context.Context) (*session, error) {
	return c.connectSessionWithContexts(ctx, ctx)
}

func (c *Client) connectSessionWithContexts(connectCtx, lifecycleCtx context.Context) (*session, error) {
	c.log.Infof("connecting to relay server")
	c.connectMu.Lock()
	defer c.connectMu.Unlock()

	if s := c.CurrentSession(); s != nil {
		return s, nil
	}

	s, err := c.connect(connectCtx)
	if err != nil {
		return nil, err
	}

	c.liveQuality.reset()
	livenessCtx, cancelLiveness := context.WithCancel(lifecycleCtx)
	s.cancelLiveness = cancelLiveness
	s.livenessDone = make(chan struct{})

	c.mu.Lock()
	c.session = s
	c.transport = s.transport
	c.mu.Unlock()

	s.log.Infof("relay connection established, server IP: %s", connectedIP(s.conn))

	go s.ListenForStopEvents(lifecycleCtx)
	go func() {
		defer close(s.livenessDone)
		c.probeConnectionLiveness(livenessCtx, s.conn, s.wsPinger, s.quicStats, s.internallyStopped)
	}()
	go s.ReadLoop()

	return s, nil
}

func (c *Client) DetachSession(s *session) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.session == s {
		c.session = nil
		c.transport = ""
	}
}

func (c *Client) CurrentSession() *session {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.session
}

func (c *Client) connect(ctx context.Context) (*session, error) {
	// A sweep cancels this context, so a dial started on the old network
	// aborts instead of waiting out its handshake timeout.
	var dial *sweep.Dial
	if c.netEvents != nil {
		dial = c.netEvents.StartDial(ctx)
	} else {
		dial = (*sweep.Sweeper)(nil).StartDial(ctx)
	}
	defer dial.Release()
	ctx = dial.Ctx()

	mode := transportModeFromEnv()
	dialers := c.getDialers(mode)

	var conn net.Conn
	if c.serverIP.IsValid() {
		var err error
		conn, err = c.dialRaceDirect(ctx, mode, dialers)
		if err != nil {
			c.log.Infof("dial via server IP %s failed, falling back to FQDN: %v", c.serverIP, err)
			conn = nil
		}
	}

	if conn == nil {
		rd := dialer.NewRaceDial(c.log, dialer.DefaultConnectionTimeout, c.connectionURL, dialers...)
		if mode.sequential() {
			rd.WithSequential()
		}
		var err error
		conn, err = rd.Dial(ctx)
		if err != nil {
			return nil, fmt.Errorf("dial via FQDN: %w", err)
		}
	}
	// Read the transport off the concrete connection: the sweeper's wrapper
	// embeds net.Conn only, so it does not promote Protocol().
	var transport string
	if tc, ok := conn.(transportConn); ok {
		transport = tc.Protocol()
	}
	wsPinger, _ := conn.(wsPingConn)
	quicStats, _ := conn.(quicStatsConn)
	maxMsgSize := maxMessageSize(conn)

	conn, err := dial.WrapConn(conn)
	if err != nil {
		return nil, fmt.Errorf("register connection: %w", err)
	}

	instanceURL, version, err := c.handShake(ctx, conn)
	if err != nil {
		cErr := conn.Close()
		if cErr != nil {
			c.log.Errorf("failed to close connection: %s", cErr)
		}
		return nil, err
	}

	return newSession(c, conn, instanceURL, transport, messages.NewEncoder(version, maxMsgSize), wsPinger, quicStats), nil
}

// dialRaceDirect dials c.serverIP, preserving the original FQDN as the TLS ServerName for SNI.
func (c *Client) dialRaceDirect(ctx context.Context, mode TransportMode, dialers []dialer.DialeFn) (net.Conn, error) {
	directURL, serverName, err := substituteHost(c.connectionURL, c.serverIP)
	if err != nil {
		return nil, fmt.Errorf("substitute host: %w", err)
	}

	c.log.Debugf("dialing via server IP %s (SNI=%s)", c.serverIP, serverName)

	rd := dialer.NewRaceDial(c.log, dialer.DefaultConnectionTimeout, directURL, dialers...).
		WithServerName(serverName)
	if mode.sequential() {
		rd.WithSequential()
	}
	return rd.Dial(ctx)
}

// substituteHost replaces the host portion of a rel/rels URL with ip,
// preserving the scheme and port. Returns the rewritten URL and the
// original host to use as the TLS ServerName, or empty if the original
// host is itself an IP literal (SNI requires a DNS name).
func substituteHost(serverURL string, ip netip.Addr) (string, string, error) {
	u, err := url.Parse(serverURL)
	if err != nil {
		return "", "", fmt.Errorf("parse %q: %w", serverURL, err)
	}
	if u.Scheme == "" || u.Host == "" {
		return "", "", fmt.Errorf("invalid relay URL %q", serverURL)
	}
	if !ip.IsValid() {
		return "", "", errors.New("invalid server IP")
	}
	origHost := u.Hostname()
	if _, err := netip.ParseAddr(origHost); err == nil {
		origHost = ""
	}
	ip = ip.Unmap()
	newHost := ip.String()
	if ip.Is6() {
		newHost = "[" + newHost + "]"
	}
	if port := u.Port(); port != "" {
		u.Host = newHost + ":" + port
	} else {
		u.Host = newHost
	}
	return u.String(), origHost, nil
}

func (c *Client) handShake(ctx context.Context, conn net.Conn) (*RelayAddr, messages.ProtocolVersion, error) {
	msg, advertised, err := c.authMsg()
	if err != nil {
		c.log.Errorf("failed to marshal auth message: %s", err)
		return nil, 0, err
	}

	_, err = conn.Write(msg)
	if err != nil {
		c.log.Errorf("failed to send auth message: %s", err)
		return nil, 0, err
	}
	buf := make([]byte, messages.MaxHandshakeRespSize)
	n, err := c.readWithTimeout(ctx, conn, buf)
	if err != nil {
		c.log.Errorf("failed to read auth response, bound token presented: %t: %s", advertised == messages.ProtocolV2, err)
		return nil, 0, err
	}

	version, err := messages.ValidateSelectedVersion(buf[:n], advertised)
	if err != nil {
		return nil, 0, fmt.Errorf("validate version: %w", err)
	}

	msgType, err := messages.DetermineServerMessageType(buf[:n])
	if err != nil {
		c.log.Errorf("failed to determine message type: %s", err)
		return nil, 0, err
	}

	if msgType != messages.MsgTypeAuthResponse {
		c.log.Errorf("unexpected message type: %s", msgType)
		return nil, 0, fmt.Errorf("unexpected message type")
	}

	addr, err := messages.UnmarshalAuthResponse(buf[:n])
	if err != nil {
		return nil, 0, err
	}

	return &RelayAddr{addr: addr}, version, nil
}

// authMsg builds the auth envelope with a proof when the store holds the auth token, otherwise
// the legacy auth message, and returns the version it advertises.
func (c *Client) authMsg() ([]byte, messages.ProtocolVersion, error) {
	token, isAuthToken := c.authTokenStore.Credentials()
	if !isAuthToken {
		msg, err := messages.MarshalAuthMsg(c.hashedID, token)
		return msg, messages.CurrentProtocolVersion, err
	}
	if c.authKey == nil {
		return nil, 0, errors.New("auth token without auth key")
	}

	u, err := url.Parse(c.connectionURL)
	if err != nil {
		return nil, 0, fmt.Errorf("parse relay URL: %w", err)
	}
	proof, err := peerauth.SignProof(c.authKey, peerauth.ServiceRelay, token, u.Hostname(), time.Now())
	if err != nil {
		return nil, 0, fmt.Errorf("sign proof: %w", err)
	}
	ext, err := peerauth.MarshalRelayExtension(proof)
	if err != nil {
		return nil, 0, fmt.Errorf("marshal proof: %w", err)
	}
	msg, err := messages.MarshalAuthEnvelope(messages.ProtocolV2, c.hashedID, token, ext)
	return msg, messages.ProtocolV2, err
}

// probeConnectionLiveness actively probes the connected relay session so silent
// QUIC or WebSocket blackholes (e.g., force-killed relay container without TCP
// FIN/RST or dropped UDP path) are detected within a few seconds instead of
// waiting for a long idle timeout.
func (c *Client) probeConnectionLiveness(
	ctx context.Context,
	conn net.Conn,
	wsPinger wsPingConn,
	quicStats quicStatsConn,
	internalStopFlag *internalStopFlag,
) {
	if quicStats == nil && wsPinger == nil {
		return
	}
	interval := relayLivenessProbeInterval
	if interval <= 0 {
		interval = time.Second
	}
	threshold := relayLivenessFailureThreshold
	if threshold <= 0 {
		threshold = 2
	}
	if quicStats != nil {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()

		lastRecv := quicStats.PacketsReceived()
		missed := 0
		measured, hasMeasuredRTT := conn.(rttConn)
		if !hasMeasuredRTT {
			measured, hasMeasuredRTT = quicStats.(rttConn)
		}
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				currRecv := quicStats.PacketsReceived()
				if currRecv > lastRecv {
					lastRecv = currRecv
					missed = 0
					if hasMeasuredRTT {
						c.liveQuality.recordSuccess(measured.RTT())
					} else {
						c.liveQuality.recordSuccess(0)
					}
					continue
				}
				missed++
				c.liveQuality.recordFailure()
				if missed >= threshold {
					c.log.Errorf("relay QUIC liveness probe timed out after %d missed probes", missed)
					internalStopFlag.set()
					if err := conn.Close(); err != nil {
						c.log.Debugf("failed to close QUIC relay connection on liveness timeout: %s", err)
					}
					return
				}
			}
		}
	}

	if wsPinger != nil {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()

		missed := 0
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				timeout := relayLivenessProbeTimeout
				if timeout <= 0 {
					timeout = time.Second
				}
				pingCtx, cancel := context.WithTimeout(ctx, timeout)
				start := time.Now()
				err := wsPinger.Ping(pingCtx)
				rtt := time.Since(start)
				cancel()
				if err == nil {
					missed = 0
					// coder/websocket answers Ping without reading from the
					// socket; the established session's readLoop consumes the
					// Pong. Do not use PingRTT here: its helper reader would
					// violate coder/websocket's single-Reader contract.
					if runtime.GOOS == "js" {
						rtt = 0
					}
					c.liveQuality.recordSuccess(rtt)
					continue
				}
				if ctx.Err() != nil || internalStopFlag.isSet() {
					return
				}
				missed++
				c.liveQuality.recordFailure()
				if missed >= threshold {
					c.log.Errorf("relay WebSocket liveness probe timed out after %d missed probes: %s", missed, err)
					internalStopFlag.set()
					if closeErr := conn.Close(); closeErr != nil {
						c.log.Debugf("failed to close WebSocket relay connection on liveness timeout: %s", closeErr)
					}
					return
				}
			}
		}
	}
}

func (c *Client) serverInstanceAddress() (string, netip.Addr, error) {
	s := c.CurrentSession()
	if s == nil {
		return "", netip.Addr{}, fmt.Errorf("relay connection is not established")
	}
	return s.instanceURL.String(), connectedIP(s.conn), nil
}

func (c *Client) readWithTimeout(ctx context.Context, conn net.Conn, buf []byte) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, serverResponseTimeout)
	defer cancel()

	readDone := make(chan struct{})
	var (
		n   int
		err error
	)

	go func() {
		n, err = conn.Read(buf)
		close(readDone)
	}()

	select {
	case <-ctx.Done():
		return 0, fmt.Errorf("read operation timed out")
	case <-readDone:
		return n, err
	}
}

func connectedIP(conn net.Conn) netip.Addr {
	if conn == nil {
		return netip.Addr{}
	}
	addr := conn.RemoteAddr()
	if addr == nil {
		return netip.Addr{}
	}
	return extractIPLiteral(addr.String())
}

// extractIPLiteral returns the IP from address forms produced by the relay
// dialers (URL or host:port). Zero value if the host is not an IP.
func extractIPLiteral(s string) netip.Addr {
	if u, err := url.Parse(s); err == nil && u.Host != "" {
		s = u.Host
	}
	host, _, err := net.SplitHostPort(s)
	if err != nil {
		host = s
	}
	host = strings.Trim(host, "[]")
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}
	}
	return ip.Unmap()
}

func maxMessageSize(conn net.Conn) int {
	if sc, ok := conn.(sizedConn); ok {
		return sc.MaxMessageSize()
	}
	return messages.MaxMessageSize
}
