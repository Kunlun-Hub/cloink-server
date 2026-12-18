package grpc

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/types/known/timestamppb"

	flowproto "github.com/netbirdio/netbird/flow/proto"
	"github.com/netbirdio/netbird/management/internals/modules/networktraffic"
	"github.com/netbirdio/netbird/management/internals/server/config"
	"github.com/netbirdio/netbird/management/server/account"
	resourceTypes "github.com/netbirdio/netbird/management/server/networks/resources/types"
	"github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/shared/management/status"
)

func TestFlowServerEventsPersistsAndAcknowledges(t *testing.T) {
	t.Setenv("NB_FLOW_TOKEN_SECRET", "flow-test-secret")
	manager, err := networktraffic.NewConfigManager(&config.Config{})
	require.NoError(t, err)

	ctrl := gomock.NewController(t)
	accountManager := account.NewMockManager(ctrl)
	dbStore := store.NewMockStore(ctrl)
	accountManager.EXPECT().GetStore().Return(dbStore).AnyTimes()

	privateKey, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)
	publicKey := privateKey.PublicKey()
	reporter := &peer.Peer{
		ID:        "peer-1",
		AccountID: "account-1",
		Key:       publicKey.String(),
		IP:        netipMustParse("100.64.0.1"),
		Name:      "laptop",
	}
	destinationPeer := &peer.Peer{
		ID:        "peer-2",
		AccountID: "account-1",
		IP:        netipMustParse("100.64.0.2"),
		Name:      "server",
	}
	settings := &types.Settings{Extra: &types.ExtraSettings{FlowEnabled: true}}
	dbStore.EXPECT().GetPeerByPeerPubKey(gomock.Any(), store.LockingStrengthNone, publicKey.String()).Return(reporter, nil)
	dbStore.EXPECT().GetAccountSettings(gomock.Any(), store.LockingStrengthNone, "account-1").Return(settings, nil)
	dbStore.EXPECT().GetPeerGroupIDs(gomock.Any(), store.LockingStrengthNone, "account-1", "peer-1").Return(nil, nil)
	dbStore.EXPECT().GetPeerByIP(gomock.Any(), store.LockingStrengthNone, "account-1", gomock.Any()).DoAndReturn(func(_ context.Context, _ store.LockingStrength, _ string, ip net.IP) (*peer.Peer, error) {
		if ip.String() == reporter.IP.String() {
			return reporter, nil
		}
		if ip.String() == destinationPeer.IP.String() {
			return destinationPeer, nil
		}
		return nil, status.Errorf(status.NotFound, "peer not found")
	}).AnyTimes()
	// The reporter has no user, so the server probes the destination peer for
	// ownership; it has no user either and the flow stays unattributed.
	dbStore.EXPECT().GetPeerByID(gomock.Any(), store.LockingStrengthNone, "account-1", destinationPeer.ID).Return(destinationPeer, nil).AnyTimes()
	eventSaved := make(chan *networktraffic.Event, 1)
	dbStore.EXPECT().CreateNetworkTrafficEvent(gomock.Any(), gomock.Any()).DoAndReturn(func(_ context.Context, event *networktraffic.Event) error {
		eventSaved <- event
		return nil
	})

	flowServer := NewFlowServer(accountManager)
	flowServer.SetConfigManager(manager)
	conn, cleanup := startFlowTestServer(t, flowServer)
	defer cleanup()

	payload, signature := manager.Sign("account-1", "peer-1")
	ctx := metadata.AppendToOutgoingContext(context.Background(), "authorization", "Bearer "+signature+"."+payload)
	stream, err := flowproto.NewFlowServiceClient(conn).Events(ctx)
	require.NoError(t, err)
	require.NoError(t, stream.Send(&flowproto.FlowEvent{IsInitiator: true}))
	initiatorAck, err := stream.Recv()
	require.NoError(t, err)
	require.True(t, initiatorAck.IsInitiator)

	eventID := uuid.New()
	flowID := uuid.New()
	now := time.Now().UTC()
	event := &flowproto.FlowEvent{
		EventId:     eventID[:],
		Timestamp:   timestamppb.New(now),
		PublicKey:   publicKey[:],
		WindowStart: timestamppb.New(now.Add(-time.Second)),
		WindowEnd:   timestamppb.New(now),
		FlowFields: &flowproto.FlowFields{
			FlowId:    flowID[:],
			Type:      flowproto.Type_TYPE_UNKNOWN,
			Direction: flowproto.Direction_EGRESS,
			Protocol:  6,
			SourceIp:  net.ParseIP("100.64.0.1").To4(),
			DestIp:    net.ParseIP("100.64.0.2").To4(),
			ConnectionInfo: &flowproto.FlowFields_PortInfo{PortInfo: &flowproto.PortInfo{
				SourcePort: 50000,
				DestPort:   443,
			}},
			TxBytes: 128,
		},
	}
	require.NoError(t, stream.Send(event))
	eventAck, err := stream.Recv()
	require.NoError(t, err)
	require.Equal(t, eventID[:], eventAck.EventId)
	saved := <-eventSaved
	require.Equal(t, eventID.String(), saved.ID)
	require.Equal(t, flowID.String(), saved.FlowID)
	require.Equal(t, "account-1", saved.AccountID)
	require.Equal(t, networktraffic.EndpointTypePeer, saved.SourceType)
	require.Equal(t, networktraffic.EndpointTypePeer, saved.DestinationType)
	require.NoError(t, stream.CloseSend())
}

func TestFlowServerPersistsSubnetResourceByPublicID(t *testing.T) {
	t.Setenv("NB_FLOW_TOKEN_SECRET", "flow-test-secret")
	manager, err := networktraffic.NewConfigManager(&config.Config{})
	require.NoError(t, err)

	ctrl := gomock.NewController(t)
	accountManager := account.NewMockManager(ctrl)
	dbStore := store.NewMockStore(ctrl)
	accountManager.EXPECT().GetStore().Return(dbStore).AnyTimes()

	privateKey, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)
	publicKey := privateKey.PublicKey()
	reporter := &peer.Peer{
		ID:        "peer-1",
		AccountID: "account-1",
		Key:       publicKey.String(),
		IP:        netipMustParse("100.64.0.1"),
		Name:      "laptop",
		UserID:    "user-1",
	}
	// Clients built from the compact network map send the resource's public ID
	// in the flow event; the server must resolve it to the internal ID.
	resource := &resourceTypes.NetworkResource{
		ID:       "d7v0vmgevt4s73c56840",
		PublicID: "da7e8m8evt4s73cao290",
		Name:     "home-network",
		Type:     resourceTypes.Subnet,
		Enabled:  true,
		Prefix:   netip.MustParsePrefix("10.10.10.0/24"),
	}
	settings := &types.Settings{Extra: &types.ExtraSettings{FlowEnabled: true}}
	dbStore.EXPECT().GetPeerByPeerPubKey(gomock.Any(), store.LockingStrengthNone, publicKey.String()).Return(reporter, nil)
	dbStore.EXPECT().GetAccountSettings(gomock.Any(), store.LockingStrengthNone, "account-1").Return(settings, nil)
	dbStore.EXPECT().GetPeerGroupIDs(gomock.Any(), store.LockingStrengthNone, "account-1", "peer-1").Return(nil, nil)
	dbStore.EXPECT().GetPeerByIP(gomock.Any(), store.LockingStrengthNone, "account-1", gomock.Any()).DoAndReturn(func(_ context.Context, _ store.LockingStrength, _ string, ip net.IP) (*peer.Peer, error) {
		if ip.String() == reporter.IP.String() {
			return reporter, nil
		}
		return nil, status.Errorf(status.NotFound, "peer not found")
	}).AnyTimes()
	dbStore.EXPECT().GetNetworkResourceByIDOrPublicID(gomock.Any(), store.LockingStrengthNone, "account-1", resource.PublicID).Return(resource, nil)
	dbStore.EXPECT().GetUserByUserID(gomock.Any(), store.LockingStrengthNone, "user-1").Return(&types.User{Name: "admin", Email: "admin@example.com"}, nil)
	eventSaved := make(chan *networktraffic.Event, 1)
	dbStore.EXPECT().CreateNetworkTrafficEvent(gomock.Any(), gomock.Any()).DoAndReturn(func(_ context.Context, event *networktraffic.Event) error {
		eventSaved <- event
		return nil
	})

	flowServer := NewFlowServer(accountManager)
	flowServer.SetConfigManager(manager)
	conn, cleanup := startFlowTestServer(t, flowServer)
	defer cleanup()

	payload, signature := manager.Sign("account-1", "peer-1")
	ctx := metadata.AppendToOutgoingContext(context.Background(), "authorization", "Bearer "+signature+"."+payload)
	stream, err := flowproto.NewFlowServiceClient(conn).Events(ctx)
	require.NoError(t, err)
	require.NoError(t, stream.Send(&flowproto.FlowEvent{IsInitiator: true}))
	_, err = stream.Recv()
	require.NoError(t, err)

	eventID := uuid.New()
	flowID := uuid.New()
	now := time.Now().UTC()
	require.NoError(t, stream.Send(&flowproto.FlowEvent{
		EventId:     eventID[:],
		Timestamp:   timestamppb.New(now),
		PublicKey:   publicKey[:],
		WindowStart: timestamppb.New(now.Add(-time.Second)),
		WindowEnd:   timestamppb.New(now),
		FlowFields: &flowproto.FlowFields{
			FlowId:         flowID[:],
			Type:           flowproto.Type_TYPE_UNKNOWN,
			Direction:      flowproto.Direction_EGRESS,
			Protocol:       6,
			SourceIp:       net.ParseIP("100.64.0.1").To4(),
			DestIp:         net.ParseIP("10.10.10.20").To4(),
			DestResourceId: []byte(resource.PublicID),
			ConnectionInfo: &flowproto.FlowFields_PortInfo{PortInfo: &flowproto.PortInfo{
				SourcePort: 50000,
				DestPort:   443,
			}},
			TxBytes: 256,
		},
	}))
	eventAck, err := stream.Recv()
	require.NoError(t, err)
	require.Equal(t, eventID[:], eventAck.EventId)
	saved := <-eventSaved
	require.Equal(t, networktraffic.EndpointTypePeer, saved.SourceType)
	require.Equal(t, networktraffic.EndpointTypeHostResource, saved.DestinationType)
	require.Equal(t, resource.ID, saved.DestinationID, "saved resource must use the internal ID")
	require.Equal(t, "home-network", saved.DestinationName)
	require.Equal(t, "10.10.10.20:443", saved.DestinationAddress)
	require.Equal(t, networktraffic.ConnectionTypeRouted, saved.ConnectionType)
	require.NoError(t, stream.CloseSend())
}

func TestFlowServerAttributesRouterReportedFlowToOwnerUser(t *testing.T) {
	t.Setenv("NB_FLOW_TOKEN_SECRET", "flow-test-secret")
	manager, err := networktraffic.NewConfigManager(&config.Config{})
	require.NoError(t, err)

	ctrl := gomock.NewController(t)
	accountManager := account.NewMockManager(ctrl)
	dbStore := store.NewMockStore(ctrl)
	accountManager.EXPECT().GetStore().Return(dbStore).AnyTimes()

	routerKey, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)
	routerPub := routerKey.PublicKey()
	router := &peer.Peer{
		ID:        "router-1",
		AccountID: "account-1",
		Key:       routerPub.String(),
		IP:        netipMustParse("100.64.0.254"),
		Name:      "zb-vroute",
	}
	phone := &peer.Peer{
		ID:        "peer-phone",
		AccountID: "account-1",
		IP:        netipMustParse("100.64.0.5"),
		Name:      "PLK110",
		UserID:    "user-1",
	}
	resources := []*resourceTypes.NetworkResource{
		{ID: "res-host", Name: "nas", Type: resourceTypes.Host, Enabled: true, Prefix: netip.MustParsePrefix("10.202.16.131/32")},
	}
	settings := &types.Settings{Extra: &types.ExtraSettings{FlowEnabled: true}}
	dbStore.EXPECT().GetPeerByPeerPubKey(gomock.Any(), store.LockingStrengthNone, router.Key).Return(router, nil)
	dbStore.EXPECT().GetAccountSettings(gomock.Any(), store.LockingStrengthNone, "account-1").Return(settings, nil)
	dbStore.EXPECT().GetPeerGroupIDs(gomock.Any(), store.LockingStrengthNone, "account-1", "router-1").Return(nil, nil)
	dbStore.EXPECT().GetPeerByIP(gomock.Any(), store.LockingStrengthNone, "account-1", gomock.Any()).DoAndReturn(func(_ context.Context, _ store.LockingStrength, _ string, ip net.IP) (*peer.Peer, error) {
		if ip.String() == phone.IP.String() {
			return phone, nil
		}
		return nil, status.Errorf(status.NotFound, "peer not found")
	}).AnyTimes()
	dbStore.EXPECT().GetNetworkResourcesByAccountID(gomock.Any(), store.LockingStrengthNone, "account-1").Return(resources, nil).Times(1)
	dbStore.EXPECT().GetPeerByID(gomock.Any(), store.LockingStrengthNone, "account-1", "peer-phone").Return(phone, nil)
	dbStore.EXPECT().GetUserByUserID(gomock.Any(), store.LockingStrengthNone, "user-1").Return(&types.User{Name: "admin", Email: "admin@example.com"}, nil)
	eventSaved := make(chan *networktraffic.Event, 1)
	dbStore.EXPECT().CreateNetworkTrafficEvent(gomock.Any(), gomock.Any()).DoAndReturn(func(_ context.Context, event *networktraffic.Event) error {
		eventSaved <- event
		return nil
	})

	flowServer := NewFlowServer(accountManager)
	flowServer.SetConfigManager(manager)
	conn, cleanup := startFlowTestServer(t, flowServer)
	defer cleanup()

	payload, signature := manager.Sign("account-1", "router-1")
	ctx := metadata.AppendToOutgoingContext(context.Background(), "authorization", "Bearer "+signature+"."+payload)
	stream, err := flowproto.NewFlowServiceClient(conn).Events(ctx)
	require.NoError(t, err)
	require.NoError(t, stream.Send(&flowproto.FlowEvent{IsInitiator: true}))
	_, err = stream.Recv()
	require.NoError(t, err)

	// The router sees return traffic from a published host resource to the
	// phone. The resource is no peer, so nothing about this report is
	// redundant and it must persist, attributed to the phone's user.
	eventID := uuid.New()
	flowID := uuid.New()
	now := time.Now().UTC()
	require.NoError(t, stream.Send(&flowproto.FlowEvent{
		EventId:     eventID[:],
		Timestamp:   timestamppb.New(now),
		PublicKey:   routerPub[:],
		WindowStart: timestamppb.New(now.Add(-time.Second)),
		WindowEnd:   timestamppb.New(now),
		FlowFields: &flowproto.FlowFields{
			FlowId:    flowID[:],
			Type:      flowproto.Type_TYPE_UNKNOWN,
			Direction: flowproto.Direction_INGRESS,
			Protocol:  6,
			SourceIp:  net.ParseIP("10.202.16.131").To4(),
			DestIp:    net.ParseIP("100.64.0.5").To4(),
			ConnectionInfo: &flowproto.FlowFields_PortInfo{PortInfo: &flowproto.PortInfo{
				SourcePort: 443,
				DestPort:   37366,
			}},
		},
	}))
	_, err = stream.Recv()
	require.NoError(t, err)
	saved := <-eventSaved
	require.Equal(t, "router-1", saved.ReporterID, "the router stays the reporter")
	require.Equal(t, "user-1", saved.UserID, "flow must be attributed to the owning peer's user")
	require.Equal(t, "admin", saved.UserName)
	require.Equal(t, "admin@example.com", saved.UserEmail)
	require.Equal(t, networktraffic.EndpointTypeHostResource, saved.SourceType)
	require.Equal(t, "res-host", saved.SourceID)
	require.Equal(t, networktraffic.EndpointTypePeer, saved.DestinationType)
	require.Equal(t, "peer-phone", saved.DestinationID)
	require.NoError(t, stream.CloseSend())
}

func TestFlowServerSkipsRedundantRouterReport(t *testing.T) {
	t.Setenv("NB_FLOW_TOKEN_SECRET", "flow-test-secret")
	manager, err := networktraffic.NewConfigManager(&config.Config{})
	require.NoError(t, err)

	ctrl := gomock.NewController(t)
	accountManager := account.NewMockManager(ctrl)
	dbStore := store.NewMockStore(ctrl)
	accountManager.EXPECT().GetStore().Return(dbStore).AnyTimes()

	routerKey, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)
	routerPub := routerKey.PublicKey()
	router := &peer.Peer{
		ID:        "router-1",
		AccountID: "account-1",
		Key:       routerPub.String(),
		IP:        netipMustParse("100.64.0.254"),
		Name:      "zb-vroute",
	}
	phone := &peer.Peer{
		ID:        "peer-phone",
		AccountID: "account-1",
		IP:        netipMustParse("100.64.0.5"),
		Name:      "PLK110",
		UserID:    "user-1",
	}
	resources := []*resourceTypes.NetworkResource{
		{ID: "res-host", Name: "nas", Type: resourceTypes.Host, Enabled: true, Prefix: netip.MustParsePrefix("10.202.16.131/32")},
	}
	settings := &types.Settings{Extra: &types.ExtraSettings{FlowEnabled: true}}
	dbStore.EXPECT().GetPeerByPeerPubKey(gomock.Any(), store.LockingStrengthNone, router.Key).Return(router, nil)
	dbStore.EXPECT().GetAccountSettings(gomock.Any(), store.LockingStrengthNone, "account-1").Return(settings, nil)
	dbStore.EXPECT().GetPeerGroupIDs(gomock.Any(), store.LockingStrengthNone, "account-1", "router-1").Return(nil, nil)
	dbStore.EXPECT().GetPeerByIP(gomock.Any(), store.LockingStrengthNone, "account-1", gomock.Any()).DoAndReturn(func(_ context.Context, _ store.LockingStrength, _ string, ip net.IP) (*peer.Peer, error) {
		if ip.String() == phone.IP.String() {
			return phone, nil
		}
		return nil, status.Errorf(status.NotFound, "peer not found")
	}).AnyTimes()
	dbStore.EXPECT().GetNetworkResourcesByAccountID(gomock.Any(), store.LockingStrengthNone, "account-1").Return(resources, nil).Times(1)
	// The phone has flow reporting enabled (no group restriction), so its own
	// client uploads the authoritative copy of this flow. The router's mirror
	// of the very same connection is redundant: CreateNetworkTrafficEvent must
	// never run, which gomock enforces through the missing expectation.
	dbStore.EXPECT().GetPeerGroupIDs(gomock.Any(), store.LockingStrengthNone, "account-1", "peer-phone").Return(nil, nil)

	flowServer := NewFlowServer(accountManager)
	flowServer.SetConfigManager(manager)
	conn, cleanup := startFlowTestServer(t, flowServer)
	defer cleanup()

	payload, signature := manager.Sign("account-1", "router-1")
	ctx := metadata.AppendToOutgoingContext(context.Background(), "authorization", "Bearer "+signature+"."+payload)
	stream, err := flowproto.NewFlowServiceClient(conn).Events(ctx)
	require.NoError(t, err)
	require.NoError(t, stream.Send(&flowproto.FlowEvent{IsInitiator: true}))
	_, err = stream.Recv()
	require.NoError(t, err)

	eventID := uuid.New()
	flowID := uuid.New()
	now := time.Now().UTC()
	require.NoError(t, stream.Send(&flowproto.FlowEvent{
		EventId:     eventID[:],
		Timestamp:   timestamppb.New(now),
		PublicKey:   routerPub[:],
		WindowStart: timestamppb.New(now.Add(-time.Second)),
		WindowEnd:   timestamppb.New(now),
		FlowFields: &flowproto.FlowFields{
			FlowId:    flowID[:],
			Type:      flowproto.Type_TYPE_UNKNOWN,
			Direction: flowproto.Direction_INGRESS,
			Protocol:  6,
			SourceIp:  net.ParseIP("100.64.0.5").To4(),
			DestIp:    net.ParseIP("10.202.16.131").To4(),
			ConnectionInfo: &flowproto.FlowFields_PortInfo{PortInfo: &flowproto.PortInfo{
				SourcePort: 37366,
				DestPort:   443,
			}},
			RxBytes: 940139,
			TxBytes: 24840,
		},
	}))
	// The event is dropped but still acknowledged: the router must not retry
	// or treat its own redundant copy as a failure.
	eventAck, err := stream.Recv()
	require.NoError(t, err)
	require.Equal(t, eventID[:], eventAck.EventId)
	require.NoError(t, stream.CloseSend())
}

func TestFlowServerKeepsRouterReportWhenSourcePeerFlowDisabled(t *testing.T) {
	t.Setenv("NB_FLOW_TOKEN_SECRET", "flow-test-secret")
	manager, err := networktraffic.NewConfigManager(&config.Config{})
	require.NoError(t, err)

	ctrl := gomock.NewController(t)
	accountManager := account.NewMockManager(ctrl)
	dbStore := store.NewMockStore(ctrl)
	accountManager.EXPECT().GetStore().Return(dbStore).AnyTimes()

	routerKey, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)
	routerPub := routerKey.PublicKey()
	router := &peer.Peer{
		ID:        "router-1",
		AccountID: "account-1",
		Key:       routerPub.String(),
		IP:        netipMustParse("100.64.0.254"),
		Name:      "zb-vroute",
	}
	phone := &peer.Peer{
		ID:        "peer-phone",
		AccountID: "account-1",
		IP:        netipMustParse("100.64.0.5"),
		Name:      "PLK110",
		UserID:    "user-1",
	}
	resources := []*resourceTypes.NetworkResource{
		{ID: "res-host", Name: "nas", Type: resourceTypes.Host, Enabled: true, Prefix: netip.MustParsePrefix("10.202.16.131/32")},
	}
	// Flow collection is restricted to grp-a: the router is in, the phone is
	// not, so the phone never reports and the router's copy is the only one.
	settings := &types.Settings{Extra: &types.ExtraSettings{FlowEnabled: true, FlowGroups: []string{"grp-a"}}}
	dbStore.EXPECT().GetPeerByPeerPubKey(gomock.Any(), store.LockingStrengthNone, router.Key).Return(router, nil)
	dbStore.EXPECT().GetAccountSettings(gomock.Any(), store.LockingStrengthNone, "account-1").Return(settings, nil)
	dbStore.EXPECT().GetPeerGroupIDs(gomock.Any(), store.LockingStrengthNone, "account-1", "router-1").Return([]string{"grp-a"}, nil)
	dbStore.EXPECT().GetPeerGroupIDs(gomock.Any(), store.LockingStrengthNone, "account-1", "peer-phone").Return(nil, nil)
	dbStore.EXPECT().GetPeerByIP(gomock.Any(), store.LockingStrengthNone, "account-1", gomock.Any()).DoAndReturn(func(_ context.Context, _ store.LockingStrength, _ string, ip net.IP) (*peer.Peer, error) {
		if ip.String() == phone.IP.String() {
			return phone, nil
		}
		return nil, status.Errorf(status.NotFound, "peer not found")
	}).AnyTimes()
	dbStore.EXPECT().GetNetworkResourcesByAccountID(gomock.Any(), store.LockingStrengthNone, "account-1").Return(resources, nil).Times(1)
	dbStore.EXPECT().GetPeerByID(gomock.Any(), store.LockingStrengthNone, "account-1", "peer-phone").Return(phone, nil)
	dbStore.EXPECT().GetUserByUserID(gomock.Any(), store.LockingStrengthNone, "user-1").Return(&types.User{Name: "admin", Email: "admin@example.com"}, nil)
	eventSaved := make(chan *networktraffic.Event, 1)
	dbStore.EXPECT().CreateNetworkTrafficEvent(gomock.Any(), gomock.Any()).DoAndReturn(func(_ context.Context, event *networktraffic.Event) error {
		eventSaved <- event
		return nil
	})

	flowServer := NewFlowServer(accountManager)
	flowServer.SetConfigManager(manager)
	conn, cleanup := startFlowTestServer(t, flowServer)
	defer cleanup()

	payload, signature := manager.Sign("account-1", "router-1")
	ctx := metadata.AppendToOutgoingContext(context.Background(), "authorization", "Bearer "+signature+"."+payload)
	stream, err := flowproto.NewFlowServiceClient(conn).Events(ctx)
	require.NoError(t, err)
	require.NoError(t, stream.Send(&flowproto.FlowEvent{IsInitiator: true}))
	_, err = stream.Recv()
	require.NoError(t, err)

	eventID := uuid.New()
	flowID := uuid.New()
	now := time.Now().UTC()
	require.NoError(t, stream.Send(&flowproto.FlowEvent{
		EventId:     eventID[:],
		Timestamp:   timestamppb.New(now),
		PublicKey:   routerPub[:],
		WindowStart: timestamppb.New(now.Add(-time.Second)),
		WindowEnd:   timestamppb.New(now),
		FlowFields: &flowproto.FlowFields{
			FlowId:    flowID[:],
			Type:      flowproto.Type_TYPE_UNKNOWN,
			Direction: flowproto.Direction_INGRESS,
			Protocol:  6,
			SourceIp:  net.ParseIP("100.64.0.5").To4(),
			DestIp:    net.ParseIP("10.202.16.131").To4(),
			ConnectionInfo: &flowproto.FlowFields_PortInfo{PortInfo: &flowproto.PortInfo{
				SourcePort: 37366,
				DestPort:   443,
			}},
		},
	}))
	eventAck, err := stream.Recv()
	require.NoError(t, err)
	require.Equal(t, eventID[:], eventAck.EventId)
	saved := <-eventSaved
	require.Equal(t, "router-1", saved.ReporterID)
	require.Equal(t, "user-1", saved.UserID, "the only copy still belongs to the phone's user")
	require.Equal(t, "admin", saved.UserName)
	require.NoError(t, stream.CloseSend())
}

func TestFlowServerEventsRejectsMissingOrTamperedToken(t *testing.T) {
	t.Setenv("NB_FLOW_TOKEN_SECRET", "flow-test-secret")
	manager, err := networktraffic.NewConfigManager(&config.Config{})
	require.NoError(t, err)
	ctrl := gomock.NewController(t)
	accountManager := account.NewMockManager(ctrl)
	flowServer := NewFlowServer(accountManager)
	flowServer.SetConfigManager(manager)
	conn, cleanup := startFlowTestServer(t, flowServer)
	defer cleanup()

	tests := []struct {
		name string
		ctx  context.Context
	}{
		{name: "missing", ctx: context.Background()},
		{name: "tampered", ctx: metadata.AppendToOutgoingContext(context.Background(), "authorization", "Bearer bad.payload")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(tt.ctx, time.Second)
			defer cancel()
			stream, err := flowproto.NewFlowServiceClient(conn).Events(ctx)
			require.NoError(t, err)
			_, err = stream.Recv()
			require.Error(t, err)
			require.Contains(t, err.Error(), "Unauthenticated")
		})
	}
}

func TestShouldFilterFlowAddresses(t *testing.T) {
	tests := []struct {
		name        string
		source      string
		destination string
		want        bool
	}{
		{name: "IPv4 multicast", source: "100.80.165.252", destination: "224.0.0.252", want: true},
		{name: "IPv6 multicast", source: "fdaf:6fa3::1", destination: "ff02::16", want: true},
		{name: "IPv4 link local", source: "169.254.1.1", destination: "100.80.165.252", want: true},
		{name: "IPv6 link local", source: "fdaf:6fa3::1", destination: "fe80::1", want: true},
		{name: "loopback", source: "127.0.0.1", destination: "100.80.165.252", want: true},
		{name: "overlay to private", source: "100.80.165.252", destination: "192.168.1.20", want: false},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fields := &flowproto.FlowFields{
				SourceIp: net.ParseIP(test.source),
				DestIp:   net.ParseIP(test.destination),
			}
			require.Equal(t, test.want, shouldFilterFlowAddresses(fields))
		})
	}
}

func TestShouldSkipNoisyFlow(t *testing.T) {
	tests := []struct {
		name        string
		source      string
		destination string
		want        bool
	}{
		// A peer querying its own embedded resolver: the log filled up with
		// these because DNS flows bypassed the address filter.
		{name: "peer to its own resolver", source: "100.122.13.186", destination: "100.122.13.186", want: true},
		// mDNS leaves the host as multicast, but the netbird forwarder client
		// port (5353) made it look like a DNS flow.
		{name: "mdns IPv4 multicast", source: "100.122.66.187", destination: "224.0.0.251", want: true},
		{name: "mdns IPv6 multicast", source: "fdf1:465:57d0::1", destination: "ff02::fb", want: true},
		{name: "limited broadcast", source: "100.122.66.187", destination: "255.255.255.255", want: true},
		{name: "link local source", source: "169.254.1.1", destination: "100.122.66.187", want: true},
		// Real traffic over the tunnel stays.
		{name: "peer to peer", source: "100.122.13.186", destination: "100.122.66.187", want: false},
		{name: "peer to resource subnet", source: "100.122.13.186", destination: "10.202.22.101", want: false},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fields := &flowproto.FlowFields{
				SourceIp: net.ParseIP(test.source),
				DestIp:   net.ParseIP(test.destination),
			}
			require.Equal(t, test.want, shouldSkipNoisyFlow(fields))
		})
	}
}

func TestShouldPersistFlow(t *testing.T) {
	peer := &resolvedFlowEndpoint{Type: networktraffic.EndpointTypePeer}
	resource := &resolvedFlowEndpoint{Type: networktraffic.EndpointTypeHostResource}
	subnet := &resolvedFlowEndpoint{Type: networktraffic.EndpointTypeSubnetResource}
	domain := &resolvedFlowEndpoint{Type: networktraffic.EndpointTypeDomainResource}
	unknown := &resolvedFlowEndpoint{Type: networktraffic.EndpointTypeUnknown}
	dnsFields := &flowproto.FlowFields{
		Protocol: flowProtocolUDP,
		ConnectionInfo: &flowproto.FlowFields_PortInfo{PortInfo: &flowproto.PortInfo{
			DestPort: 53,
		}},
	}
	exitNodeFields := &flowproto.FlowFields{DestResourceId: []byte("exit-network")}

	tests := []struct {
		name        string
		fields      *flowproto.FlowFields
		source      *resolvedFlowEndpoint
		destination *resolvedFlowEndpoint
		settings    *types.ExtraSettings
		want        bool
	}{
		{name: "peer to peer", fields: &flowproto.FlowFields{}, source: peer, destination: peer, want: true},
		{name: "peer to published resource", fields: &flowproto.FlowFields{}, source: peer, destination: resource, want: true},
		{name: "published resource to peer", fields: &flowproto.FlowFields{}, source: resource, destination: peer, want: true},
		{name: "peer to subnet resource", fields: &flowproto.FlowFields{}, source: peer, destination: subnet, want: true},
		{name: "subnet resource to peer", fields: &flowproto.FlowFields{}, source: subnet, destination: peer, want: true},
		{name: "peer to domain resource", fields: &flowproto.FlowFields{}, source: peer, destination: domain, want: true},
		{name: "peer to unknown internet", fields: &flowproto.FlowFields{}, source: peer, destination: unknown, want: false},
		{name: "DNS enabled", fields: dnsFields, source: peer, destination: unknown, settings: &types.ExtraSettings{FlowDnsCollectionEnabled: true}, want: true},
		{name: "DNS disabled", fields: dnsFields, source: peer, destination: unknown, settings: &types.ExtraSettings{}, want: false},
		{name: "exit node enabled", fields: exitNodeFields, source: peer, destination: unknown, settings: &types.ExtraSettings{FlowENCollectionEnabled: true}, want: true},
		{name: "exit node disabled", fields: exitNodeFields, source: peer, destination: unknown, settings: &types.ExtraSettings{}, want: false},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			require.Equal(t, test.want, shouldPersistFlow(test.fields, test.source, test.destination, test.settings))
		})
	}
}

func TestValidateFlowEventRejectsInvalidWindowAndConnection(t *testing.T) {
	eventID := uuid.New()
	flowID := uuid.New()
	now := time.Now().UTC()
	base := &flowproto.FlowEvent{
		EventId:     eventID[:],
		Timestamp:   timestamppb.New(now),
		PublicKey:   make([]byte, wgtypes.KeyLen),
		WindowStart: timestamppb.New(now),
		WindowEnd:   timestamppb.New(now),
		FlowFields: &flowproto.FlowFields{
			FlowId:    flowID[:],
			Type:      flowproto.Type_TYPE_UNKNOWN,
			Direction: flowproto.Direction_EGRESS,
			Protocol:  6,
			SourceIp:  net.ParseIP("100.64.0.1").To4(),
			DestIp:    net.ParseIP("100.64.0.2").To4(),
		},
	}
	require.Error(t, validateFlowEvent(base))

	base.FlowFields.ConnectionInfo = &flowproto.FlowFields_PortInfo{PortInfo: &flowproto.PortInfo{DestPort: 443}}
	base.WindowStart = timestamppb.New(now.Add(time.Second))
	require.Error(t, validateFlowEvent(base))
}

func startFlowTestServer(t *testing.T, flowServer *FlowServer) (*grpc.ClientConn, func()) {
	t.Helper()
	listener := bufconn.Listen(1024 * 1024)
	grpcServer := grpc.NewServer()
	flowproto.RegisterFlowServiceServer(grpcServer, flowServer)
	go func() {
		_ = grpcServer.Serve(listener)
	}()

	conn, err := grpc.DialContext(context.Background(), "bufnet", grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) {
		return listener.Dial()
	}), grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	return conn, func() {
		_ = conn.Close()
		grpcServer.Stop()
		_ = listener.Close()
	}
}

func netipMustParse(value string) (addr netip.Addr) {
	addr, err := netip.ParseAddr(value)
	if err != nil {
		panic(err)
	}
	return addr
}

func TestResolveEndpointMatchesPublishedResources(t *testing.T) {
	ctrl := gomock.NewController(t)
	accountManager := account.NewMockManager(ctrl)
	dbStore := store.NewMockStore(ctrl)
	accountManager.EXPECT().GetStore().Return(dbStore).AnyTimes()

	resources := []*resourceTypes.NetworkResource{
		{ID: "res-host", PublicID: "pub-host", Name: "nas", Type: resourceTypes.Host, Enabled: true, Prefix: netip.MustParsePrefix("10.202.16.131/32")},
		{ID: "res-subnet", PublicID: "pub-subnet", Name: "office", Type: resourceTypes.Subnet, Enabled: true, Prefix: netip.MustParsePrefix("10.202.11.0/24")},
		{ID: "res-disabled", PublicID: "pub-disabled", Name: "old", Type: resourceTypes.Host, Enabled: false, Prefix: netip.MustParsePrefix("10.202.99.1/32")},
		{ID: "res-domain", PublicID: "pub-domain", Name: "wiki", Type: resourceTypes.Domain, Enabled: true, Domain: "wiki.internal"},
	}
	byID := map[string]*resourceTypes.NetworkResource{}
	for _, resource := range resources {
		byID[resource.ID] = resource
		byID[resource.PublicID] = resource
	}
	dbStore.EXPECT().GetPeerByIP(gomock.Any(), store.LockingStrengthNone, "account-1", gomock.Any()).Return(nil, status.Errorf(status.NotFound, "peer not found")).AnyTimes()
	// The resource list is cached per account, so the store is hit only once
	// even though several resolutions run below.
	dbStore.EXPECT().GetNetworkResourcesByAccountID(gomock.Any(), store.LockingStrengthNone, "account-1").Return(resources, nil).Times(1)
	dbStore.EXPECT().GetNetworkResourceByIDOrPublicID(gomock.Any(), store.LockingStrengthNone, "account-1", gomock.Any()).DoAndReturn(func(_ context.Context, _ store.LockingStrength, _ string, id string) (*resourceTypes.NetworkResource, error) {
		if resource, ok := byID[id]; ok {
			return resource, nil
		}
		return nil, status.NewNetworkResourceNotFoundError(id)
	}).AnyTimes()

	flowServer := NewFlowServer(accountManager)

	host, err := flowServer.resolveEndpoint(context.Background(), "account-1", net.ParseIP("10.202.16.131").To4(), 443, nil)
	require.NoError(t, err)
	require.Equal(t, networktraffic.EndpointTypeHostResource, host.Type)
	require.Equal(t, "res-host", host.ID)
	require.Equal(t, "nas", host.Name)

	subnet, err := flowServer.resolveEndpoint(context.Background(), "account-1", net.ParseIP("10.202.11.20").To4(), 80, nil)
	require.NoError(t, err)
	require.Equal(t, networktraffic.EndpointTypeSubnetResource, subnet.Type)
	require.Equal(t, "res-subnet", subnet.ID)
	require.Equal(t, "office", subnet.Name)

	disabled, err := flowServer.resolveEndpoint(context.Background(), "account-1", net.ParseIP("10.202.99.1").To4(), 80, nil)
	require.NoError(t, err)
	require.Equal(t, networktraffic.EndpointTypeUnknown, disabled.Type)

	unknown, err := flowServer.resolveEndpoint(context.Background(), "account-1", net.ParseIP("192.0.2.10").To4(), 80, nil)
	require.NoError(t, err)
	require.Equal(t, networktraffic.EndpointTypeUnknown, unknown.Type)

	// A client reporting the public resource ID resolves to the internal ID and
	// is classified as a host resource, matching explicit internal ID reports.
	for _, resourceID := range []string{"pub-subnet", "res-subnet"} {
		resolved, err := flowServer.resolveEndpoint(context.Background(), "account-1", net.ParseIP("10.202.11.20").To4(), 80, []byte(resourceID))
		require.NoError(t, err)
		require.Equal(t, networktraffic.EndpointTypeHostResource, resolved.Type, "resource id %q", resourceID)
		require.Equal(t, "res-subnet", resolved.ID, "resource id %q", resourceID)
		require.Equal(t, "office", resolved.Name, "resource id %q", resourceID)
	}

	// A removed or unknown resource ID falls back to peer lookup then prefix
	// matching instead of failing the event.
	fallback, err := flowServer.resolveEndpoint(context.Background(), "account-1", net.ParseIP("10.202.11.21").To4(), 80, []byte("removed-resource"))
	require.NoError(t, err)
	require.Equal(t, networktraffic.EndpointTypeSubnetResource, fallback.Type)
	require.Equal(t, "res-subnet", fallback.ID)
	require.Equal(t, "office", fallback.Name)

	missing, err := flowServer.resolveEndpoint(context.Background(), "account-1", net.ParseIP("192.0.2.11").To4(), 80, []byte("removed-resource"))
	require.NoError(t, err)
	require.Equal(t, networktraffic.EndpointTypeUnknown, missing.Type)
}
