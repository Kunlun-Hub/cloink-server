package server

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/netbirdio/netbird/management/server/groups"
	"github.com/netbirdio/netbird/management/server/networks"
	"github.com/netbirdio/netbird/management/server/networks/resources"
	resourceTypes "github.com/netbirdio/netbird/management/server/networks/resources/types"
	"github.com/netbirdio/netbird/management/server/networks/routers"
	routerTypes "github.com/netbirdio/netbird/management/server/networks/routers/types"
	networkTypes "github.com/netbirdio/netbird/management/server/networks/types"
	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/permissions"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/management/server/types"
)

// The network-map store path must expand a network-targeted policy over every
// enabled resource in the network, including resources added later, and honor
// CLOINK source users on the policy source side. CLOINK: policy-network-dest.
func TestNetworkMapStore_NetworkDestinationPolicy(t *testing.T) {
	manager, _ := createManagerWithNetworkMapStore(t)
	ctx := context.Background()

	account, err := createAccount(manager, "network_dest_map", userID, "")
	require.NoError(t, err)
	accountID := account.Id

	policies, err := manager.Store.GetAccountPolicies(ctx, store.LockingStrengthNone, accountID)
	require.NoError(t, err)
	for _, p := range policies {
		require.NoError(t, manager.Store.DeletePolicy(ctx, accountID, p.ID))
	}

	const sourceUserID = "net-dest-source-user"
	require.NoError(t, manager.Store.SaveUser(ctx, &types.User{
		Id: sourceUserID, AccountID: accountID, Role: types.UserRoleUser,
	}))

	setupKey, err := manager.CreateSetupKey(ctx, accountID, "net-dest-key", types.SetupKeyReusable, time.Hour, nil, 999, userID, false, false)
	require.NoError(t, err)

	addPeer := func(setupKeyKey, ownerUserID, hostname string) *nbpeer.Peer {
		key, err := wgtypes.GeneratePrivateKey()
		require.NoError(t, err)
		peer, _, _, _, err := manager.AddPeer(ctx, accountID, setupKeyKey, ownerUserID, &nbpeer.Peer{
			Key:  key.PublicKey().String(),
			Meta: nbpeer.PeerSystemMeta{Hostname: hostname},
		}, false)
		require.NoError(t, err)
		return peer
	}
	sourcePeer := addPeer("", sourceUserID, "source-peer")
	otherPeer := addPeer(setupKey.Key, "", "other-peer")
	routerPeer := addPeer(setupKey.Key, "", "router-peer")

	permissionsManager := permissions.NewManager(manager.Store)
	groupsManager := groups.NewManager(manager.Store, permissionsManager, manager)
	resourcesManager := resources.NewManager(manager.Store, permissionsManager, groupsManager, manager, manager.serviceManager)
	routersManager := routers.NewManager(manager.Store, permissionsManager, manager)
	networksManager := networks.NewManager(manager.Store, permissionsManager, resourcesManager, routersManager, manager)

	network, err := networksManager.CreateNetwork(ctx, userID, &networkTypes.Network{
		AccountID: accountID,
		Name:      "headquarters",
	})
	require.NoError(t, err)

	firstResource, err := resourcesManager.CreateResource(ctx, userID, &resourceTypes.NetworkResource{
		AccountID: accountID,
		NetworkID: network.ID,
		Name:      "first-resource",
		Address:   "10.30.1.0/24",
		Enabled:   true,
	})
	require.NoError(t, err)

	_, err = routersManager.CreateRouter(ctx, userID, &routerTypes.NetworkRouter{
		NetworkID:  network.ID,
		AccountID:  accountID,
		Peer:       routerPeer.ID,
		Masquerade: true,
		Metric:     9999,
		Enabled:    true,
	})
	require.NoError(t, err)

	_, err = manager.SavePolicy(ctx, accountID, userID, &types.Policy{
		Name:    "source user to headquarters",
		Enabled: true,
		Rules: []*types.PolicyRule{{
			Enabled:             true,
			SourcesUsers:        []string{sourceUserID},
			DestinationNetworks: []string{network.ID},
			Protocol:            types.PolicyRuleProtocolALL,
			Action:              types.PolicyTrafficActionAccept,
		}},
	}, true)
	require.NoError(t, err)

	nm, err := peerNetworkMap(ctx, manager, sourcePeer.ID)
	require.NoError(t, err)
	assert.True(t, networkMapHasPrefix(t, nm, "10.30.1.0/24"),
		"the source user's peer must be routed to the network's first resource")

	otherNM, err := peerNetworkMap(ctx, manager, otherPeer.ID)
	require.NoError(t, err)
	assert.False(t, networkMapHasPrefix(t, otherNM, "10.30.1.0/24"),
		"a peer owned by another user must not be routed")

	secondResource, err := resourcesManager.CreateResource(ctx, userID, &resourceTypes.NetworkResource{
		AccountID: accountID,
		NetworkID: network.ID,
		Name:      "second-resource",
		Address:   "10.30.2.0/24",
		Enabled:   true,
	})
	require.NoError(t, err)

	nm, err = peerNetworkMap(ctx, manager, sourcePeer.ID)
	require.NoError(t, err)
	assert.True(t, networkMapHasPrefix(t, nm, "10.30.2.0/24"),
		"a resource added to the targeted network later must be routed dynamically")
	assert.True(t, networkMapHasPrefix(t, nm, "10.30.1.0/24"))

	disabledSecond := secondResource.Copy()
	disabledSecond.Enabled = false
	_, err = resourcesManager.UpdateResource(ctx, userID, disabledSecond)
	require.NoError(t, err)

	nm, err = peerNetworkMap(ctx, manager, sourcePeer.ID)
	require.NoError(t, err)
	assert.False(t, networkMapHasPrefix(t, nm, "10.30.2.0/24"),
		"a disabled resource must not be routed")
	assert.True(t, networkMapHasPrefix(t, nm, "10.30.1.0/24"),
		"the remaining enabled resource must stay routed")

	_ = firstResource
}
