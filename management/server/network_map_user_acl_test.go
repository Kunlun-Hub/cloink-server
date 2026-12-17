package server

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/management/server/types"
)

// The network-map store path (SQLite in tests) must load the user-scoped rule
// sides and resolve them against the peers' owners when building a map.
func TestNetworkMapStore_UserScopedPolicy(t *testing.T) {
	manager, _ := createManagerWithNetworkMapStore(t)
	ctx := context.Background()

	account, err := createAccount(manager, "user_acl_network_map", userID, "")
	require.NoError(t, err)
	accountID := account.Id

	policies, err := manager.Store.GetAccountPolicies(ctx, store.LockingStrengthNone, accountID)
	require.NoError(t, err)
	for _, p := range policies {
		require.NoError(t, manager.Store.DeletePolicy(ctx, accountID, p.ID))
	}

	for _, uid := range []string{"user-a", "user-b", "user-c"} {
		require.NoError(t, manager.Store.SaveUser(ctx, &types.User{
			Id: uid, AccountID: accountID, Role: types.UserRoleUser,
		}))
	}

	addPeer := func(uid, hostname string) *nbpeer.Peer {
		key, err := wgtypes.GeneratePrivateKey()
		require.NoError(t, err)
		peer, _, _, _, err := manager.AddPeer(ctx, accountID, "", uid, &nbpeer.Peer{
			Key:  key.PublicKey().String(),
			Meta: nbpeer.PeerSystemMeta{Hostname: hostname},
		}, false)
		require.NoError(t, err)
		return peer
	}
	peerA := addPeer("user-a", "user-a-peer")
	peerB := addPeer("user-b", "user-b-peer")
	peerC := addPeer("user-c", "user-c-peer")

	_, err = manager.SavePolicy(ctx, accountID, userID, &types.Policy{
		Name:    "User ACL",
		Enabled: true,
		Rules: []*types.PolicyRule{{
			Enabled:           true,
			SourcesUsers:      []string{"user-a"},
			DestinationsUsers: []string{"user-b"},
			Protocol:          types.PolicyRuleProtocolALL,
			Action:            types.PolicyTrafficActionAccept,
			Bidirectional:     false,
		}},
	}, true)
	require.NoError(t, err)

	_, nm, _, _, err := manager.SyncPeer(ctx, types.PeerSync{WireGuardPubKey: peerA.Key, Meta: peerA.Meta}, accountID)
	require.NoError(t, err)
	require.NotNil(t, nm)

	peerIDs := make(map[string]struct{}, len(nm.Peers))
	for _, peer := range nm.Peers {
		peerIDs[peer.ID] = struct{}{}
	}
	assert.Contains(t, peerIDs, peerB.ID, "destination user's peer must be reachable")
	assert.NotContains(t, peerIDs, peerC.ID, "peers of other users must be excluded")
	assert.NotEmpty(t, nm.FirewallRules, "a user-scoped rule must produce firewall rules")
}
