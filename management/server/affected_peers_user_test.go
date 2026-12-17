package server

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/netbirdio/netbird/management/server/activity"
	"github.com/netbirdio/netbird/management/server/affectedpeers"
	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/management/server/types"
)

// A user update refreshes only the peers its auto-group change reaches, and a user
// update that changes no group membership refreshes nobody.
func TestAffectedPeers_SaveUser_OnlyAffectedPeersUpdated(t *testing.T) {
	runPeerUpdateTest(t, func(t *testing.T) {
		manager, updateManager, account, _, peer2, peer3 := setupNetworkMapTest(t)
		ctx := context.Background()
		accountID := account.Id

		const targetUserID = "target-user"
		require.NoError(t, manager.Store.SaveUser(ctx, &types.User{
			Id: targetUserID, AccountID: accountID, Role: types.UserRoleUser,
		}))

		key, err := wgtypes.GeneratePrivateKey()
		require.NoError(t, err)
		targetPeer, _, _, _, err := manager.AddPeer(ctx, accountID, "", targetUserID, &nbpeer.Peer{
			Key:  key.PublicKey().String(),
			Meta: nbpeer.PeerSystemMeta{Hostname: "target-peer"},
		}, false)
		require.NoError(t, err)

		policies, err := manager.Store.GetAccountPolicies(ctx, store.LockingStrengthNone, accountID)
		require.NoError(t, err)
		for _, p := range policies {
			require.NoError(t, manager.Store.DeletePolicy(ctx, accountID, p.ID))
		}

		account, err = manager.Store.GetAccount(ctx, accountID)
		require.NoError(t, err)
		account.Settings.GroupsPropagationEnabled = true
		require.NoError(t, manager.Store.SaveAccount(ctx, account))

		require.NoError(t, manager.CreateGroup(ctx, accountID, userID, &types.Group{ID: "ug-linked", Name: "ug-linked"}))
		require.NoError(t, manager.CreateGroup(ctx, accountID, userID, &types.Group{ID: "ug-dest", Name: "ug-dest", Peers: []string{peer2.ID}}))

		_, err = manager.SavePolicy(ctx, accountID, userID, &types.Policy{
			Enabled: true,
			Rules: []*types.PolicyRule{
				{
					Enabled:       true,
					Sources:       []string{"ug-linked"},
					Destinations:  []string{"ug-dest"},
					Bidirectional: true,
					Action:        types.PolicyTrafficActionAccept,
				},
			},
		}, true)
		require.NoError(t, err)

		updTarget := updateManager.CreateChannel(ctx, targetPeer.ID)
		upd2 := updateManager.CreateChannel(ctx, peer2.ID)
		upd3 := updateManager.CreateChannel(ctx, peer3.ID)
		t.Cleanup(func() {
			updateManager.CloseChannel(ctx, targetPeer.ID)
			updateManager.CloseChannel(ctx, peer2.ID)
			updateManager.CloseChannel(ctx, peer3.ID)
		})

		step(t, "auto group change updates only linked peers", func(t *testing.T) {
			settleAffectedUpdates(updTarget, upd2, upd3)

			_, err := manager.SaveUser(ctx, accountID, activity.SystemInitiator, &types.User{
				Id: targetUserID, AccountID: accountID, Role: types.UserRoleUser,
				AutoGroups: []string{"ug-linked"},
			})
			require.NoError(t, err)

			peerShouldReceiveUpdate(t, updTarget)
			peerShouldReceiveUpdate(t, upd2)
			peerShouldNotReceiveUpdate(t, upd3)
		})

		step(t, "update without group changes refreshes nobody", func(t *testing.T) {
			drainPeerUpdates(updTarget)
			drainPeerUpdates(upd2)
			drainPeerUpdates(upd3)

			_, err := manager.SaveUser(ctx, accountID, activity.SystemInitiator, &types.User{
				Id: targetUserID, AccountID: accountID, Role: types.UserRoleUser,
				AutoGroups: []string{"ug-linked"}, Name: "renamed",
			})
			require.NoError(t, err)

			peerShouldNotReceiveUpdate(t, updTarget)
			peerShouldNotReceiveUpdate(t, upd2)
			peerShouldNotReceiveUpdate(t, upd3)

			user, err := manager.Store.GetUserByUserID(ctx, store.LockingStrengthNone, targetUserID)
			require.NoError(t, err)
			assert.Equal(t, "renamed", user.Name)
		})

		step(t, "auto group change reassigning IPv6 refreshes the changed peers and their observers", func(t *testing.T) {

			require.NoError(t, manager.CreateGroup(ctx, accountID, userID, &types.Group{ID: "ug-v6", Name: "ug-v6"})) // Apply through the settings API so the reconciliation that strips the other
			// peers' addresses happens here, leaving the target as the only peer the
			// user update reassigns.
			updateIPv6TestSettings(t, manager, accountID, func(s *types.Settings) {
				s.IPv6EnabledGroups = []string{"ug-v6"}
			})

			settleAffectedUpdates(updTarget, upd2, upd3)

			_, err = manager.SaveUser(ctx, accountID, activity.SystemInitiator, &types.User{
				Id: targetUserID, AccountID: accountID, Role: types.UserRoleUser,
				AutoGroups: []string{"ug-linked", "ug-v6"}, Name: "renamed",
			})
			require.NoError(t, err)

			// The reassigned peer refreshes with everyone it can reach: peer2 via the
			// policy, but not peer3, which shares no group or policy with it.
			peerShouldReceiveUpdate(t, updTarget)
			peerShouldReceiveUpdate(t, upd2)
			peerShouldNotReceiveUpdate(t, upd3)
		})

		step(t, "unblocking a user refreshes only the SSH rule destinations", func(t *testing.T) {
			// An SSH rule that authorizes no group of its own ships the account's
			// allowed-user set to its destinations, so those are the peers an unblock
			// reaches — not the whole account.
			_, err := manager.SavePolicy(ctx, accountID, userID, &types.Policy{
				Enabled: true,
				Rules: []*types.PolicyRule{{
					Enabled:      true,
					Sources:      []string{"ug-linked"},
					Destinations: []string{"ug-dest"},
					Protocol:     types.PolicyRuleProtocolNetbirdSSH,
					Action:       types.PolicyTrafficActionAccept,
				}},
			}, true)
			require.NoError(t, err)

			blocked, err := manager.Store.GetUserByUserID(ctx, store.LockingStrengthNone, targetUserID)
			require.NoError(t, err)
			blocked.Blocked = true
			require.NoError(t, manager.Store.SaveUser(ctx, blocked))

			settleAffectedUpdates(updTarget, upd2, upd3)

			// Same auto-groups as the previous subtest left them, so no group change and
			// no IPv6 reconciliation interferes: the unblock alone drives the refresh.
			_, err = manager.SaveUser(ctx, accountID, activity.SystemInitiator, &types.User{
				Id: targetUserID, AccountID: accountID, Role: types.UserRoleUser,
				AutoGroups: []string{"ug-linked", "ug-v6"}, Name: "renamed",
			})
			require.NoError(t, err)

			peerShouldReceiveUpdate(t, upd2)
			peerShouldNotReceiveUpdate(t, upd3)
		})
	})
}

// A policy whose source is a user refreshes the user's peers and the opposite side
// when the user changes, a peer owned by that user changes, or the policy is edited.
func TestAffectedPeers_UserScopedPolicy(t *testing.T) {
	manager, _, account, _, peer2, peer3 := setupNetworkMapTest(t)
	ctx := context.Background()
	accountID := account.Id

	const targetUserID = "user-acl-user"
	require.NoError(t, manager.Store.SaveUser(ctx, &types.User{
		Id: targetUserID, AccountID: accountID, Role: types.UserRoleUser,
	}))

	key, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)
	targetPeer, _, _, _, err := manager.AddPeer(ctx, accountID, "", targetUserID, &nbpeer.Peer{
		Key:  key.PublicKey().String(),
		Meta: nbpeer.PeerSystemMeta{Hostname: "user-acl-peer"},
	}, false)
	require.NoError(t, err)

	policies, err := manager.Store.GetAccountPolicies(ctx, store.LockingStrengthNone, accountID)
	require.NoError(t, err)
	for _, p := range policies {
		require.NoError(t, manager.Store.DeletePolicy(ctx, accountID, p.ID))
	}
	require.NoError(t, manager.CreateGroup(ctx, accountID, userID, &types.Group{
		ID: "user-acl-dst", Name: "user-acl-dst", Peers: []string{peer2.ID},
	}))

	policy, err := manager.SavePolicy(ctx, accountID, userID, &types.Policy{
		Name:    "User source policy",
		Enabled: true,
		Rules: []*types.PolicyRule{{
			Enabled:       true,
			SourcesUsers:  []string{targetUserID},
			Destinations:  []string{"user-acl-dst"},
			Protocol:      types.PolicyRuleProtocolUDP,
			Action:        types.PolicyTrafficActionAccept,
			Bidirectional: false,
		}},
	}, true)
	require.NoError(t, err)

	// A second device registered by the selected user is admitted dynamically and
	// refreshes the opposite side without any stored group membership.
	newKey, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)
	newPeer, _, _, _, err := manager.AddPeer(ctx, accountID, "", targetUserID, &nbpeer.Peer{
		Key:  newKey.PublicKey().String(),
		Meta: nbpeer.PeerSystemMeta{Hostname: "user-acl-peer-2"},
	}, false)
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{targetPeer.ID, newPeer.ID, peer2.ID},
		resolveAffected(t, manager.Store, accountID, affectedpeers.Change{ChangedPeerIDs: []string{newPeer.ID}}),
		"a newly registered device of a selected user must be resolved on the next build")

	assert.ElementsMatch(t, []string{targetPeer.ID, newPeer.ID, peer2.ID},
		resolveAffected(t, manager.Store, accountID, affectedpeers.Change{ChangedUserIDs: []string{targetUserID}}),
		"a user change must refresh the user's peers and the opposite side")
	assert.ElementsMatch(t, []string{targetPeer.ID, newPeer.ID, peer2.ID},
		resolveAffected(t, manager.Store, accountID, affectedpeers.Change{ChangedPeerIDs: []string{targetPeer.ID}}),
		"a peer owned by a selected user must refresh itself and the opposite side")
	assert.ElementsMatch(t, []string{targetPeer.ID, newPeer.ID, peer2.ID},
		resolveAffected(t, manager.Store, accountID, affectedpeers.Change{Policies: []*types.Policy{policy}}),
		"a policy edit must refresh both user-scoped and group-scoped sides")

	for _, affected := range [][]string{
		resolveAffected(t, manager.Store, accountID, affectedpeers.Change{ChangedUserIDs: []string{targetUserID}}),
		resolveAffected(t, manager.Store, accountID, affectedpeers.Change{ChangedPeerIDs: []string{targetPeer.ID}}),
		resolveAffected(t, manager.Store, accountID, affectedpeers.Change{Policies: []*types.Policy{policy}}),
	} {
		assert.NotContains(t, affected, peer3.ID, "unrelated peers must not refresh")
	}
}
