package server

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/management/server/affectedpeers"
	resourceTypes "github.com/netbirdio/netbird/management/server/networks/resources/types"
	routerTypes "github.com/netbirdio/netbird/management/server/networks/routers/types"
	networkTypes "github.com/netbirdio/netbird/management/server/networks/types"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/shared/management/status"
)

func networkDestinationPolicy(sourceGroupID string, networkIDs ...string) *types.Policy {
	return &types.Policy{
		Enabled: true,
		Name:    "peer-to-network",
		Rules: []*types.PolicyRule{{
			Enabled:             true,
			Sources:             []string{sourceGroupID},
			DestinationNetworks: networkIDs,
			Action:              types.PolicyTrafficActionAccept,
			Protocol:            types.PolicyRuleProtocolALL,
		}},
	}
}

func destinationResourcesPolicy(sourceGroupID string, resourceIDs ...string) *types.Policy {
	resources := make([]types.Resource, 0, len(resourceIDs))
	for _, id := range resourceIDs {
		resources = append(resources, types.Resource{ID: id, Type: types.ResourceTypeSubnet})
	}
	return &types.Policy{
		Enabled: true,
		Name:    "peer-to-resources",
		Rules: []*types.PolicyRule{{
			Enabled:              true,
			Sources:              []string{sourceGroupID},
			DestinationResources: resources,
			Action:               types.PolicyTrafficActionAccept,
			Protocol:             types.PolicyRuleProtocolALL,
		}},
	}
}

func (s *routerScenario) resolveChangeAffected(ctx context.Context, change affectedpeers.Change) []string {
	snap, err := affectedpeers.Load(ctx, s.manager.Store, s.accountID, change)
	if err != nil {
		return nil
	}
	return snap.Expand(ctx, s.accountID, change)
}

func networkMapHasPrefix(t *testing.T, nm *types.NetworkMap, prefix string) bool {
	t.Helper()
	require.NotNil(t, nm)
	for _, route := range nm.Routes {
		if route.Network.String() == prefix {
			return true
		}
	}
	return false
}

func syncPeerNetMap(t *testing.T, manager *DefaultAccountManager, peerID string) *types.NetworkMap {
	t.Helper()
	nm, err := peerNetworkMap(context.Background(), manager, peerID)
	require.NoError(t, err)
	return nm
}

// Policy creation targeting a network refreshes both the source peer and the
// network's routing peer, and leaves unrelated peers alone.
func TestAffectedPeers_NetworkDestination_PolicyChange(t *testing.T) {
	s := setupRouterScenario(t, true)
	ctx := context.Background()

	policy, err := s.manager.SavePolicy(ctx, s.accountID, userID, networkDestinationPolicy(s.sourceGroupID, s.networkID), true)
	require.NoError(t, err)
	affected := s.resolvePolicyAffected(ctx, policy)
	assert.Contains(t, affected, s.sourcePeerID, "source peer must be refreshed")
	assert.Contains(t, affected, s.routerPeerID, "routing peer must be refreshed")
	assert.NotContains(t, affected, s.unrelatedPeerID, "unrelated peer must not be refreshed")

	// A changed router on a network-targeted policy folds the policy source peers
	// from the persisted snapshot policy (no explicit policy in the change).
	changedRouter := &routerTypes.NetworkRouter{ID: "rs-router", NetworkID: s.networkID, AccountID: s.accountID, Peer: s.routerPeerID, Enabled: true}
	affected = s.resolveChangeAffected(ctx, affectedpeers.Change{
		Routers: []*routerTypes.NetworkRouter{changedRouter},
	})
	assert.Contains(t, affected, s.sourcePeerID, "source peer must refresh when a router on the network changes")

	// A changed network folds the source peers of policies targeting it.
	changedNetwork := &networkTypes.Network{ID: s.networkID, AccountID: s.accountID, Name: "rs-network"}
	affected = s.resolveChangeAffected(ctx, affectedpeers.Change{
		Networks: []*networkTypes.Network{changedNetwork},
	})
	assert.Contains(t, affected, s.sourcePeerID, "source peer must refresh when the targeted network changes")

	// DestinationResources behaves the same for creation and updates.
	resourcesPolicy := destinationResourcesPolicy(s.sourceGroupID, s.resourceID)
	affected = s.resolvePolicyAffected(ctx, resourcesPolicy)
	assert.Contains(t, affected, s.sourcePeerID, "source peer must be refreshed for DestinationResources")
	assert.Contains(t, affected, s.routerPeerID, "routing peer must be refreshed for DestinationResources")
}

func TestAffectedPeers_E2E_NetworkDestination_PolicyAndResourceLifecycle(t *testing.T) {
	runPeerUpdateTest(t, func(t *testing.T) {
		s := setupRouterScenario(t, true)
		ctx := context.Background()
		resourcesManager, _, _ := s.managers()

		policy, err := s.manager.SavePolicy(ctx, s.accountID, userID, networkDestinationPolicy(s.sourceGroupID, s.networkID), true)
		require.NoError(t, err)

		srcCh := s.updateManager.CreateChannel(ctx, s.sourcePeerID)
		routerCh := s.updateManager.CreateChannel(ctx, s.routerPeerID)
		unrelatedCh := s.updateManager.CreateChannel(ctx, s.unrelatedPeerID)
		t.Cleanup(func() {
			s.updateManager.CloseChannel(ctx, s.sourcePeerID)
			s.updateManager.CloseChannel(ctx, s.routerPeerID)
			s.updateManager.CloseChannel(ctx, s.unrelatedPeerID)
		})

		expect := func(name string, action func()) {
			t.Helper()
			step(t, name, func(t *testing.T) {
				settleAffectedUpdates(srcCh, routerCh, unrelatedCh)
				done := make(chan struct{})
				go func() {
					peerShouldReceiveUpdate(t, srcCh)
					peerShouldReceiveUpdate(t, routerCh)
					peerShouldNotReceiveUpdate(t, unrelatedCh)
					close(done)
				}()
				action()
				select {
				case <-done:
				case <-time.After(peerUpdateTimeout):
					t.Errorf("timeout: %s did not refresh source peer and routing peer", name)
				}
			})
		}

		var created *resourceTypes.NetworkResource
		expect("creating a resource in the target network", func() {
			var err error
			created, err = resourcesManager.CreateResource(ctx, userID, &resourceTypes.NetworkResource{
				AccountID: s.accountID,
				NetworkID: s.networkID,
				Name:      "new-resource",
				Address:   "10.20.40.0/24",
				Enabled:   true,
			})
			require.NoError(t, err)
		})

		sourceNM := syncPeerNetMap(t, s.manager, s.sourcePeerID)
		assert.True(t, networkMapHasPrefix(t, sourceNM, "10.20.40.0/24"),
			"newly added resource in a targeted network must appear in the source network map")
		assert.True(t, networkMapHasPrefix(t, sourceNM, "10.20.30.0/24"),
			"the existing resource must stay in the map")

		expect("changing a resource address", func() {
			updated := created.Copy()
			updated.Address = "10.20.50.0/24"
			_, err := resourcesManager.UpdateResource(ctx, userID, updated)
			require.NoError(t, err)
		})
		sourceNM = syncPeerNetMap(t, s.manager, s.sourcePeerID)
		assert.True(t, networkMapHasPrefix(t, sourceNM, "10.20.50.0/24"), "address change must reach the map")
		assert.False(t, networkMapHasPrefix(t, sourceNM, "10.20.40.0/24"), "old address must leave the map")

		expect("disabling a resource", func() {
			disabled := created.Copy()
			disabled.Address = "10.20.50.0/24"
			disabled.Enabled = false
			_, err := resourcesManager.UpdateResource(ctx, userID, disabled)
			require.NoError(t, err)
		})
		sourceNM = syncPeerNetMap(t, s.manager, s.sourcePeerID)
		assert.False(t, networkMapHasPrefix(t, sourceNM, "10.20.50.0/24"), "disabled resource must leave the map")

		expect("re-enabling a resource", func() {
			enabled := created.Copy()
			enabled.Address = "10.20.50.0/24"
			enabled.Enabled = true
			_, err := resourcesManager.UpdateResource(ctx, userID, enabled)
			require.NoError(t, err)
		})
		sourceNM = syncPeerNetMap(t, s.manager, s.sourcePeerID)
		assert.True(t, networkMapHasPrefix(t, sourceNM, "10.20.50.0/24"), "re-enabled resource must return to the map")

		expect("deleting a resource", func() {
			require.NoError(t, resourcesManager.DeleteResource(ctx, s.accountID, userID, s.networkID, created.ID))
		})
		sourceNM = syncPeerNetMap(t, s.manager, s.sourcePeerID)
		assert.False(t, networkMapHasPrefix(t, sourceNM, "10.20.50.0/24"), "deleted resource must leave the map")

		expect("updating the policy target", func() {
			policy.Rules[0].DestinationNetworks = nil
			policy.Rules[0].DestinationResources = []types.Resource{{ID: s.resourceID, Type: types.ResourceTypeSubnet}}
			_, err := s.manager.SavePolicy(ctx, s.accountID, userID, policy, false)
			require.NoError(t, err)
		})
	})
}

func TestPolicyDeleteProtection_NetworkAndResourceDestinationTargets(t *testing.T) {
	ctx := context.Background()

	t.Run("network referenced by DestinationNetworks", func(t *testing.T) {
		s := setupRouterScenario(t, true)
		resourcesManager, _, networksManager := s.managers()

		policy, err := s.manager.SavePolicy(ctx, s.accountID, userID, networkDestinationPolicy(s.sourceGroupID, s.networkID), true)
		require.NoError(t, err)

		err = networksManager.DeleteNetwork(ctx, s.accountID, userID, s.networkID)
		require.Error(t, err)
		assert.Contains(t, err.Error(), policy.Name)
		statusErr, ok := status.FromError(err)
		require.True(t, ok)
		assert.Equal(t, status.PreconditionFailed, statusErr.Type())
		require.NoError(t, resourcesManager.DeleteResource(ctx, s.accountID, userID, s.networkID, s.resourceID),
			"resources may still be edited while the network itself is protected")

		_, err = s.manager.Store.GetNetworkByID(ctx, store.LockingStrengthNone, s.accountID, s.networkID)
		require.NoError(t, err, "the network must still exist")
	})

	t.Run("resource referenced by DestinationResources", func(t *testing.T) {
		s := setupRouterScenario(t, true)
		resourcesManager, _, networksManager := s.managers()

		policy, err := s.manager.SavePolicy(ctx, s.accountID, userID, destinationResourcesPolicy(s.sourceGroupID, s.resourceID), true)
		require.NoError(t, err)

		err = resourcesManager.DeleteResource(ctx, s.accountID, userID, s.networkID, s.resourceID)
		require.Error(t, err)
		assert.Contains(t, err.Error(), policy.Name)
		statusErr, ok := status.FromError(err)
		require.True(t, ok)
		assert.Equal(t, status.PreconditionFailed, statusErr.Type())

		_, err = s.manager.Store.GetNetworkResourceByID(ctx, store.LockingStrengthNone, s.accountID, s.resourceID)
		require.NoError(t, err, "the resource must still exist")

		err = networksManager.DeleteNetwork(ctx, s.accountID, userID, s.networkID)
		require.Error(t, err, "deleting the network would delete a policy-targeted resource")
		assert.Contains(t, err.Error(), policy.Name)
	})
}

// A peer-typed DestinationResources entry unions with destination groups and
// must participate in affected peer resolution on policy and endpoint changes.
// CLOINK: policy-network-dest.
func TestAffectedPeers_DestinationResourcesPeerUnion(t *testing.T) {
	s := setupRouterScenario(t, true)
	ctx := context.Background()

	policy := &types.Policy{
		Enabled: true,
		Name:    "group-and-peer-destinations",
		Rules: []*types.PolicyRule{{
			Enabled:              true,
			Sources:              []string{s.sourceGroupID},
			Destinations:         []string{s.routerPeerGroupID},
			DestinationResources: []types.Resource{{ID: s.routerPeerID, Type: types.ResourceTypePeer}},
			Action:               types.PolicyTrafficActionAccept,
			Protocol:             types.PolicyRuleProtocolALL,
		}},
	}
	saved, err := s.manager.SavePolicy(ctx, s.accountID, userID, policy, true)
	require.NoError(t, err)

	affected := s.resolvePolicyAffected(ctx, saved)
	assert.Contains(t, affected, s.sourcePeerID, "source group member must be affected")
	assert.Contains(t, affected, s.routerGroupPeerID, "destination group member must be affected")
	assert.Contains(t, affected, s.routerPeerID, "peer-typed DestinationResources entry must be affected")
	assert.NotContains(t, affected, s.unrelatedPeerID, "unrelated peer must not be affected")

	affected = s.resolveChangeAffected(ctx, affectedpeers.Change{ChangedGroupIDs: []string{s.sourceGroupID}})
	assert.Contains(t, affected, s.sourcePeerID)
	assert.Contains(t, affected, s.routerGroupPeerID, "destination group must refresh when the source group changes")
	assert.Contains(t, affected, s.routerPeerID, "peer resource destination must refresh when the source group changes")

	affected = s.resolveChangeAffected(ctx, affectedpeers.Change{ChangedPeerIDs: []string{s.routerPeerID}})
	assert.Contains(t, affected, s.sourcePeerID, "source peers must refresh when a destination peer resource changes")
	assert.Contains(t, affected, s.routerPeerID)
}
