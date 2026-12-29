package server

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	resourceTypes "github.com/netbirdio/netbird/management/server/networks/resources/types"
	networkTypes "github.com/netbirdio/netbird/management/server/networks/types"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/shared/management/status"
)

type policyDestinationTestEnv struct {
	manager      *DefaultAccountManager
	accountID    string
	userID       string
	otherAccount string
	otherUserID  string
	networkA     string
	networkB     string
	otherNetwork string
	resourceA    string
	resourceB    string
	resourceC    string
	otherRes     string
	peerID       string
	otherPeerID  string
}

func setupPolicyDestinationTestEnv(t *testing.T) policyDestinationTestEnv {
	t.Helper()
	ctx := context.Background()

	manager, _, err := createManager(t)
	require.NoError(t, err)

	account, err := createAccount(manager, "policy_dest_account", "owner", "")
	require.NoError(t, err)
	otherAccount, err := createAccount(manager, "policy_dest_other_account", "other-owner", "")
	require.NoError(t, err)

	users, err := manager.Store.GetAccountUsers(ctx, store.LockingStrengthNone, account.Id)
	require.NoError(t, err)
	require.NotEmpty(t, users)
	otherUsers, err := manager.Store.GetAccountUsers(ctx, store.LockingStrengthNone, otherAccount.Id)
	require.NoError(t, err)
	require.NotEmpty(t, otherUsers)

	env := policyDestinationTestEnv{
		manager:      manager,
		accountID:    account.Id,
		userID:       users[0].Id,
		otherAccount: otherAccount.Id,
		otherUserID:  otherUsers[0].Id,
		networkA:     "net-a",
		networkB:     "net-b",
		otherNetwork: "net-other",
		resourceA:    "res-a",
		resourceB:    "res-b",
		resourceC:    "res-c",
		otherRes:     "res-other",
	}

	for _, network := range []*networkTypes.Network{
		{ID: env.networkA, AccountID: env.accountID, Name: "network-a", PublicID: "pub-" + env.networkA},
		{ID: env.networkB, AccountID: env.accountID, Name: "network-b", PublicID: "pub-" + env.networkB},
		{ID: env.otherNetwork, AccountID: env.otherAccount, Name: "network-other", PublicID: "pub-" + env.otherNetwork},
	} {
		require.NoError(t, manager.Store.SaveNetwork(ctx, network))
	}

	require.NoError(t, manager.CreateGroup(ctx, env.accountID, env.userID, &types.Group{ID: "group-1", Name: "group-1"}))

	setupKey, err := manager.CreateSetupKey(ctx, env.accountID, "policy-dest-key", types.SetupKeyReusable, time.Hour, nil, 999, env.userID, false, false)
	require.NoError(t, err)
	env.peerID = addPeerToAccount(t, manager, env.accountID, setupKey.Key).ID
	otherSetupKey, err := manager.CreateSetupKey(ctx, env.otherAccount, "policy-dest-other-key", types.SetupKeyReusable, time.Hour, nil, 999, env.otherUserID, false, false)
	require.NoError(t, err)
	env.otherPeerID = addPeerToAccount(t, manager, env.otherAccount, otherSetupKey.Key).ID

	for _, resource := range []*resourceTypes.NetworkResource{
		{ID: env.resourceA, NetworkID: env.networkA, AccountID: env.accountID, Name: "res-a", Type: resourceTypes.Host, Enabled: true},
		{ID: env.resourceB, NetworkID: env.networkB, AccountID: env.accountID, Name: "res-b", Type: resourceTypes.Subnet, Enabled: true},
		{ID: env.resourceC, NetworkID: env.networkA, AccountID: env.accountID, Name: "res-c", Type: resourceTypes.Domain, Enabled: true},
		{ID: env.otherRes, NetworkID: env.otherNetwork, AccountID: env.otherAccount, Name: "res-other", Type: resourceTypes.Host, Enabled: true},
	} {
		require.NoError(t, manager.Store.SaveNetworkResource(ctx, resource))
	}

	return env
}

func destinationPolicy(rules ...*types.PolicyRule) *types.Policy {
	return &types.Policy{
		Name:    "Destination policy",
		Enabled: true,
		Rules:   rules,
	}
}

func sourceRule() *types.PolicyRule {
	return &types.PolicyRule{
		Name:          "rule",
		Enabled:       true,
		Action:        types.PolicyTrafficActionAccept,
		Protocol:      types.PolicyRuleProtocolALL,
		Sources:       []string{},
		Bidirectional: false,
	}
}

// A rule may combine DestinationNetworks and DestinationResources; both lists are
// deduplicated and persisted. CLOINK: policy-network-dest.
func TestSavePolicy_DestinationNetworksAndResourcesDeduped(t *testing.T) {
	env := setupPolicyDestinationTestEnv(t)
	ctx := context.Background()

	rule := sourceRule()
	rule.DestinationNetworks = []string{env.networkA, env.networkB, env.networkA}
	rule.DestinationResources = []types.Resource{
		{ID: env.resourceA, Type: types.ResourceTypeHost},
		{ID: env.resourceB, Type: types.ResourceTypeSubnet},
		{ID: env.resourceA, Type: types.ResourceTypeHost},
	}
	// A legacy single resource target can coexist as part of the union too.
	rule.DestinationResource = types.Resource{ID: env.resourceC, Type: types.ResourceTypeDomain}

	policy, err := env.manager.SavePolicy(ctx, env.accountID, env.userID, destinationPolicy(rule), true)
	require.NoError(t, err)

	stored, err := env.manager.GetPolicy(ctx, env.accountID, policy.ID, env.userID)
	require.NoError(t, err)
	require.Len(t, stored.Rules, 1)
	assert.Equal(t, []string{env.networkA, env.networkB}, stored.Rules[0].DestinationNetworks)
	assert.Equal(t, []types.Resource{
		{ID: env.resourceA, Type: types.ResourceTypeHost},
		{ID: env.resourceB, Type: types.ResourceTypeSubnet},
	}, stored.Rules[0].DestinationResources)
	assert.Equal(t, types.Resource{ID: env.resourceC, Type: types.ResourceTypeDomain}, stored.Rules[0].DestinationResource,
		"legacy DestinationResource stays intact")

	// Updating replaces the target lists rather than appending.
	update := stored.Copy()
	update.Rules[0].DestinationNetworks = []string{env.networkB, env.networkB}
	update.Rules[0].DestinationResources = []types.Resource{{ID: env.resourceB, Type: types.ResourceTypeSubnet}}
	update.Rules[0].DestinationResource = types.Resource{}
	updated, err := env.manager.SavePolicy(ctx, env.accountID, env.userID, update, false)
	require.NoError(t, err)
	require.Len(t, updated.Rules, 1)
	assert.Equal(t, []string{env.networkB}, updated.Rules[0].DestinationNetworks)
	assert.Equal(t, []types.Resource{{ID: env.resourceB, Type: types.ResourceTypeSubnet}}, updated.Rules[0].DestinationResources)
	assert.Equal(t, types.Resource{}, updated.Rules[0].DestinationResource)
}

func TestSavePolicy_DestinationTargetsRejectUnknownAndCrossAccount(t *testing.T) {
	env := setupPolicyDestinationTestEnv(t)
	ctx := context.Background()

	tests := []struct {
		name      string
		mutate    func(*types.PolicyRule)
		wantError string
	}{
		{
			name: "unknown network",
			mutate: func(r *types.PolicyRule) {
				r.DestinationNetworks = []string{"missing-network"}
			},
			wantError: "invalid destination network ID: missing-network",
		},
		{
			name: "cross-account network",
			mutate: func(r *types.PolicyRule) {
				r.DestinationNetworks = []string{env.otherNetwork}
			},
			wantError: "invalid destination network ID: " + env.otherNetwork,
		},
		{
			name: "unknown resource",
			mutate: func(r *types.PolicyRule) {
				r.DestinationResources = []types.Resource{{ID: "missing-resource", Type: types.ResourceTypeHost}}
			},
			wantError: "invalid destination resource ID: missing-resource",
		},
		{
			name: "cross-account resource",
			mutate: func(r *types.PolicyRule) {
				r.DestinationResources = []types.Resource{{ID: env.otherRes, Type: types.ResourceTypeHost}}
			},
			wantError: "invalid destination resource ID: " + env.otherRes,
		},
		{
			name: "wrong resource type",
			mutate: func(r *types.PolicyRule) {
				r.DestinationResources = []types.Resource{{ID: env.resourceA, Type: types.ResourceTypeSubnet}}
			},
			wantError: "invalid destination resource type",
		},
		{
			name: "peer type in resource list",
			mutate: func(r *types.PolicyRule) {
				r.DestinationResources = []types.Resource{{ID: env.resourceA, Type: types.ResourceTypePeer}}
			},
			wantError: "invalid destination resource ID: " + env.resourceA,
		},
		{
			name: "network target with destination groups",
			mutate: func(r *types.PolicyRule) {
				r.DestinationNetworks = []string{env.networkA}
				r.Destinations = []string{"group-1"}
			},
			wantError: "cannot be combined",
		},
		{
			name: "resource list target with destination users",
			mutate: func(r *types.PolicyRule) {
				r.DestinationResources = []types.Resource{{ID: env.resourceA, Type: types.ResourceTypeHost}}
				r.DestinationsUsers = []string{env.userID}
			},
			wantError: "cannot be combined",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rule := sourceRule()
			tt.mutate(rule)
			_, err := env.manager.SavePolicy(ctx, env.accountID, env.userID, destinationPolicy(rule), true)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.wantError)
			_, ok := status.FromError(err)
			assert.True(t, ok, "validation errors must be typed status errors")
		})
	}
}

// Peer-typed entries in DestinationResources do not trigger the non-peer
// exclusivity: they union with destination groups and users and are validated
// against the account's peers. CLOINK: policy-network-dest.
func TestSavePolicy_DestinationResourcesPeerResourcesUnion(t *testing.T) {
	env := setupPolicyDestinationTestEnv(t)
	ctx := context.Background()

	rule := sourceRule()
	rule.Sources = []string{"group-1"}
	rule.Destinations = []string{"group-1"}
	rule.DestinationsUsers = []string{env.userID}
	rule.DestinationResources = []types.Resource{
		{ID: env.peerID, Type: types.ResourceTypePeer},
		{ID: env.peerID, Type: types.ResourceTypePeer},
	}

	policy, err := env.manager.SavePolicy(ctx, env.accountID, env.userID, destinationPolicy(rule), true)
	require.NoError(t, err, "a peer resource list may union with destination groups and users")

	stored, err := env.manager.GetPolicy(ctx, env.accountID, policy.ID, env.userID)
	require.NoError(t, err)
	require.Len(t, stored.Rules, 1)
	assert.Equal(t, []types.Resource{{ID: env.peerID, Type: types.ResourceTypePeer}}, stored.Rules[0].DestinationResources)
	assert.Equal(t, []string{"group-1"}, stored.Rules[0].Destinations)
	assert.Equal(t, []string{env.userID}, stored.Rules[0].DestinationsUsers)

	// A mixed list containing a non-peer resource keeps the exclusivity.
	mixed := sourceRule()
	mixed.Sources = []string{"group-1"}
	mixed.Destinations = []string{"group-1"}
	mixed.DestinationResources = []types.Resource{
		{ID: env.peerID, Type: types.ResourceTypePeer},
		{ID: env.resourceA, Type: types.ResourceTypeHost},
	}
	_, err = env.manager.SavePolicy(ctx, env.accountID, env.userID, destinationPolicy(mixed), true)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "cannot be combined")
}

func TestSavePolicy_DestinationResourcesPeerMustBelongToAccount(t *testing.T) {
	env := setupPolicyDestinationTestEnv(t)
	ctx := context.Background()

	for _, tc := range []struct {
		name      string
		peerID    string
		wantError string
	}{
		{name: "unknown peer", peerID: "missing-peer", wantError: "invalid destination resource ID: missing-peer"},
		{name: "cross-account peer", peerID: env.otherPeerID, wantError: "invalid destination resource ID: " + env.otherPeerID},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rule := sourceRule()
			rule.DestinationResources = []types.Resource{{ID: tc.peerID, Type: types.ResourceTypePeer}}
			_, err := env.manager.SavePolicy(ctx, env.accountID, env.userID, destinationPolicy(rule), true)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.wantError)
			_, ok := status.FromError(err)
			assert.True(t, ok)
		})
	}
}
