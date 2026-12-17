package types_test

import (
	"context"
	"net"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	nbdns "github.com/netbirdio/netbird/dns"
	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/posture"
	"github.com/netbirdio/netbird/management/server/types"
)

func userACLAccount() (*types.Account, map[string]struct{}) {
	peers := map[string]*nbpeer.Peer{
		"u1-peer-a":     {ID: "u1-peer-a", IP: netip.MustParseAddr("100.64.0.1"), Key: "key-1", UserID: "u1", Status: &nbpeer.PeerStatus{}},
		"u1-peer-b":     {ID: "u1-peer-b", IP: netip.MustParseAddr("100.64.0.2"), Key: "key-2", UserID: "u1", Status: &nbpeer.PeerStatus{}},
		"u2-peer":       {ID: "u2-peer", IP: netip.MustParseAddr("100.64.0.3"), Key: "key-3", UserID: "u2", Status: &nbpeer.PeerStatus{}},
		"other":         {ID: "other", IP: netip.MustParseAddr("100.64.0.4"), Key: "key-4", UserID: "u3", Status: &nbpeer.PeerStatus{}},
		"no-user":       {ID: "no-user", IP: netip.MustParseAddr("100.64.0.5"), Key: "key-5", Status: &nbpeer.PeerStatus{}},
		"group-peer":    {ID: "group-peer", IP: netip.MustParseAddr("100.64.0.6"), Key: "key-6", UserID: "u3", Status: &nbpeer.PeerStatus{}},
		"resource-peer": {ID: "resource-peer", IP: netip.MustParseAddr("100.64.0.7"), Key: "key-7", UserID: "u3", Status: &nbpeer.PeerStatus{}},
	}
	validated := make(map[string]struct{}, len(peers))
	for id := range peers {
		validated[id] = struct{}{}
	}

	account := &types.Account{
		Id:    "account",
		Peers: peers,
		Groups: map[string]*types.Group{
			"g-dst": {ID: "g-dst", Name: "Destination", Peers: []string{"u2-peer"}},
			"g-src": {ID: "g-src", Name: "Source", Peers: []string{"u1-peer-a"}},
			"g-grp": {ID: "g-grp", Name: "Group source", Peers: []string{"group-peer"}},
		},
		Network: &types.Network{
			Identifier: "net-user-acl",
			Net:        net.IPNet{IP: net.IPv4(100, 64, 0, 0).To4(), Mask: net.CIDRMask(16, 32)},
			Serial:     1,
		},
		DNSSettings: types.DNSSettings{},
		Settings:    &types.Settings{},
	}
	return account, validated
}

func userScopedPolicy(rule *types.PolicyRule) []*types.Policy {
	return []*types.Policy{{
		ID:      "policy-user-acl",
		Name:    "User ACL",
		Enabled: true,
		Rules:   []*types.PolicyRule{rule},
	}}
}

func builtNetworkMapPeerIDs(t *testing.T, account *types.Account, validated map[string]struct{}, peerID string) map[string]struct{} {
	t.Helper()

	nm := account.GetPeerNetworkMapFromComponents(context.Background(), peerID, nbdns.CustomZone{}, nil, validated, account.GetResourcePoliciesMap(), account.GetResourceRoutersMap(), nil, account.GetActiveGroupUsers())
	require.NotNil(t, nm)

	ids := make(map[string]struct{}, len(nm.Peers))
	for _, peer := range nm.Peers {
		ids[peer.ID] = struct{}{}
	}
	return ids
}

func requirePeerInMap(t *testing.T, ids map[string]struct{}, peerID string, msg string) {
	t.Helper()
	assert.Contains(t, ids, peerID, msg)
}

func requirePeerNotInMap(t *testing.T, ids map[string]struct{}, peerID string, msg string) {
	t.Helper()
	assert.NotContains(t, ids, peerID, msg)
}

func TestNetworkMapComponents_UserSourceRule(t *testing.T) {
	account, validated := userACLAccount()
	account.Policies = userScopedPolicy(&types.PolicyRule{
		ID:            "rule-user-src",
		Name:          "User sources",
		Enabled:       true,
		Action:        types.PolicyTrafficActionAccept,
		Protocol:      types.PolicyRuleProtocolALL,
		SourcesUsers:  []string{"u1"},
		Destinations:  []string{"g-dst"},
		Bidirectional: false,
	})

	ids := builtNetworkMapPeerIDs(t, account, validated, "u1-peer-a")
	requirePeerInMap(t, ids, "u2-peer", "group destination should be reachable")
	requirePeerNotInMap(t, ids, "other", "peers owned by other users must be excluded")
	requirePeerNotInMap(t, ids, "no-user", "peers without a user must be excluded")

	// A device registered by the same user after the first build is covered on
	// the next build, because resolution runs per network map.
	account.Peers["u1-peer-new"] = &nbpeer.Peer{ID: "u1-peer-new", IP: netip.MustParseAddr("100.64.0.8"), Key: "key-8", UserID: "u1", Status: &nbpeer.PeerStatus{}}
	validated["u1-peer-new"] = struct{}{}

	ids = builtNetworkMapPeerIDs(t, account, validated, "u1-peer-new")
	requirePeerInMap(t, ids, "u2-peer", "a new peer of the source user should be resolved on the next build")

	ids = builtNetworkMapPeerIDs(t, account, validated, "u2-peer")
	requirePeerInMap(t, ids, "u1-peer-a", "destination should see existing peers of the source user")
	requirePeerInMap(t, ids, "u1-peer-new", "destination should see a newly registered peer of the source user")
	requirePeerNotInMap(t, ids, "other", "destination must not see peers of other users")
}

func TestNetworkMapComponents_UserDestinationRule(t *testing.T) {
	account, validated := userACLAccount()
	account.Policies = userScopedPolicy(&types.PolicyRule{
		ID:                "rule-user-dst",
		Name:              "User destinations",
		Enabled:           true,
		Action:            types.PolicyTrafficActionAccept,
		Protocol:          types.PolicyRuleProtocolALL,
		Sources:           []string{"g-src"},
		DestinationsUsers: []string{"u2"},
		Bidirectional:     false,
	})

	ids := builtNetworkMapPeerIDs(t, account, validated, "u1-peer-a")
	requirePeerInMap(t, ids, "u2-peer", "peer owned by the destination user should be reachable")
	requirePeerNotInMap(t, ids, "other", "peers owned by other users must be excluded")
	requirePeerNotInMap(t, ids, "no-user", "peers without a user must be excluded")
}

func TestNetworkMapComponents_EmptyUserIDNeverMatches(t *testing.T) {
	account, validated := userACLAccount()
	account.Policies = userScopedPolicy(&types.PolicyRule{
		ID:           "rule-user-src",
		Name:         "User sources",
		Enabled:      true,
		Action:       types.PolicyTrafficActionAccept,
		Protocol:     types.PolicyRuleProtocolALL,
		SourcesUsers: []string{"u1"},
		Destinations: []string{"g-dst"},
	})

	ids := builtNetworkMapPeerIDs(t, account, validated, "no-user")
	requirePeerNotInMap(t, ids, "u2-peer", "an ownerless source must not match a user list")

	// Even an explicit empty string in the user list never matches an ownerless peer.
	account.Policies = userScopedPolicy(&types.PolicyRule{
		ID:                "rule-empty-user",
		Name:              "Empty user id",
		Enabled:           true,
		Action:            types.PolicyTrafficActionAccept,
		Protocol:          types.PolicyRuleProtocolALL,
		Sources:           []string{"g-src"},
		DestinationsUsers: []string{""},
	})

	ids = builtNetworkMapPeerIDs(t, account, validated, "u1-peer-a")
	requirePeerNotInMap(t, ids, "no-user", "an ownerless peer must not match an empty user ID")
	requirePeerNotInMap(t, ids, "u2-peer", "an empty user ID must not match any peer")
}

func TestNetworkMapComponents_UnionDimensions(t *testing.T) {
	t.Run("groups and users", func(t *testing.T) {
		account, validated := userACLAccount()
		account.Policies = userScopedPolicy(&types.PolicyRule{
			ID:            "rule-union-gu",
			Name:          "Groups plus users",
			Enabled:       true,
			Action:        types.PolicyTrafficActionAccept,
			Protocol:      types.PolicyRuleProtocolALL,
			Sources:       []string{"g-grp"},
			SourcesUsers:  []string{"u1"},
			Destinations:  []string{"g-dst"},
			Bidirectional: false,
		})

		ids := builtNetworkMapPeerIDs(t, account, validated, "u2-peer")
		requirePeerInMap(t, ids, "group-peer", "group member should be admitted")
		requirePeerInMap(t, ids, "u1-peer-a", "peer owned by the selected user should be admitted")
		requirePeerInMap(t, ids, "u1-peer-b", "every peer of the selected user should be admitted")
		requirePeerNotInMap(t, ids, "other", "unrelated peers must stay excluded")
	})

	t.Run("users and peer resource", func(t *testing.T) {
		account, validated := userACLAccount()
		account.Policies = userScopedPolicy(&types.PolicyRule{
			ID:             "rule-union-ur",
			Name:           "Users plus peer resource",
			Enabled:        true,
			Action:         types.PolicyTrafficActionAccept,
			Protocol:       types.PolicyRuleProtocolALL,
			SourcesUsers:   []string{"u1"},
			SourceResource: types.Resource{ID: "resource-peer", Type: types.ResourceTypePeer},
			Destinations:   []string{"g-dst"},
			Bidirectional:  false,
		})

		ids := builtNetworkMapPeerIDs(t, account, validated, "u2-peer")
		requirePeerInMap(t, ids, "u1-peer-a", "peer owned by the selected user should be admitted")
		requirePeerInMap(t, ids, "resource-peer", "the selected peer resource should be admitted")
		requirePeerNotInMap(t, ids, "group-peer", "a peer in no selected dimension must stay excluded")

		ids = builtNetworkMapPeerIDs(t, account, validated, "resource-peer")
		requirePeerInMap(t, ids, "u2-peer", "the peer resource should reach the destinations")
	})

	t.Run("peer resource and groups", func(t *testing.T) {
		account, validated := userACLAccount()
		account.Policies = userScopedPolicy(&types.PolicyRule{
			ID:                  "rule-union-gr",
			Name:                "Peer resource plus groups",
			Enabled:             true,
			Action:              types.PolicyTrafficActionAccept,
			Protocol:            types.PolicyRuleProtocolALL,
			Sources:             []string{"g-grp"},
			SourcesUsers:        []string{"u1"},
			SourceResource:      types.Resource{ID: "resource-peer", Type: types.ResourceTypePeer},
			DestinationsUsers:   []string{"u2"},
			DestinationResource: types.Resource{ID: "u2-peer", Type: types.ResourceTypePeer},
			Bidirectional:       false,
		})

		ids := builtNetworkMapPeerIDs(t, account, validated, "u2-peer")
		requirePeerInMap(t, ids, "group-peer", "group member should be admitted alongside the peer resource")
		requirePeerInMap(t, ids, "u1-peer-a", "user peer should be admitted alongside the peer resource")
		requirePeerInMap(t, ids, "resource-peer", "peer resource should be admitted alongside groups and users")
	})
}

func TestNetworkMapComponents_UserSourceRulePostureChecks(t *testing.T) {
	account, validated := userACLAccount()
	account.Peers["u1-peer-failing"] = &nbpeer.Peer{
		ID:     "u1-peer-failing",
		IP:     netip.MustParseAddr("100.64.0.9"),
		Key:    "key-9",
		UserID: "u1",
		Status: &nbpeer.PeerStatus{},
		Meta:   nbpeer.PeerSystemMeta{WtVersion: "0.1.0"},
	}
	validated["u1-peer-failing"] = struct{}{}
	account.Peers["u1-peer-a"].Meta.WtVersion = "1.0.0"
	account.Peers["u1-peer-b"].Meta.WtVersion = "1.0.0"
	account.PostureChecks = []*posture.Checks{{
		ID:   "pc-version",
		Name: "Min version",
		Checks: posture.ChecksDefinition{
			NBVersionCheck: &posture.NBVersionCheck{MinVersion: "0.50.0"},
		},
	}}
	policy := &types.Policy{
		ID:                  "policy-user-posture",
		Name:                "User source posture",
		Enabled:             true,
		SourcePostureChecks: []string{"pc-version"},
		Rules: []*types.PolicyRule{{
			ID:            "rule-user-posture",
			Name:          "User sources with posture",
			Enabled:       true,
			Action:        types.PolicyTrafficActionAccept,
			Protocol:      types.PolicyRuleProtocolALL,
			SourcesUsers:  []string{"u1"},
			Destinations:  []string{"g-dst"},
			Bidirectional: false,
		}},
	}
	account.Policies = []*types.Policy{policy}

	ids := builtNetworkMapPeerIDs(t, account, validated, "u2-peer")
	requirePeerInMap(t, ids, "u1-peer-a", "source user peer passing posture should be admitted")
	requirePeerInMap(t, ids, "u1-peer-b", "source user peer passing posture should be admitted")
	requirePeerNotInMap(t, ids, "u1-peer-failing", "source user peer failing posture must be excluded")

	// The failing source peer itself must not get access through the policy.
	ids = builtNetworkMapPeerIDs(t, account, validated, "u1-peer-failing")
	requirePeerNotInMap(t, ids, "u2-peer", "failing source peer must not reach the destination")
}

func TestNetworkMapComponents_UserSourceRuleNetworkResource(t *testing.T) {
	account := createComponentTestAccount()
	rule := account.Policies[1].Rules[0]
	rule.Sources = nil
	rule.SourcesUsers = []string{"user-1"}
	account.Groups["group-src"].Peers = append(account.Groups["group-src"].Peers, "peer-dst-1")
	validated := allPeersValidated(account)

	hasResourceRoute := func(peerID string) bool {
		nm := account.GetPeerNetworkMapFromComponents(context.Background(), peerID, nbdns.CustomZone{}, nil, validated, account.GetResourcePoliciesMap(), account.GetResourceRoutersMap(), nil, account.GetActiveGroupUsers())
		require.NotNil(t, nm)
		for _, r := range nm.Routes {
			if r.Network.String() == "10.200.0.1/32" {
				return true
			}
		}
		return false
	}

	assert.True(t, hasResourceRoute("peer-src-1"), "a peer owned by the source user should reach the resource")
	assert.False(t, hasResourceRoute("peer-dst-1"), "a group member owned by another user must not reach the resource via the user rule")

	routerNM := account.GetPeerNetworkMapFromComponents(context.Background(), "peer-router-1", nbdns.CustomZone{}, nil, validated, account.GetResourcePoliciesMap(), account.GetResourceRoutersMap(), nil, account.GetActiveGroupUsers())
	require.NotNil(t, routerNM)
	ids := make(map[string]struct{}, len(routerNM.Peers))
	for _, p := range routerNM.Peers {
		ids[p.ID] = struct{}{}
	}
	assert.Contains(t, ids, "peer-src-1", "router should connect to the source user's peers")
	assert.NotContains(t, ids, "peer-dst-1", "router must not connect to peers outside the user list")
}
