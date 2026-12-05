package types_test

import (
	"context"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	nbdns "github.com/netbirdio/netbird/dns"
	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/types"
)

func userACLAccount() (*types.Account, map[string]struct{}) {
	peers := map[string]*nbpeer.Peer{
		"u1-peer-a": {ID: "u1-peer-a", IP: netip.MustParseAddr("100.64.0.1"), Key: "key-1", UserID: "u1"},
		"u1-peer-b": {ID: "u1-peer-b", IP: netip.MustParseAddr("100.64.0.2"), Key: "key-2", UserID: "u1"},
		"u2-peer":   {ID: "u2-peer", IP: netip.MustParseAddr("100.64.0.3"), Key: "key-3", UserID: "u2"},
		"other":     {ID: "other", IP: netip.MustParseAddr("100.64.0.4"), Key: "key-4", UserID: "u3"},
		"no-user":   {ID: "no-user", IP: netip.MustParseAddr("100.64.0.5"), Key: "key-5"},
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
			"g-src": {ID: "g-src", Name: "Source", Peers: []string{"u1-peer-a", "u1-peer-b"}},
		},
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

func builtNetworkMapPeerIPs(t *testing.T, account *types.Account, validated map[string]struct{}, peerID string) map[string]struct{} {
	t.Helper()

	nm := account.GetPeerNetworkMapFromComponents(context.Background(), peerID, nbdns.CustomZone{}, nil, validated, nil, nil, nil, nil)
	require.NotNil(t, nm)

	ips := make(map[string]struct{}, len(nm.FirewallRules))
	for _, rule := range nm.FirewallRules {
		ips[rule.PeerIP] = struct{}{}
	}
	return ips
}

func TestNetworkMapFromComponents_UserSourceRule(t *testing.T) {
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

	ips := builtNetworkMapPeerIPs(t, account, validated, "u1-peer-a")
	assert.Contains(t, ips, "100.64.0.3", "group destination should be reachable")
	assert.NotContains(t, ips, "100.64.0.4", "peers owned by other users must be excluded")
	assert.NotContains(t, ips, "100.64.0.5", "peers without a user must be excluded")

	// A device registered by the same user after the first build is covered on
	// the next build, because resolution runs per network map.
	account.Peers["u1-peer-new"] = &nbpeer.Peer{ID: "u1-peer-new", IP: netip.MustParseAddr("100.64.0.6"), Key: "key-6", UserID: "u1"}
	validated["u1-peer-new"] = struct{}{}

	ips = builtNetworkMapPeerIPs(t, account, validated, "u1-peer-new")
	assert.Contains(t, ips, "100.64.0.3", "a new peer of the source user should be resolved on the next build")
}

func TestNetworkMapFromComponents_UserDestinationRule(t *testing.T) {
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

	ips := builtNetworkMapPeerIPs(t, account, validated, "u1-peer-a")
	assert.Contains(t, ips, "100.64.0.3", "peer owned by the destination user should be reachable")
	assert.NotContains(t, ips, "100.64.0.4", "peers owned by other users must be excluded")
}

func TestNetworkMapFromComponents_EmptyUserIDNeverMatches(t *testing.T) {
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

	// The target peer has no user, so it is not in the source side even though
	// its own user list is empty.
	ips := builtNetworkMapPeerIPs(t, account, validated, "no-user")
	assert.NotContains(t, ips, "100.64.0.3", "an ownerless source must not match a user list")
}

func TestGetPeerConnectionResources_UserSourceRule(t *testing.T) {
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

	peers, fwRules, _, _, _, _ := account.GetPeerConnectionResources(context.Background(), account.Peers["u1-peer-a"], validated, nil)
	require.NotEmpty(t, fwRules)

	ips := make(map[string]struct{}, len(fwRules))
	for _, rule := range fwRules {
		ips[rule.PeerIP] = struct{}{}
	}
	assert.Contains(t, ips, "100.64.0.3")
	assert.NotContains(t, ips, "100.64.0.4")
	assert.NotContains(t, ips, "100.64.0.5")
	assert.NotEmpty(t, peers)
}
