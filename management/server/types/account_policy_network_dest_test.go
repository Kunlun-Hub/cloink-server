package types

import (
	"context"
	"net"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	nbdns "github.com/netbirdio/netbird/dns"
	resourceTypes "github.com/netbirdio/netbird/management/server/networks/resources/types"
	routerTypes "github.com/netbirdio/netbird/management/server/networks/routers/types"
	networkTypes "github.com/netbirdio/netbird/management/server/networks/types"
	nbpeer "github.com/netbirdio/netbird/management/server/peer"
)

func networkDestinationTestAccount() *Account {
	return &Account{
		NetworkResources: []*resourceTypes.NetworkResource{
			{ID: "res-1", NetworkID: "net-1", Enabled: true},
			{ID: "res-2", NetworkID: "net-2", Enabled: true},
			{ID: "res-3", NetworkID: "net-1", Enabled: false},
		},
		Policies: []*Policy{
			{
				ID: "pol-net", Enabled: true,
				Rules: []*PolicyRule{{
					Enabled:             true,
					DestinationNetworks: []string{"net-1", "net-2"},
				}},
			},
			{
				ID: "pol-res", Enabled: true,
				Rules: []*PolicyRule{{
					Enabled:              true,
					DestinationResources: []Resource{{ID: "res-1", Type: ResourceTypeHost}},
				}},
			},
			{
				ID: "pol-mixed", Enabled: true,
				Rules: []*PolicyRule{{
					Enabled:              true,
					DestinationNetworks:  []string{"net-1"},
					DestinationResources: []Resource{{ID: "res-2", Type: ResourceTypeSubnet}},
				}},
			},
			{
				ID: "pol-off", Enabled: false,
				Rules: []*PolicyRule{{
					Enabled:             true,
					DestinationNetworks: []string{"net-1"},
				}},
			},
			{
				ID: "pol-rule-off", Enabled: true,
				Rules: []*PolicyRule{{
					Enabled:             false,
					DestinationNetworks: []string{"net-1"},
				}},
			},
		},
	}
}

func policyIDs(policies []*Policy) []string {
	ids := make([]string, 0, len(policies))
	for _, policy := range policies {
		ids = append(ids, policy.ID)
	}
	return ids
}

func TestGetPoliciesForNetworkResource_NetworkAndResourceTargets(t *testing.T) {
	account := networkDestinationTestAccount()

	assert.ElementsMatch(t, []string{"pol-net", "pol-res", "pol-mixed"}, policyIDs(account.GetPoliciesForNetworkResource("res-1")),
		"res-1 is covered by network net-1 and the explicit DestinationResources entry")
	assert.ElementsMatch(t, []string{"pol-net", "pol-mixed"}, policyIDs(account.GetPoliciesForNetworkResource("res-2")),
		"res-2 is covered by network net-2 and the mixed policy's DestinationResources")
	assert.ElementsMatch(t, []string{"pol-net", "pol-mixed"}, policyIDs(account.GetPoliciesForNetworkResource("res-3")),
		"disabled resources still resolve policies through the helper; GetResourcePoliciesMap filters them")

	policyMap := account.GetResourcePoliciesMap()
	assert.NotContains(t, policyMap, "res-3", "disabled resources are omitted from the resource policies map")
	assert.ElementsMatch(t, []string{"pol-net", "pol-res", "pol-mixed"}, policyIDs(policyMap["res-1"]))
	assert.ElementsMatch(t, []string{"pol-net", "pol-mixed"}, policyIDs(policyMap["res-2"]))

	// A resource created in a selected network later is picked up automatically.
	account.NetworkResources = append(account.NetworkResources, &resourceTypes.NetworkResource{
		ID: "res-new", NetworkID: "net-2", Enabled: true,
	})
	assert.ElementsMatch(t, []string{"pol-net"}, policyIDs(account.GetPoliciesForNetworkResource("res-new")),
		"new resources in a selected network are targeted dynamically")
	policyMap = account.GetResourcePoliciesMap()
	assert.ElementsMatch(t, []string{"pol-net"}, policyIDs(policyMap["res-new"]))
}

func TestGetPoliciesAppliedInNetwork_IncludesNetworkTargets(t *testing.T) {
	account := &Account{
		Policies: []*Policy{{
			ID: "pol-empty-net", Enabled: true,
			Rules: []*PolicyRule{{
				Enabled:             true,
				DestinationNetworks: []string{"net-empty"},
			}},
		}},
	}
	require.ElementsMatch(t, []string{"pol-empty-net"}, account.GetPoliciesAppliedInNetwork("net-empty"),
		"a network-targeted policy must be listed even when the network has no resources yet")
	assert.Empty(t, account.GetPoliciesAppliedInNetwork("other-net"))
}

func TestPolicyRule_CopyAndEqualDestinationTargets(t *testing.T) {
	rule := &PolicyRule{
		ID:                   "rule-1",
		DestinationNetworks:  []string{"net-1", "net-2"},
		DestinationResources: []Resource{{ID: "res-1", Type: ResourceTypeHost}},
	}
	copied := rule.Copy()
	require.True(t, rule.Equal(copied))

	copied.DestinationNetworks[0] = "mutated"
	assert.False(t, rule.Equal(copied), "Equal must compare DestinationNetworks")
	copied.DestinationNetworks[0] = "net-1"
	require.True(t, rule.Equal(copied))

	copied.DestinationResources = append(copied.DestinationResources, Resource{ID: "res-2", Type: ResourceTypeSubnet})
	assert.False(t, rule.Equal(copied), "Equal must compare DestinationResources")
}

// The account-side network map builder must expand network-targeted policies
// through Account.GetResourcePoliciesMap and the shared components path.
func TestAccountNetworkMap_NetworkDestinationPolicy(t *testing.T) {
	ctx := context.Background()
	account := &Account{
		Id:          "accountID",
		Settings:    &Settings{},
		DNSSettings: DNSSettings{},
		Network: &Network{
			Identifier: "net-dest-account",
			Net:        net.IPNet{IP: net.IP{100, 64, 0, 0}, Mask: net.CIDRMask(16, 32)},
		},
		Peers: map[string]*nbpeer.Peer{
			"peer-S": {ID: "peer-S", AccountID: "accountID", Key: "peer-S-key", IP: netip.MustParseAddr("100.64.0.2")},
			"peer-R": {ID: "peer-R", AccountID: "accountID", Key: "peer-R-key", IP: netip.MustParseAddr("100.64.0.1")},
			"peer-O": {ID: "peer-O", AccountID: "accountID", Key: "peer-O-key", IP: netip.MustParseAddr("100.64.0.3")},
		},
		Groups: map[string]*Group{
			"g-src":  {ID: "g-src", Name: "sources", Peers: []string{"peer-S"}},
			"g-rout": {ID: "g-rout", Name: "routers", Peers: []string{"peer-R"}},
		},
		Networks: []*networkTypes.Network{{ID: "net-1", AccountID: "accountID", Name: "headquarters", PublicID: "pub-net-1"}},
		NetworkResources: []*resourceTypes.NetworkResource{{
			ID: "res-1", NetworkID: "net-1", AccountID: "accountID", Name: "res1",
			Type: resourceTypes.Subnet, Prefix: netip.MustParsePrefix("10.20.0.0/24"), Enabled: true,
		}},
		NetworkRouters: []*routerTypes.NetworkRouter{{
			ID: "router-1", NetworkID: "net-1", AccountID: "accountID", Peer: "peer-R",
			Masquerade: true, Metric: 9999, Enabled: true,
		}},
		Policies: []*Policy{{
			ID: "pol-net", Enabled: true,
			Rules: []*PolicyRule{{
				Enabled:             true,
				Sources:             []string{"g-src"},
				DestinationNetworks: []string{"net-1"},
				Action:              PolicyTrafficActionAccept,
				Protocol:            PolicyRuleProtocolALL,
			}},
		}},
	}
	validated := map[string]struct{}{"peer-S": {}, "peer-R": {}, "peer-O": {}}

	sourceNM := account.GetPeerNetworkMapFromComponents(ctx, "peer-S", nbdns.CustomZone{}, nil, validated,
		account.GetResourcePoliciesMap(), account.GetResourceRoutersMap(), nil, nil)
	require.NotNil(t, sourceNM)
	sourceRoutes := 0
	for _, route := range sourceNM.Routes {
		if route.Network.String() == "10.20.0.0/24" {
			sourceRoutes++
		}
	}
	assert.Equal(t, 1, sourceRoutes, "source peer must receive the route for the network resource")

	otherNM := account.GetPeerNetworkMapFromComponents(ctx, "peer-O", nbdns.CustomZone{}, nil, validated,
		account.GetResourcePoliciesMap(), account.GetResourceRoutersMap(), nil, nil)
	require.NotNil(t, otherNM)
	for _, route := range otherNM.Routes {
		assert.NotEqual(t, "10.20.0.0/24", route.Network.String(), "unrelated peer must not receive the route")
	}
}
