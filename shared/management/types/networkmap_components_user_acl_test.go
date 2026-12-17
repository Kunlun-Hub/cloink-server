package types_test

import (
	"context"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/shared/management/networkmap/nmdata"
	"github.com/netbirdio/netbird/shared/management/types"
)

func userACLComponents() *types.NetworkMapComponents {
	peer := func(id, userID string, host byte) *nmdata.Peer {
		return &nmdata.Peer{
			ID:     id,
			Key:    "key-" + id,
			IP:     netip.AddrFrom4([4]byte{100, 64, 0, host}),
			UserID: userID,
		}
	}
	return &types.NetworkMapComponents{
		PeerID:          "peer-a",
		Network:         &nmdata.Network{},
		AccountSettings: &nmdata.AccountSettingsInfo{},
		DNSSettings:     &nmdata.DNSSettings{},
		Peers: map[string]*nmdata.Peer{
			"peer-a":      peer("peer-a", "user-1", 1),
			"peer-b":      peer("peer-b", "user-9", 2),
			"peer-c":      peer("peer-c", "user-8", 3),
			"peer-d":      peer("peer-d", "user-7", 4),
			"peer-e":      peer("peer-e", "user-9", 5),
			"peer-f":      peer("peer-f", "user-6", 6),
			"peer-nouser": peer("peer-nouser", "", 7),
		},
		Groups: map[string]*nmdata.Group{
			"g-src": {ID: "g-src", Name: "src", Peers: []string{"peer-c"}},
			"g-dst": {ID: "g-dst", Name: "dst", Peers: []string{"peer-d"}},
		},
		Policies: []*nmdata.Policy{{
			ID: "policy-user-acl", PublicID: "pol-1", Enabled: true,
			Rules: []*nmdata.PolicyRule{{
				ID:                  "rule-user-acl",
				Enabled:             true,
				Action:              string(types.PolicyTrafficActionAccept),
				Protocol:            string(types.PolicyRuleProtocolALL),
				Bidirectional:       false,
				Sources:             []string{"g-src"},
				SourcesUsers:        []string{"user-1"},
				SourceResource:      nmdata.Resource{ID: "peer-b", Type: string(types.ResourceTypePeer)},
				Destinations:        []string{"g-dst"},
				DestinationsUsers:   []string{"user-6"},
				DestinationResource: nmdata.Resource{ID: "peer-e", Type: string(types.ResourceTypePeer)},
			}},
		}},
	}
}

func calculatedPeerSet(t *testing.T, c *types.NetworkMapComponents, peerID string) map[string]struct{} {
	t.Helper()
	c.PeerID = peerID
	nm := c.Calculate(context.Background())
	require.NotNil(t, nm)
	ids := make(map[string]struct{}, len(nm.Peers))
	for _, p := range nm.Peers {
		ids[p.ID] = struct{}{}
	}
	return ids
}

func TestNetworkMapComponents_UserACLUnionAndPosture(t *testing.T) {
	c := userACLComponents()

	sourcePeers := calculatedPeerSet(t, c, "peer-a")
	assert.Contains(t, sourcePeers, "peer-d", "group destination admitted")
	assert.Contains(t, sourcePeers, "peer-e", "destination peer resource admitted")
	assert.Contains(t, sourcePeers, "peer-f", "destination user's peer admitted")
	assert.NotContains(t, sourcePeers, "peer-nouser", "ownerless peer is not admitted")

	destPeers := calculatedPeerSet(t, c, "peer-d")
	assert.Contains(t, destPeers, "peer-a", "source user's peer admitted")
	assert.Contains(t, destPeers, "peer-b", "source peer resource admitted")
	assert.Contains(t, destPeers, "peer-c", "source group member admitted")
	assert.NotContains(t, destPeers, "peer-nouser", "ownerless peer is not admitted")

	userDestPeers := calculatedPeerSet(t, c, "peer-f")
	assert.Contains(t, userDestPeers, "peer-a")
	assert.Contains(t, userDestPeers, "peer-b")
	assert.Contains(t, userDestPeers, "peer-c")

	ownerlessPeers := calculatedPeerSet(t, c, "peer-nouser")
	assert.Empty(t, ownerlessPeers, "an ownerless peer matches neither side")

	// Source posture checks still gate user- and group-resolved peers.
	policy := c.Policies[0]
	policy.SourcePostureChecks = []string{"pc-1"}
	c.PostureFailedPeers = map[string]map[string]struct{}{"pc-1": {"peer-c": {}}}
	posturePeers := calculatedPeerSet(t, c, "peer-d")
	assert.Contains(t, posturePeers, "peer-a")
	assert.Contains(t, posturePeers, "peer-b")
	assert.NotContains(t, posturePeers, "peer-c", "failing source group peer excluded")

	c.PostureFailedPeers = map[string]map[string]struct{}{"pc-1": {"peer-a": {}}}
	posturePeers = calculatedPeerSet(t, c, "peer-d")
	assert.NotContains(t, posturePeers, "peer-a", "failing source user peer excluded")
	assert.Contains(t, posturePeers, "peer-b", "passing source resource peer kept")
}
