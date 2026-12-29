package networkmap_test

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	goproto "google.golang.org/protobuf/proto"

	mgmtgrpc "github.com/netbirdio/netbird/management/internals/shared/grpc"
	"github.com/netbirdio/netbird/shared/management/networkmap"
	"github.com/netbirdio/netbird/shared/management/networkmap/nmdata"
	"github.com/netbirdio/netbird/shared/management/proto"
	"github.com/netbirdio/netbird/shared/management/types"
)

const destinationResourceCIDR = "10.200.0.0/24"

type networkDestinationFixture struct {
	components *types.NetworkMapComponents
	policy     *nmdata.Policy
	sourceKey  string
	routerKey  string
	otherKey   string
}

// buildNetworkDestinationFixture builds a routed network resource and a
// policy whose destination is the whole network (DestinationNetworks) with no
// DestinationResource or Destinations set, mirroring the server's internal
// model. The policy is attached only through ResourcePoliciesMap.
func buildNetworkDestinationFixture(t *testing.T) networkDestinationFixture {
	t.Helper()

	sourceKey := randomWgKey(t)
	routerKey := randomWgKey(t)
	otherKey := randomWgKey(t)

	peers := map[string]*nmdata.Peer{
		"peer-S": {
			ID: "peer-S", Key: sourceKey, DNSLabel: "source",
			IP:   netip.AddrFrom4([4]byte{100, 64, 0, 2}),
			Meta: nmdata.PeerSystemMeta{WtVersion: "0.40.0"},
		},
		"peer-R": {
			ID: "peer-R", Key: routerKey, DNSLabel: "router",
			IP:   netip.AddrFrom4([4]byte{100, 64, 0, 1}),
			Meta: nmdata.PeerSystemMeta{WtVersion: "0.40.0"},
		},
		"peer-O": {
			ID: "peer-O", Key: otherKey, DNSLabel: "other",
			IP:   netip.AddrFrom4([4]byte{100, 64, 0, 3}),
			Meta: nmdata.PeerSystemMeta{WtVersion: "0.40.0"},
		},
	}

	networkPolicy := &nmdata.Policy{
		ID: "pol-net", PublicID: "10", Enabled: true,
		Rules: []*nmdata.PolicyRule{{
			ID:                  "rule-net",
			Enabled:             true,
			Action:              string(types.PolicyTrafficActionAccept),
			Protocol:            string(types.PolicyRuleProtocolALL),
			Sources:             []string{"g-src"},
			DestinationNetworks: []string{"netid-1"},
		}},
	}

	c := &types.NetworkMapComponents{
		PeerID: "peer-S",
		Network: &nmdata.Network{
			Identifier: "net-dest",
			Net:        net.IPNet{IP: net.IP{100, 64, 0, 0}, Mask: net.CIDRMask(10, 32)},
			Serial:     1,
		},
		AccountSettings: &nmdata.AccountSettingsInfo{},
		DNSSettings:     &nmdata.DNSSettings{},
		Peers:           peers,
		Groups: map[string]*nmdata.Group{
			"g-src":     {PublicID: "1", Name: "sources", Peers: []string{"peer-S"}},
			"g-routers": {PublicID: "2", Name: "routers", Peers: []string{"peer-R"}},
		},
		NetworkResources: []*nmdata.NetworkResource{{
			ID: "res-1", NetworkID: "netid-1", PublicID: "100", Name: "res1",
			Type: "subnet", Prefix: netip.MustParsePrefix(destinationResourceCIDR), Enabled: true,
		}},
		RoutersMap: map[string]map[string]*nmdata.NetworkRouter{
			"netid-1": {"peer-R": {
				PublicID: "200", PeerGroups: []string{"g-routers"}, Metric: 9999, Enabled: true,
			}},
		},
		ResourcePoliciesMap: map[string][]*nmdata.Policy{
			"res-1": {networkPolicy},
		},
		NetworkXIDToPublicID: map[string]string{"netid-1": "1"},
	}

	return networkDestinationFixture{
		components: c,
		policy:     networkPolicy,
		sourceKey:  sourceKey,
		routerKey:  routerKey,
		otherKey:   otherKey,
	}
}

func decodeForPeer(t *testing.T, c *types.NetworkMapComponents, peerKey string) *networkmap.EnvelopeResult {
	t.Helper()
	envelope := mgmtgrpc.EncodeNetworkMapEnvelope(mgmtgrpc.ComponentsEnvelopeInput{
		Components: c,
		DNSDomain:  "netbird.cloud",
	})
	wire, err := goproto.Marshal(envelope)
	require.NoError(t, err, "marshal envelope")
	var decoded proto.NetworkMapEnvelope
	require.NoError(t, goproto.Unmarshal(wire, &decoded), "unmarshal envelope")
	result, err := networkmap.EnvelopeToNetworkMap(context.Background(), &decoded, peerKey, "netbird.cloud", false)
	require.NoError(t, err, "EnvelopeToNetworkMap")
	require.NotNil(t, result)
	return result
}

func hasRouteTo(nm *proto.NetworkMap, cidr string) bool {
	for _, r := range nm.Routes {
		if r.Network == cidr {
			return true
		}
	}
	return false
}

// A network-targeted policy with empty DestinationResource/Destinations must
// reach the source peer's route via ResourcePoliciesMap on the old-client
// encode/decode/Calculate path, and must not authorize an unrelated peer.
// CLOINK: policy-network-dest.
func TestEnvelopeToNetworkMap_NetworkDestinationAllowsResourceRoute(t *testing.T) {
	fixture := buildNetworkDestinationFixture(t)

	sourceResult := decodeForPeer(t, fixture.components, fixture.sourceKey)
	require.True(t, hasRouteTo(sourceResult.NetworkMap, destinationResourceCIDR),
		"source peer must receive the route for a network-targeted resource")
	require.Contains(t, sourceResult.Components.ResourcePoliciesMap, "100")
	policies := sourceResult.Components.ResourcePoliciesMap["100"]
	require.Len(t, policies, 1)
	assert.Equal(t, []string{"1"}, policies[0].Rules[0].Sources, "source group ids are wire public ids")
	assert.Equal(t, "100", policies[0].Rules[0].DestinationResource.ID,
		"the wire clone must pin the rule to the covered resource for old clients")

	outsiderResult := decodeForPeer(t, fixture.components, fixture.otherKey)
	assert.False(t, hasRouteTo(outsiderResult.NetworkMap, destinationResourceCIDR),
		"an unrelated peer must not receive the resource route")

	// The same components with no policy attached must not authorize the source.
	unpolicied := buildNetworkDestinationFixture(t)
	unpolicied.components.ResourcePoliciesMap = nil
	noPolicyResult := decodeForPeer(t, unpolicied.components, unpolicied.sourceKey)
	assert.False(t, hasRouteTo(noPolicyResult.NetworkMap, destinationResourceCIDR),
		"without a policy the network resource must not be routed")

	// A disabled resource is never exposed to the wire, even with a policy.
	disabled := buildNetworkDestinationFixture(t)
	disabled.components.NetworkResources[0].Enabled = false
	disabledResult := decodeForPeer(t, disabled.components, disabled.sourceKey)
	assert.False(t, hasRouteTo(disabledResult.NetworkMap, destinationResourceCIDR),
		"a disabled resource must not be routed")
}

// A DestinationResources (multi-select) policy must reach the resource through
// the same wire clone path. CLOINK: policy-network-dest.
func TestEnvelopeToNetworkMap_DestinationResourcesAllowsResourceRoute(t *testing.T) {
	fixture := buildNetworkDestinationFixture(t)
	fixture.policy.Rules[0].DestinationNetworks = nil
	fixture.policy.Rules[0].DestinationResources = []nmdata.Resource{{ID: "res-1", Type: "subnet"}}

	result := decodeForPeer(t, fixture.components, fixture.sourceKey)
	require.True(t, hasRouteTo(result.NetworkMap, destinationResourceCIDR),
		"a DestinationResources target must reach the source route through ResourcePoliciesMap")
	require.Contains(t, result.Components.ResourcePoliciesMap, "100")
	assert.Len(t, result.Components.ResourcePoliciesMap["100"], 1)
}

// CLOINK user-acl SourcesUsers combined with a network destination must still
// authorize the peers owned by the listed users.
func TestEnvelopeToNetworkMap_NetworkDestinationWithSourceUsers(t *testing.T) {
	fixture := buildNetworkDestinationFixture(t)
	fixture.components.Peers["peer-S"].UserID = "user-src"
	fixture.policy.Rules[0].Sources = nil
	fixture.policy.Rules[0].SourcesUsers = []string{"user-src"}

	result := decodeForPeer(t, fixture.components, fixture.sourceKey)
	require.True(t, hasRouteTo(result.NetworkMap, destinationResourceCIDR),
		"the peer owned by a selected source user must receive the route")
}

// When a resource is targeted by both a legacy DestinationResource policy and
// a network-targeted policy (with empty DestinationResource internally), old
// clients used to rebuild ResourcePoliciesMap from policy rules and drop the
// network policy. The encoder pins a clone per covered resource so both stay
// in the map and the DROP rule remains enforced. CLOINK: policy-network-dest.
func TestEnvelopeToNetworkMap_MixedLegacyAndNetworkDestinationPolicies(t *testing.T) {
	fixture := buildNetworkDestinationFixture(t)

	legacyPolicy := &nmdata.Policy{
		ID: "pol-legacy", PublicID: "20", Enabled: true,
		Rules: []*nmdata.PolicyRule{{
			ID:                  "rule-legacy",
			Enabled:             true,
			Action:              string(types.PolicyTrafficActionAccept),
			Protocol:            string(types.PolicyRuleProtocolALL),
			Sources:             []string{"g-src"},
			DestinationResource: nmdata.Resource{ID: "res-1", Type: "subnet"},
		}},
	}
	networkDropPolicy := fixture.policy
	networkDropPolicy.Rules[0].Action = string(types.PolicyTrafficActionDrop)

	fixture.components.Policies = []*nmdata.Policy{legacyPolicy}
	fixture.components.ResourcePoliciesMap = map[string][]*nmdata.Policy{
		"res-1": {legacyPolicy, networkDropPolicy},
	}

	sourceResult := decodeForPeer(t, fixture.components, fixture.sourceKey)
	require.True(t, hasRouteTo(sourceResult.NetworkMap, destinationResourceCIDR),
		"the allow route must still exist")

	routerResult := decodeForPeer(t, fixture.components, fixture.routerKey)
	policies := routerResult.Components.ResourcePoliciesMap["100"]
	require.Len(t, policies, 2, "legacy and network-targeted policies must both remain on the resource")
	actions := map[string]bool{}
	for _, policy := range policies {
		actions[policy.Rules[0].Action] = true
	}
	assert.True(t, actions[string(types.PolicyTrafficActionAccept)], "legacy ALLOW policy must remain")
	assert.True(t, actions[string(types.PolicyTrafficActionDrop)], "network-targeted DROP policy must remain")

	var sawDrop, sawAccept bool
	for _, rule := range routerResult.NetworkMap.RoutesFirewallRules {
		switch rule.Action {
		case proto.RuleAction_DROP:
			sawDrop = true
		case proto.RuleAction_ACCEPT:
			sawAccept = true
		}
	}
	assert.True(t, sawAccept, "the legacy allow rule must reach the routing peer")
	assert.True(t, sawDrop, "the network-targeted drop rule must reach the routing peer")
}

// Peer-typed DestinationResources entries must union with destination groups
// and users on the server admission path and on the client encode/decode/
// Calculate path. CLOINK: policy-network-dest.
func TestEnvelopeToNetworkMap_PeerDestinationResourcesUnionWithGroupsAndUsers(t *testing.T) {
	sourceKey := randomWgKey(t)
	peerDestKey := randomWgKey(t)
	groupDestKey := randomWgKey(t)
	userDestKey := randomWgKey(t)
	outsiderKey := randomWgKey(t)

	peer := func(id, key, userID string, host byte) *nmdata.Peer {
		return &nmdata.Peer{
			ID: id, Key: key, DNSLabel: id, UserID: userID,
			IP:   netip.AddrFrom4([4]byte{100, 64, 0, host}),
			Meta: nmdata.PeerSystemMeta{WtVersion: "0.40.0"},
		}
	}

	nmd := &networkmap.NetworkMapData{
		Network: &nmdata.Network{
			Identifier: "net-peer-dest",
			Net:        net.IPNet{IP: net.IP{100, 64, 0, 0}, Mask: net.CIDRMask(10, 32)},
			Serial:     1,
		},
		AccountSettings: &nmdata.AccountSettingsInfo{},
		DNSSettings:     &nmdata.DNSSettings{},
		Peers: map[string]*nmdata.Peer{
			"peer-src":      peer("peer-src", sourceKey, "", 1),
			"peer-dest":     peer("peer-dest", peerDestKey, "", 2),
			"peer-group":    peer("peer-group", groupDestKey, "", 3),
			"peer-user":     peer("peer-user", userDestKey, "user-u", 4),
			"peer-outsider": peer("peer-outsider", outsiderKey, "", 5),
		},
		Groups: map[string]*nmdata.Group{
			"g-src": {PublicID: "1", Name: "sources", Peers: []string{"peer-src"}},
			"g-dst": {PublicID: "2", Name: "dests", Peers: []string{"peer-group"}},
		},
		Policies: []*nmdata.Policy{{
			ID: "pol-peer-list", PublicID: "10", Enabled: true,
			Rules: []*nmdata.PolicyRule{{
				ID:                   "rule-peer-list",
				Enabled:              true,
				Action:               string(types.PolicyTrafficActionAccept),
				Protocol:             string(types.PolicyRuleProtocolALL),
				Sources:              []string{"g-src"},
				Destinations:         []string{"g-dst"},
				DestinationsUsers:    []string{"user-u"},
				DestinationResources: []nmdata.Resource{{ID: "peer-dest", Type: string(types.ResourceTypePeer)}},
			}},
		}},
		ValidatedPeers: map[string]struct{}{
			"peer-src": {}, "peer-dest": {}, "peer-group": {}, "peer-user": {}, "peer-outsider": {},
		},
	}

	sourceComponents := nmd.GetPeerNetworkMapComponents("peer-src", nmdata.CustomZone{})
	// Legacy clients receive the server-computed map directly, without the
	// envelope encoder clones; server-side Calculate must union the peer list too.
	legacyNM := sourceComponents.Calculate(context.Background())
	legacyPeers := make(map[string]struct{}, len(legacyNM.Peers))
	for _, p := range legacyNM.Peers {
		legacyPeers[p.ID] = struct{}{}
	}
	assert.Contains(t, legacyPeers, "peer-dest", "server-side Calculate must include peer resources in DestinationResources")
	assert.Contains(t, legacyPeers, "peer-group", "server-side Calculate must include destination group peers")
	assert.Contains(t, legacyPeers, "peer-user", "server-side Calculate must include destination user peers")
	assert.NotContains(t, legacyPeers, "peer-outsider")

	sourceResult := decodeForPeer(t, sourceComponents, sourceKey)
	remote := make(map[string]struct{}, len(sourceResult.NetworkMap.RemotePeers))
	for _, rp := range sourceResult.NetworkMap.RemotePeers {
		remote[rp.WgPubKey] = struct{}{}
	}
	assert.Contains(t, remote, peerDestKey, "peer resource in DestinationResources must be reachable")
	assert.Contains(t, remote, groupDestKey, "destination group peer must stay reachable")
	assert.Contains(t, remote, userDestKey, "destination user peer must stay reachable")
	assert.NotContains(t, remote, outsiderKey, "unrelated peer must stay unreachable")

	policies := sourceResult.Components.Policies
	require.Len(t, policies, 2, "wire must carry the original rule and the peer-pinned clone")
	var sawOriginal, sawClone bool
	for _, policy := range policies {
		require.Len(t, policy.Rules, 1)
		rule := policy.Rules[0]
		if rule.DestinationResource.Type == string(types.ResourceTypePeer) {
			assert.Equal(t, peerDestKey, rule.DestinationResource.ID)
			assert.Empty(t, rule.Destinations, "peer clone must not repeat group destinations")
			assert.Empty(t, rule.DestinationsUsers, "peer clone must not repeat user destinations")
			sawClone = true
			continue
		}
		if len(rule.Destinations) == 1 && len(rule.DestinationsUsers) == 1 {
			sawOriginal = true
		}
	}
	assert.True(t, sawOriginal, "original rule with group and user destinations must survive")
	assert.True(t, sawClone, "peer-pinned clone must be emitted for DestinationResources")

	// The peer destination's own map must see the source peer.
	destComponents := nmd.GetPeerNetworkMapComponents("peer-dest", nmdata.CustomZone{})
	destResult := decodeForPeer(t, destComponents, peerDestKey)
	destRemote := make(map[string]struct{}, len(destResult.NetworkMap.RemotePeers))
	for _, rp := range destResult.NetworkMap.RemotePeers {
		destRemote[rp.WgPubKey] = struct{}{}
	}
	assert.Contains(t, destRemote, sourceKey, "destination peer must see the source peer")
}

// Two enabled rules in the same policy may both target the same peer through
// DestinationResources with different sources, ports, or actions. Each rule must
// get its own wire clone with a unique id, and the envelope result must match the
// in-memory components Calculate over the full rule set. CLOINK: policy-network-dest.
func TestEnvelopeToNetworkMap_PeerDestinationResourcesPerRuleClones(t *testing.T) {
	source1Key := randomWgKey(t)
	source2Key := randomWgKey(t)
	peerKey := randomWgKey(t)

	peer := func(id, key string, host byte) *nmdata.Peer {
		return &nmdata.Peer{
			ID: id, Key: key, DNSLabel: id,
			IP: netip.AddrFrom4([4]byte{100, 64, 0, host}),
			Meta: nmdata.PeerSystemMeta{
				WtVersion:    "0.40.0",
				Capabilities: []int32{nmdata.PeerCapabilitySourcePrefixes},
			},
		}
	}

	nmd := &networkmap.NetworkMapData{
		Network: &nmdata.Network{
			Identifier: "net-peer-rules",
			Net:        net.IPNet{IP: net.IP{100, 64, 0, 0}, Mask: net.CIDRMask(10, 32)},
			Serial:     1,
		},
		AccountSettings: &nmdata.AccountSettingsInfo{},
		DNSSettings:     &nmdata.DNSSettings{},
		Peers: map[string]*nmdata.Peer{
			"peer-s1": peer("peer-s1", source1Key, 1),
			"peer-s2": peer("peer-s2", source2Key, 2),
			"peer-p":  peer("peer-p", peerKey, 3),
		},
		Groups: map[string]*nmdata.Group{
			"g-src1": {PublicID: "1", Name: "src1", Peers: []string{"peer-s1"}},
			"g-src2": {PublicID: "2", Name: "src2", Peers: []string{"peer-s2"}},
		},
		Policies: []*nmdata.Policy{{
			ID: "pol-two-rules", PublicID: "10", Enabled: true,
			Rules: []*nmdata.PolicyRule{
				{
					ID: "rule-a", Enabled: true,
					Action:               string(types.PolicyTrafficActionAccept),
					Protocol:             string(types.PolicyRuleProtocolTCP),
					Sources:              []string{"g-src1"},
					Ports:                []string{"80"},
					DestinationResources: []nmdata.Resource{{ID: "peer-p", Type: string(types.ResourceTypePeer)}},
				},
				{
					ID: "rule-b", Enabled: true,
					Action:               string(types.PolicyTrafficActionDrop),
					Protocol:             string(types.PolicyRuleProtocolTCP),
					Sources:              []string{"g-src2"},
					Ports:                []string{"443"},
					DestinationResources: []nmdata.Resource{{ID: "peer-p", Type: string(types.ResourceTypePeer)}},
				},
			},
		}},
		ValidatedPeers: map[string]struct{}{"peer-s1": {}, "peer-s2": {}, "peer-p": {}},
	}

	components := nmd.GetPeerNetworkMapComponents("peer-p", nmdata.CustomZone{})
	fullNM := components.Calculate(context.Background())
	result := decodeForPeer(t, components, peerKey)

	clones := make(map[string]*nmdata.PolicyRule)
	for _, policy := range result.Components.Policies {
		for _, rule := range policy.Rules {
			if rule.DestinationResource.Type == string(types.ResourceTypePeer) && rule.DestinationResource.ID == peerKey {
				clones[policy.ID] = rule
			}
		}
	}
	require.Len(t, clones, 2, "each rule targeting the peer must get its own clone")
	clonePorts := make(map[string]string, len(clones))
	for id, rule := range clones {
		require.Len(t, rule.Ports, 1, "clone %s must keep its port", id)
		clonePorts[rule.Ports[0]] = rule.Action
	}
	assert.Equal(t, map[string]string{
		"80":  string(types.PolicyTrafficActionAccept),
		"443": string(types.PolicyTrafficActionDrop),
	}, clonePorts, "both rule ports and actions must survive on distinct clones")

	fullRules := networkmap.ToProtocolFirewallRules(fullNM.FirewallRules, false, true)
	require.NotEmpty(t, fullRules)
	assert.ElementsMatch(t, protoFirewallRuleKeys(fullRules),
		protoFirewallRuleKeys(result.NetworkMap.FirewallRules),
		"envelope Calculate must match the full components rule set")

	// Both source peers must be present in the destination peer's map.
	remote := make(map[string]struct{}, len(result.NetworkMap.RemotePeers))
	for _, rp := range result.NetworkMap.RemotePeers {
		remote[rp.WgPubKey] = struct{}{}
	}
	assert.Contains(t, remote, source1Key)
	assert.Contains(t, remote, source2Key)
}

func protoFirewallRuleKeys(rules []*proto.FirewallRule) []string {
	keys := make([]string, 0, len(rules))
	for _, rule := range rules {
		if rule == nil {
			continue
		}
		prefixes := make([]string, 0, len(rule.SourcePrefixes))
		for _, prefix := range rule.SourcePrefixes {
			prefixes = append(prefixes, fmt.Sprintf("%x", prefix))
		}
		keys = append(keys, fmt.Sprintf("%s|%d|%d|%d|%s",
			strings.Join(prefixes, ","), rule.Direction, rule.Action, rule.Protocol, rule.Port))
	}
	return keys
}
