package nmdata

const (
	policyRuleProtocolALL = "all"
	policyRuleProtocolTCP = "tcp"

	policyRuleActionAccept = "accept"

	defaultSSHPortString        = "22"
	nativeSSHPortString         = "22022"
	defaultSSHPortNumber uint16 = 22
	nativeSSHPortNumber  uint16 = 22022
)

// Policy is the slim twin of types.Policy.
type Policy struct {
	ID                  string
	PublicID            string
	Enabled             bool
	SourcePostureChecks []string
	Rules               []*PolicyRule
}

// PolicyRule is the slim twin of types.PolicyRule.
type PolicyRule struct {
	ID            string
	PolicyID      string
	Enabled       bool
	Action        string
	Protocol      string
	Bidirectional bool
	Sources       []string
	// CLOINK: user-acl — account user lists resolved to their peers per build.
	SourcesUsers        []string
	Destinations        []string
	DestinationsUsers   []string
	SourceResource      Resource
	DestinationResource Resource
	// CLOINK: policy-network-dest — server-side destination targets; the wire
	// carries their per-resource expansion through ResourcePoliciesMap instead.
	DestinationNetworks  []string
	DestinationResources []Resource
	Ports                []string
	PortRanges           []RulePortRange
	AuthorizedGroups     map[string][]string
	AuthorizedUser       string
	SessionPubKey        string
	SessionDisplayName   string
}

// RulePortRange is the slim twin of types.RulePortRange.
type RulePortRange struct {
	Start uint16
	End   uint16
}

// Resource is the slim twin of types.Resource.
type Resource struct {
	ID   string
	Type string
}

func (p *Policy) SourceGroups() []string {
	if len(p.Rules) == 1 && p.Rules[0] != nil {
		return p.Rules[0].Sources
	}
	groups := make(map[string]struct{}, len(p.Rules))
	for _, rule := range p.Rules {
		if rule == nil {
			continue
		}
		for _, source := range rule.Sources {
			groups[source] = struct{}{}
		}
	}

	groupIDs := make([]string, 0, len(groups))
	for groupID := range groups {
		groupIDs = append(groupIDs, groupID)
	}

	return groupIDs
}

// SourceUsers returns the distinct account user IDs named as rule sources.
// CLOINK: user-acl.
func (p *Policy) SourceUsers() []string {
	if len(p.Rules) == 1 && p.Rules[0] != nil {
		return p.Rules[0].SourcesUsers
	}
	users := make(map[string]struct{}, len(p.Rules))
	for _, rule := range p.Rules {
		if rule == nil {
			continue
		}
		for _, userID := range rule.SourcesUsers {
			users[userID] = struct{}{}
		}
	}

	userIDs := make([]string, 0, len(users))
	for userID := range users {
		userIDs = append(userIDs, userID)
	}
	return userIDs
}

// PeerMatchesAnyUser reports whether peer is owned by one of userIDs. A peer
// without an owner never matches. CLOINK: user-acl.
func PeerMatchesAnyUser(peer *Peer, userIDs []string) bool {
	if peer == nil || peer.UserID == "" {
		return false
	}
	for _, userID := range userIDs {
		if userID != "" && userID == peer.UserID {
			return true
		}
	}
	return false
}

// IsAccept reports whether the rule allows traffic; only such rules may grant SSH access.
func (r *PolicyRule) IsAccept() bool {
	return r.Action == policyRuleActionAccept
}

// PolicyRuleImpliesLegacySSH is the twin-typed sibling of types.PolicyRuleImpliesLegacySSH.
func PolicyRuleImpliesLegacySSH(rule *PolicyRule) bool {
	return rule.Protocol == policyRuleProtocolALL ||
		(rule.Protocol == policyRuleProtocolTCP && (portsIncludesSSH(rule.Ports) || portRangeIncludesSSH(rule.PortRanges)))
}

func portRangeIncludesSSH(portRanges []RulePortRange) bool {
	for _, pr := range portRanges {
		if (pr.Start <= defaultSSHPortNumber && pr.End >= defaultSSHPortNumber) || (pr.Start <= nativeSSHPortNumber && pr.End >= nativeSSHPortNumber) {
			return true
		}
	}
	return false
}

func portsIncludesSSH(ports []string) bool {
	for _, port := range ports {
		if port == defaultSSHPortString || port == nativeSSHPortString {
			return true
		}
	}
	return false
}
