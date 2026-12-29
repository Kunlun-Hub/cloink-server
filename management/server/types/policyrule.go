package types

import (
	"slices"

	"github.com/netbirdio/netbird/management/server/util"
)

// PolicyUpdateOperationType operation type
type PolicyUpdateOperationType int

// PolicyRuleDirection direction of traffic
type PolicyRuleDirection string

// PolicyRule is the metadata of the policy
type PolicyRule struct {
	// ID of the policy rule
	ID string `gorm:"primaryKey"`

	// PolicyID is a reference to Policy that this object belongs
	PolicyID string `json:"-" gorm:"index"`

	// Name of the rule visible in the UI
	Name string

	// Description of the rule visible in the UI
	Description string

	// Enabled status of rule in the system
	Enabled bool

	// Action policy accept or drops packets
	Action PolicyTrafficActionType

	// Destinations policy destination groups
	Destinations []string `gorm:"serializer:json"`

	// CLOINK: user-acl — account user IDs admitted on the destination side,
	// resolved to the peers they own each time a network map is built.
	DestinationsUsers []string `gorm:"serializer:json"`

	// DestinationResource policy destination resource that the rule is applied to
	DestinationResource Resource `gorm:"serializer:json"`

	// CLOINK: policy-network-dest — destination network IDs; every enabled resource
	// in these networks is targeted by the rule.
	DestinationNetworks []string `gorm:"serializer:json"`

	// CLOINK: policy-network-dest — destination network resources (multi-select).
	DestinationResources []Resource `gorm:"serializer:json"`

	// Sources policy source groups
	Sources []string `gorm:"serializer:json"`

	// CLOINK: user-acl — account user IDs admitted on the source side,
	// resolved to the peers they own each time a network map is built.
	SourcesUsers []string `gorm:"serializer:json"`

	// SourceResource policy source resource that the rule is applied to
	SourceResource Resource `gorm:"serializer:json"`

	// Bidirectional define if the rule is applicable in both directions, sources, and destinations
	Bidirectional bool

	// Protocol type of the traffic
	Protocol PolicyRuleProtocolType

	// Ports or it ranges list
	Ports []string `gorm:"serializer:json"`

	// PortRanges a list of port ranges.
	PortRanges []RulePortRange `gorm:"serializer:json"`

	// AuthorizedGroups is a map of groupIDs and their respective access to local users via ssh
	AuthorizedGroups map[string][]string `gorm:"serializer:json"`

	// AuthorizedUser is a list of userIDs that are authorized to access local resources via ssh
	AuthorizedUser string

	// SessionPubKey is the base64 X25519 public key used with Noise_IK to
	// bind a VNC session to the AuthorizedUser. Set together with
	// AuthorizedUser when the rule was created via temporary-access for a
	// VNC scope; empty otherwise.
	SessionPubKey string

	// SessionDisplayName is a human-readable label for the user the
	// SessionPubKey was issued to (typically display name, falling back
	// to email or user id). The daemon surfaces it on the host's
	// per-connection approval prompt so the user being asked can
	// recognise who is requesting access.
	SessionDisplayName string
}

// TargetsNetwork reports whether the rule selects networkID as a destination
// network target. CLOINK: policy-network-dest.
func (pm *PolicyRule) TargetsNetwork(networkID string) bool {
	if pm == nil || networkID == "" {
		return false
	}
	return slices.Contains(pm.DestinationNetworks, networkID)
}

// TargetsResource reports whether the rule explicitly targets resourceID through
// DestinationResource or DestinationResources. Peer-typed resources are excluded.
// CLOINK: policy-network-dest.
func (pm *PolicyRule) TargetsResource(resourceID string) bool {
	if pm == nil || resourceID == "" {
		return false
	}
	if pm.DestinationResource.Type != ResourceTypePeer && pm.DestinationResource.ID == resourceID {
		return true
	}
	for _, resource := range pm.DestinationResources {
		if resource.Type != ResourceTypePeer && resource.ID == resourceID {
			return true
		}
	}
	return false
}

// Copy returns a copy of a policy rule
func (pm *PolicyRule) Copy() *PolicyRule {
	rule := &PolicyRule{
		ID:                   pm.ID,
		PolicyID:             pm.PolicyID,
		Name:                 pm.Name,
		Description:          pm.Description,
		Enabled:              pm.Enabled,
		Action:               pm.Action,
		Destinations:         make([]string, len(pm.Destinations)),
		DestinationsUsers:    make([]string, len(pm.DestinationsUsers)),
		DestinationResource:  pm.DestinationResource,
		DestinationNetworks:  make([]string, len(pm.DestinationNetworks)),
		DestinationResources: make([]Resource, len(pm.DestinationResources)),
		Sources:              make([]string, len(pm.Sources)),
		SourcesUsers:         make([]string, len(pm.SourcesUsers)),
		SourceResource:       pm.SourceResource,
		Bidirectional:        pm.Bidirectional,
		Protocol:             pm.Protocol,
		Ports:                make([]string, len(pm.Ports)),
		PortRanges:           make([]RulePortRange, len(pm.PortRanges)),
		AuthorizedGroups:     make(map[string][]string, len(pm.AuthorizedGroups)),
		AuthorizedUser:       pm.AuthorizedUser,
		SessionPubKey:        pm.SessionPubKey,
		SessionDisplayName:   pm.SessionDisplayName,
	}
	copy(rule.Destinations, pm.Destinations)
	copy(rule.DestinationsUsers, pm.DestinationsUsers)       // CLOINK: user-acl — copy user-scoped sides.
	copy(rule.DestinationNetworks, pm.DestinationNetworks)   // CLOINK: policy-network-dest
	copy(rule.DestinationResources, pm.DestinationResources) // CLOINK: policy-network-dest
	copy(rule.Sources, pm.Sources)
	copy(rule.SourcesUsers, pm.SourcesUsers) // CLOINK: user-acl — copy user-scoped sides.
	copy(rule.Ports, pm.Ports)
	copy(rule.PortRanges, pm.PortRanges)
	for k, v := range pm.AuthorizedGroups {
		rule.AuthorizedGroups[k] = make([]string, len(v))
		copy(rule.AuthorizedGroups[k], v)
	}
	return rule
}

func (pm *PolicyRule) Equal(other *PolicyRule) bool {
	if pm == nil || other == nil {
		return pm == other
	}

	if pm.ID != other.ID ||
		pm.PolicyID != other.PolicyID ||
		pm.Name != other.Name ||
		pm.Description != other.Description ||
		pm.Enabled != other.Enabled ||
		pm.Action != other.Action ||
		pm.Bidirectional != other.Bidirectional ||
		pm.Protocol != other.Protocol ||
		pm.SourceResource != other.SourceResource ||
		pm.DestinationResource != other.DestinationResource ||
		pm.AuthorizedUser != other.AuthorizedUser ||
		pm.SessionPubKey != other.SessionPubKey ||
		pm.SessionDisplayName != other.SessionDisplayName {
		return false
	}

	// CLOINK: user-acl — compare the user-scoped sides too.
	return util.ElementsMatch(pm.Sources, other.Sources) &&
		util.ElementsMatch(pm.SourcesUsers, other.SourcesUsers) &&
		util.ElementsMatch(pm.Destinations, other.Destinations) &&
		util.ElementsMatch(pm.DestinationsUsers, other.DestinationsUsers) &&
		util.ElementsMatch(pm.DestinationNetworks, other.DestinationNetworks) && // CLOINK: policy-network-dest
		util.ElementsMatch(pm.DestinationResources, other.DestinationResources) && // CLOINK: policy-network-dest
		util.ElementsMatch(pm.Ports, other.Ports) &&
		util.ElementsMatch(pm.PortRanges, other.PortRanges) &&
		authorizedGroupsEqual(pm.AuthorizedGroups, other.AuthorizedGroups)
}

func authorizedGroupsEqual(a, b map[string][]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, va := range a {
		vb, ok := b[k]
		if !ok || !util.ElementsMatch(va, vb) {
			return false
		}
	}
	return true
}
