package server

import (
	"context"
	_ "embed"

	"github.com/rs/xid"
	log "github.com/sirupsen/logrus"

	resourceTypes "github.com/netbirdio/netbird/management/server/networks/resources/types"
	"github.com/netbirdio/netbird/management/server/permissions/modules"
	"github.com/netbirdio/netbird/management/server/permissions/operations"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/management/server/types"

	"github.com/netbirdio/netbird/management/server/activity"
	"github.com/netbirdio/netbird/management/server/affectedpeers"
	"github.com/netbirdio/netbird/management/server/posture"
	"github.com/netbirdio/netbird/shared/management/status"
)

// GetPolicy from the store
func (am *DefaultAccountManager) GetPolicy(ctx context.Context, accountID, policyID, userID string) (*types.Policy, error) {
	allowed, ctx, err := am.permissionsManager.ValidateUserPermissions(ctx, accountID, userID, modules.Policies, operations.Read)
	if err != nil {
		return nil, status.NewPermissionValidationError(err)
	}
	if !allowed {
		return nil, status.NewPermissionDeniedError()
	}

	return am.Store.GetPolicyByID(ctx, store.LockingStrengthNone, accountID, policyID)
}

// SavePolicy in the store
func (am *DefaultAccountManager) SavePolicy(ctx context.Context, accountID, userID string, policy *types.Policy, create bool) (*types.Policy, error) {
	operation := operations.Create
	if !create {
		operation = operations.Update
	}
	allowed, ctx, err := am.permissionsManager.ValidateUserPermissions(ctx, accountID, userID, modules.Policies, operation)
	if err != nil {
		return nil, status.NewPermissionValidationError(err)
	}
	if !allowed {
		return nil, status.NewPermissionDeniedError()
	}

	var isUpdate = policy.ID != ""
	var existingPolicy *types.Policy
	var action = activity.PolicyAdded
	var unchanged bool
	var snap *affectedpeers.Snapshot
	var change affectedpeers.Change
	reason := types.UpdateReason{Resource: types.UpdateResourcePolicy, Operation: types.UpdateOperationCreate}
	if isUpdate {
		reason.Operation = types.UpdateOperationUpdate
	}

	err = am.Store.ExecuteInTransaction(ctx, func(transaction store.Store) error {
		existingPolicy, err = validatePolicy(ctx, transaction, accountID, policy)
		if err != nil {
			return err
		}

		if isUpdate {
			action = activity.PolicyUpdated

			if policy.Equal(existingPolicy) {
				log.WithContext(ctx).Tracef("policy update skipped because equal to stored one - policy id %s", policy.ID)
				unchanged = true
				return nil
			}

			policy.PublicID = existingPolicy.PublicID

			if err = transaction.SavePolicy(ctx, policy); err != nil {
				return err
			}
		} else {
			policy.PublicID = xid.New().String()
			if err = transaction.CreatePolicy(ctx, policy); err != nil {
				return err
			}
		}

		// On update carry both the old and new policy so peers losing access via a
		// removed rule still refresh; on create there is no prior policy.
		if isUpdate {
			change = affectedpeers.Change{Policies: []*types.Policy{existingPolicy, policy}}
		} else {
			change = affectedpeers.Change{Policies: []*types.Policy{policy}}
		}
		if snap, err = affectedpeers.Load(ctx, transaction, accountID, change); err != nil {
			return err
		}

		return transaction.IncrementNetworkSerial(ctx, accountID)
	})
	if err != nil {
		return nil, err
	}

	am.StoreEvent(ctx, userID, policy.ID, accountID, action, policy.EventMeta())

	if unchanged {
		return policy, nil
	}

	am.ExpandAndUpdateAffected(ctx, accountID, snap, change, reason)

	return policy, nil
}

// DeletePolicy from the store
func (am *DefaultAccountManager) DeletePolicy(ctx context.Context, accountID, policyID, userID string) error {
	allowed, ctx, err := am.permissionsManager.ValidateUserPermissions(ctx, accountID, userID, modules.Policies, operations.Delete)
	if err != nil {
		return status.NewPermissionValidationError(err)
	}
	if !allowed {
		return status.NewPermissionDeniedError()
	}

	var policy *types.Policy
	var snap *affectedpeers.Snapshot
	change := affectedpeers.Change{}

	err = am.Store.ExecuteInTransaction(ctx, func(transaction store.Store) error {
		policy, err = transaction.GetPolicyByID(ctx, store.LockingStrengthUpdate, accountID, policyID)
		if err != nil {
			return err
		}

		// Load before delete: pre-state still references the policy.
		change = affectedpeers.Change{Policies: []*types.Policy{policy}}
		if snap, err = affectedpeers.Load(ctx, transaction, accountID, change); err != nil {
			return err
		}

		if err = transaction.DeletePolicy(ctx, accountID, policyID); err != nil {
			return err
		}

		return transaction.IncrementNetworkSerial(ctx, accountID)
	})
	if err != nil {
		return err
	}

	am.StoreEvent(ctx, userID, policyID, accountID, activity.PolicyRemoved, policy.EventMeta())

	am.ExpandAndUpdateAffected(ctx, accountID, snap, change, types.UpdateReason{Resource: types.UpdateResourcePolicy, Operation: types.UpdateOperationDelete})

	return nil
}

// ListPolicies from the store.
func (am *DefaultAccountManager) ListPolicies(ctx context.Context, accountID, userID string) ([]*types.Policy, error) {
	allowed, ctx, err := am.permissionsManager.ValidateUserPermissions(ctx, accountID, userID, modules.Policies, operations.Read)
	if err != nil {
		return nil, status.NewPermissionValidationError(err)
	}
	if !allowed {
		return nil, status.NewPermissionDeniedError()
	}

	return am.Store.GetAccountPolicies(ctx, store.LockingStrengthNone, accountID)
}

// validatePolicy validates the policy and its rules. For updates it returns
// the existing policy loaded from the store so callers can avoid a second read.
func validatePolicy(ctx context.Context, transaction store.Store, accountID string, policy *types.Policy) (*types.Policy, error) {
	var existingPolicy *types.Policy
	if policy.ID != "" {
		var err error
		existingPolicy, err = transaction.GetPolicyByID(ctx, store.LockingStrengthNone, accountID, policy.ID)
		if err != nil {
			return nil, err
		}

		// TODO: Refactor to support multiple rules per policy
		existingRuleIDs := make(map[string]bool)
		for _, rule := range existingPolicy.Rules {
			existingRuleIDs[rule.ID] = true
		}

		for _, rule := range policy.Rules {
			if rule.ID != "" && !existingRuleIDs[rule.ID] {
				return nil, status.Errorf(status.InvalidArgument, "invalid rule ID: %s", rule.ID)
			}
		}
	} else {
		policy.ID = xid.New().String()
		policy.AccountID = accountID
	}

	groups, err := transaction.GetGroupsByIDs(ctx, store.LockingStrengthNone, accountID, policy.RuleGroups())
	if err != nil {
		return nil, err
	}

	postureChecks, err := transaction.GetPostureChecksByIDs(ctx, store.LockingStrengthNone, accountID, policy.SourcePostureChecks)
	if err != nil {
		return nil, err
	}

	for i, rule := range policy.Rules {
		ruleCopy := rule.Copy()
		if ruleCopy.ID == "" {
			ruleCopy.ID = policy.ID // TODO: when policy can contain multiple rules, need refactor
			ruleCopy.PolicyID = policy.ID
		}

		ruleCopy.Sources = getValidGroupIDs(groups, ruleCopy.Sources)
		ruleCopy.Destinations = getValidGroupIDs(groups, ruleCopy.Destinations)
		policy.Rules[i] = ruleCopy
	}

	// CLOINK: user-acl — reject unknown user IDs instead of silently dropping them.
	if err = validatePolicyUsers(ctx, transaction, accountID, policy); err != nil {
		return nil, err
	}

	// CLOINK: policy-network-dest — validate and dedupe destination networks/resources.
	if err = validatePolicyDestinationTargets(ctx, transaction, accountID, policy); err != nil {
		return nil, err
	}

	for _, rule := range policy.Rules {
		if err = validateRuleDestinationCombination(rule); err != nil {
			return nil, err
		}
	}

	if policy.SourcePostureChecks != nil {
		policy.SourcePostureChecks = getValidPostureCheckIDs(postureChecks, policy.SourcePostureChecks)
	}

	return existingPolicy, nil
}

// validateRuleDestinationCombination rejects mixing the new network or non-peer
// resource destinations with destination groups or destination users. Peer
// entries in DestinationResources may still union with groups and users, and the
// legacy DestinationResource field keeps its existing API-level exclusivity.
// CLOINK: policy-network-dest.
func validateRuleDestinationCombination(rule *types.PolicyRule) error {
	hasNonPeerTarget := len(rule.DestinationNetworks) > 0 || destinationResourcesHaveNonPeer(rule.DestinationResources)
	if hasNonPeerTarget && (len(rule.Destinations) > 0 || len(rule.DestinationsUsers) > 0) {
		return status.Errorf(status.InvalidArgument, "destinations and destination users cannot be combined with a non-peer destination resource or destination network")
	}
	return nil
}

func destinationResourcesHaveNonPeer(resources []types.Resource) bool {
	for _, resource := range resources {
		if resource.Type != types.ResourceTypePeer {
			return true
		}
	}
	return false
}

// validatePolicyDestinationTargets ensures every DestinationNetworks and
// DestinationResources entry exists in the account and deduplicates the lists.
// CLOINK: policy-network-dest.
func validatePolicyDestinationTargets(ctx context.Context, transaction store.Store, accountID string, policy *types.Policy) error {
	needsNetworks, needsResources, needsPeers := false, false, false
	for _, rule := range policy.Rules {
		if rule == nil {
			continue
		}
		if len(rule.DestinationNetworks) > 0 {
			needsNetworks = true
		}
		for _, resource := range rule.DestinationResources {
			if resource.Type == types.ResourceTypePeer {
				needsPeers = true
			} else {
				needsResources = true
			}
		}
	}
	if !needsNetworks && !needsResources && !needsPeers {
		return nil
	}

	var validNetworks map[string]struct{}
	if needsNetworks {
		networks, err := transaction.GetAccountNetworks(ctx, store.LockingStrengthNone, accountID)
		if err != nil {
			return err
		}
		validNetworks = make(map[string]struct{}, len(networks))
		for _, network := range networks {
			if network != nil && network.ID != "" {
				validNetworks[network.ID] = struct{}{}
			}
		}
	}

	var validResources map[string]*resourceTypes.NetworkResource
	if needsResources {
		resources, err := transaction.GetNetworkResourcesByAccountID(ctx, store.LockingStrengthNone, accountID)
		if err != nil {
			return err
		}
		validResources = make(map[string]*resourceTypes.NetworkResource, len(resources))
		for _, resource := range resources {
			if resource != nil && resource.ID != "" {
				validResources[resource.ID] = resource
			}
		}
	}

	var validPeers map[string]struct{}
	if needsPeers {
		peers, err := transaction.GetAccountPeers(ctx, store.LockingStrengthNone, accountID, "", "", "")
		if err != nil {
			return err
		}
		validPeers = make(map[string]struct{}, len(peers))
		for _, peer := range peers {
			if peer != nil && peer.ID != "" {
				validPeers[peer.ID] = struct{}{}
			}
		}
	}

	for _, rule := range policy.Rules {
		if rule == nil {
			continue
		}
		if len(rule.DestinationNetworks) > 0 {
			deduped := make([]string, 0, len(rule.DestinationNetworks))
			seen := make(map[string]struct{}, len(rule.DestinationNetworks))
			for _, networkID := range rule.DestinationNetworks {
				if _, ok := seen[networkID]; ok {
					continue
				}
				if _, ok := validNetworks[networkID]; !ok {
					return status.Errorf(status.BadRequest, "invalid destination network ID: %s", networkID)
				}
				seen[networkID] = struct{}{}
				deduped = append(deduped, networkID)
			}
			rule.DestinationNetworks = deduped
		}
		if len(rule.DestinationResources) > 0 {
			deduped := make([]types.Resource, 0, len(rule.DestinationResources))
			seen := make(map[string]struct{}, len(rule.DestinationResources))
			for _, resource := range rule.DestinationResources {
				if _, ok := seen[resource.ID]; ok {
					continue
				}
				if resource.Type == types.ResourceTypePeer {
					if _, ok := validPeers[resource.ID]; !ok {
						return status.Errorf(status.BadRequest, "invalid destination resource ID: %s", resource.ID)
					}
					seen[resource.ID] = struct{}{}
					deduped = append(deduped, resource)
					continue
				}
				stored, ok := validResources[resource.ID]
				if !ok {
					return status.Errorf(status.BadRequest, "invalid destination resource ID: %s", resource.ID)
				}
				storedType := types.ResourceType(stored.Type.String())
				if resource.Type == "" {
					resource.Type = storedType
				} else if resource.Type != storedType {
					return status.Errorf(status.BadRequest, "invalid destination resource type for %s: %s", resource.ID, resource.Type)
				}
				seen[resource.ID] = struct{}{}
				deduped = append(deduped, resource)
			}
			rule.DestinationResources = deduped
		}
	}
	return nil
}

// validatePolicyUsers rejects rule user IDs that do not belong to the account.
// CLOINK: user-acl.
func validatePolicyUsers(ctx context.Context, transaction store.Store, accountID string, policy *types.Policy) error {
	needed := false
	for _, rule := range policy.Rules {
		if len(rule.SourcesUsers) > 0 || len(rule.DestinationsUsers) > 0 {
			needed = true
			break
		}
	}
	if !needed {
		return nil
	}

	users, err := transaction.GetAccountUsers(ctx, store.LockingStrengthNone, accountID)
	if err != nil {
		return err
	}
	validUsers := make(map[string]struct{}, len(users))
	for _, user := range users {
		validUsers[user.Id] = struct{}{}
	}

	for _, rule := range policy.Rules {
		for _, userID := range rule.SourcesUsers {
			if _, ok := validUsers[userID]; !ok {
				return status.Errorf(status.BadRequest, "invalid source user ID: %s", userID)
			}
		}
		for _, userID := range rule.DestinationsUsers {
			if _, ok := validUsers[userID]; !ok {
				return status.Errorf(status.BadRequest, "invalid destination user ID: %s", userID)
			}
		}
	}
	return nil
}

// getValidPostureCheckIDs filters and returns only the valid posture check IDs from the provided list.
func getValidPostureCheckIDs(postureChecks map[string]*posture.Checks, postureChecksIds []string) []string {
	validIDs := make([]string, 0, len(postureChecksIds))
	for _, id := range postureChecksIds {
		if _, exists := postureChecks[id]; exists {
			validIDs = append(validIDs, id)
		}
	}

	return validIDs
}

// getValidGroupIDs filters and returns only the valid group IDs from the provided list.
func getValidGroupIDs(groups map[string]*types.Group, groupIDs []string) []string {
	validIDs := make([]string, 0, len(groupIDs))
	for _, id := range groupIDs {
		if _, exists := groups[id]; exists {
			validIDs = append(validIDs, id)
		}
	}

	return validIDs
}
