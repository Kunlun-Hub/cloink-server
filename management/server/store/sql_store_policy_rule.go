package store

import (
	"context"
	"database/sql"
	"encoding/json"

	"github.com/jackc/pgx/v5"
	log "github.com/sirupsen/logrus"
	"gorm.io/gorm/clause"

	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/shared/management/status"
)

func (s *SqlStore) getPolicyRules(ctx context.Context, policyIDs []string) ([]*types.PolicyRule, error) {
	if len(policyIDs) == 0 {
		return nil, nil
	}
	// CLOINK: user-acl — select the user-scoped side columns too.
	// CLOINK: policy-network-dest — select the destination network/resource lists.
	const query = `SELECT id, policy_id, name, description, enabled, action, destinations, destination_resource, destination_networks, destination_resources, sources, source_resource, sources_users, destinations_users, bidirectional, protocol, ports, port_ranges, authorized_groups, authorized_user, session_pub_key, session_display_name FROM policy_rules WHERE policy_id = ANY($1)`
	rows, err := s.pgxPool().Query(ctx, query, policyIDs)
	if err != nil {
		return nil, err
	}
	rules, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (*types.PolicyRule, error) {
		var r types.PolicyRule
		var dest, destRes, destNets, destResources, sources, sourceRes, sourcesUsers, destinationsUsers, ports, portRanges, authorizedGroups []byte
		var enabled, bidirectional sql.NullBool
		var authorizedUser, sessionPubKey, sessionDisplayName sql.NullString
		err := row.Scan(&r.ID, &r.PolicyID, &r.Name, &r.Description, &enabled, &r.Action, &dest, &destRes, &destNets, &destResources, &sources, &sourceRes, &sourcesUsers, &destinationsUsers, &bidirectional, &r.Protocol, &ports, &portRanges, &authorizedGroups, &authorizedUser, &sessionPubKey, &sessionDisplayName)
		if err == nil {
			if enabled.Valid {
				r.Enabled = enabled.Bool
			}
			if bidirectional.Valid {
				r.Bidirectional = bidirectional.Bool
			}
			if dest != nil {
				_ = json.Unmarshal(dest, &r.Destinations)
			}
			if destRes != nil {
				_ = json.Unmarshal(destRes, &r.DestinationResource)
			}
			// CLOINK: policy-network-dest — decode the destination target lists.
			if destNets != nil {
				_ = json.Unmarshal(destNets, &r.DestinationNetworks)
			}
			if destResources != nil {
				_ = json.Unmarshal(destResources, &r.DestinationResources)
			}
			if sources != nil {
				_ = json.Unmarshal(sources, &r.Sources)
			}
			if sourceRes != nil {
				_ = json.Unmarshal(sourceRes, &r.SourceResource)
			}
			// CLOINK: user-acl — decode the user-scoped sides.
			if sourcesUsers != nil {
				_ = json.Unmarshal(sourcesUsers, &r.SourcesUsers)
			}
			if destinationsUsers != nil {
				_ = json.Unmarshal(destinationsUsers, &r.DestinationsUsers)
			}
			if ports != nil {
				_ = json.Unmarshal(ports, &r.Ports)
			}
			if portRanges != nil {
				_ = json.Unmarshal(portRanges, &r.PortRanges)
			}
			if authorizedGroups != nil {
				_ = json.Unmarshal(authorizedGroups, &r.AuthorizedGroups)
			}
			if authorizedUser.Valid {
				r.AuthorizedUser = authorizedUser.String
			}
			if sessionPubKey.Valid {
				r.SessionPubKey = sessionPubKey.String
			}
			if sessionDisplayName.Valid {
				r.SessionDisplayName = sessionDisplayName.String
			}
		}
		return &r, err
	})
	if err != nil {
		return nil, err
	}
	return rules, nil
}

func (s *SqlStore) GetPolicyRulesByResourceID(ctx context.Context, lockStrength LockingStrength, accountID string, resourceID string) ([]*types.PolicyRule, error) {
	tx := s.db
	if lockStrength != LockingStrengthNone {
		tx = tx.Clauses(clause.Locking{Strength: string(lockStrength)})
	}

	var policyRules []*types.PolicyRule
	resourceIDPattern := `%"ID":"` + resourceID + `"%`
	accountPolicyIDs := s.db.Model(&types.Policy{}).Select("id").Where(accountIDCondition, accountID)
	result := tx.
		Where("policy_id IN (?)", accountPolicyIDs).
		Where("(source_resource LIKE ? OR destination_resource LIKE ? OR destination_resources LIKE ?)", resourceIDPattern, resourceIDPattern, resourceIDPattern).
		Find(&policyRules)

	if result.Error != nil {
		log.WithContext(ctx).Errorf("failed to get policy rules for resource id from store: %s", result.Error)
		return nil, status.Errorf(status.Internal, "failed to get policy rules for resource id from store")
	}

	return policyRules, nil
}
