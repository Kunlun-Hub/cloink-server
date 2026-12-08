package migration

import (
	"context"
	"fmt"

	log "github.com/sirupsen/logrus"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/types"
)

const autoGroupsBackfillBatchSize = 500

type groupPeerKey struct {
	groupID string
	peerID  string
}

// BackfillPeerUserAutoGroups adds the missing auto group memberships of the
// user each peer is attributed to. It covers peers that carry a user_id but
// were never placed in that user's auto groups, such as setup-key peers
// attributed before setup keys inherited their owner's auto groups. It only
// adds memberships and never removes one, so it is safe to run on every start.
func BackfillPeerUserAutoGroups(ctx context.Context, db *gorm.DB) error {
	// CLOINK: setupkey-owner-autogroups — backfill a peer's user auto groups.
	if !db.Migrator().HasTable(&types.User{}) ||
		!db.Migrator().HasTable(&nbpeer.Peer{}) ||
		!db.Migrator().HasTable(&types.GroupPeer{}) {
		log.WithContext(ctx).Debug("peer auto group backfill skipped: required tables are missing")
		return nil
	}

	var users []types.User
	if err := db.Select("id", "account_id", "auto_groups").Find(&users).Error; err != nil {
		return fmt.Errorf("load users for auto group backfill: %w", err)
	}

	var added int64
	for _, user := range users {
		if len(user.AutoGroups) == 0 {
			continue
		}
		n, err := backfillUserPeersAutoGroups(ctx, db, user)
		if err != nil {
			return err
		}
		added += n
	}

	if added > 0 {
		log.WithContext(ctx).Infof("backfilled %d peer auto group memberships", added)
	}
	return nil
}

func backfillUserPeersAutoGroups(ctx context.Context, db *gorm.DB, user types.User) (int64, error) {
	var groupIDs []string
	if err := db.Model(&types.Group{}).
		Where("account_id = ? AND id IN ?", user.AccountID, user.AutoGroups).
		Pluck("id", &groupIDs).Error; err != nil {
		return 0, fmt.Errorf("load groups for user %s: %w", user.Id, err)
	}
	if len(groupIDs) == 0 {
		return 0, nil
	}

	var peerIDs []string
	if err := db.Model(&nbpeer.Peer{}).
		Where("account_id = ? AND user_id = ?", user.AccountID, user.Id).
		Pluck("id", &peerIDs).Error; err != nil {
		return 0, fmt.Errorf("load peers for user %s: %w", user.Id, err)
	}
	if len(peerIDs) == 0 {
		return 0, nil
	}

	existing, err := loadExistingMemberships(ctx, db, user.AccountID, groupIDs, peerIDs)
	if err != nil {
		return 0, err
	}

	missing := make([]types.GroupPeer, 0, len(peerIDs))
	for _, peerID := range peerIDs {
		for _, groupID := range groupIDs {
			if _, ok := existing[groupPeerKey{groupID: groupID, peerID: peerID}]; ok {
				continue
			}
			missing = append(missing, types.GroupPeer{
				AccountID: user.AccountID,
				GroupID:   groupID,
				PeerID:    peerID,
			})
		}
	}
	if len(missing) == 0 {
		return 0, nil
	}

	// Concurrent additions between the read and the write are skipped instead of
	// failing the whole pass; the composite primary key makes this idempotent.
	result := db.Clauses(clause.OnConflict{DoNothing: true}).CreateInBatches(missing, autoGroupsBackfillBatchSize)
	if result.Error != nil {
		return 0, fmt.Errorf("backfill auto groups for user %s: %w", user.Id, result.Error)
	}
	return result.RowsAffected, nil
}

func loadExistingMemberships(ctx context.Context, db *gorm.DB, accountID string, groupIDs, peerIDs []string) (map[groupPeerKey]struct{}, error) {
	existing := make(map[groupPeerKey]struct{})
	for start := 0; start < len(peerIDs); start += autoGroupsBackfillBatchSize {
		end := min(start+autoGroupsBackfillBatchSize, len(peerIDs))

		var rows []types.GroupPeer
		err := db.Where("account_id = ? AND group_id IN ? AND peer_id IN ?", accountID, groupIDs, peerIDs[start:end]).
			Find(&rows).Error
		if err != nil {
			return nil, fmt.Errorf("load existing group peers: %w", err)
		}
		for _, row := range rows {
			existing[groupPeerKey{groupID: row.GroupID, peerID: row.PeerID}] = struct{}{}
		}
	}
	return existing, nil
}
