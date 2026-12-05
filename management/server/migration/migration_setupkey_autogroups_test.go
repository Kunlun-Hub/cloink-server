package migration_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/netbirdio/netbird/management/server/migration"
	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/types"
)

func TestBackfillPeerUserAutoGroups(t *testing.T) {
	db := setupDatabase(t)
	require.NoError(t, db.AutoMigrate(&types.User{}, &nbpeer.Peer{}, &types.Group{}, &types.GroupPeer{}))
	t.Cleanup(func() {
		require.NoError(t, db.Migrator().DropTable(&types.GroupPeer{}, &types.Group{}, &nbpeer.Peer{}, &types.User{}))
	})

	ctx := context.Background()
	const (
		accountID  = "account-1"
		groupA     = "group-a"
		groupB     = "group-b"
		missingGrp = "deleted-group"
	)

	for _, group := range []*types.Group{
		{ID: groupA, AccountID: accountID, Name: groupA},
		{ID: groupB, AccountID: accountID, Name: groupB},
	} {
		require.NoError(t, db.Create(group).Error)
	}

	userWithGroups := &types.User{Id: "user-1", AccountID: accountID, AutoGroups: []string{groupA, groupB, missingGrp}}
	otherUser := &types.User{Id: "user-2", AccountID: accountID, AutoGroups: []string{groupB}}
	require.NoError(t, db.Create(userWithGroups).Error)
	require.NoError(t, db.Create(otherUser).Error)

	attributed := &nbpeer.Peer{ID: "peer-1", AccountID: accountID, UserID: "user-1", Key: "key-1"}
	unattributed := &nbpeer.Peer{ID: "peer-2", AccountID: accountID, UserID: "", Key: "key-2"}
	otherAttributed := &nbpeer.Peer{ID: "peer-3", AccountID: accountID, UserID: "user-2", Key: "key-3"}
	for _, peer := range []*nbpeer.Peer{attributed, unattributed, otherAttributed} {
		require.NoError(t, db.Create(peer).Error)
	}

	// peer-1 is already in group-a: backfill must keep it without duplicating.
	require.NoError(t, db.Create(&types.GroupPeer{AccountID: accountID, GroupID: groupA, PeerID: attributed.ID}).Error)

	require.NoError(t, migration.BackfillPeerUserAutoGroups(ctx, db))

	assertMembership(t, db, groupA, attributed.ID, true)
	assertMembership(t, db, groupB, attributed.ID, true)
	assertMembership(t, db, groupA, unattributed.ID, false)
	assertMembership(t, db, groupB, unattributed.ID, false)
	assertMembership(t, db, groupB, otherAttributed.ID, true, "other user auto groups also backfilled")
	assertMembership(t, db, missingGrp, attributed.ID, false, "auto groups for deleted groups are skipped")

	total := countMemberships(t, db)
	assert.Equal(t, int64(3), total, "one existing plus one added per attributed peer")

	require.NoError(t, migration.BackfillPeerUserAutoGroups(ctx, db))
	assert.Equal(t, total, countMemberships(t, db), "re-running the backfill must not add rows")
}

func assertMembership(t *testing.T, db *gorm.DB, groupID, peerID string, want bool, msgAndArgs ...any) {
	t.Helper()

	var count int64
	require.NoError(t, db.Model(&types.GroupPeer{}).
		Where("group_id = ? AND peer_id = ?", groupID, peerID).
		Count(&count).Error)
	if want {
		assert.Equal(t, int64(1), count, msgAndArgs...)
		return
	}
	assert.Equal(t, int64(0), count, msgAndArgs...)
}

func countMemberships(t *testing.T, db *gorm.DB) int64 {
	t.Helper()

	var count int64
	require.NoError(t, db.Model(&types.GroupPeer{}).Count(&count).Error)
	return count
}
