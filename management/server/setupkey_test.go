package server

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/netbirdio/netbird/management/server/activity"
	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/shared/auth"
	"github.com/netbirdio/netbird/shared/management/status"
)

func TestDefaultAccountManager_SaveSetupKey(t *testing.T) {
	manager, _, err := createManager(t)
	if err != nil {
		t.Fatal(err)
	}

	userID := "testingUser"
	account, err := manager.GetOrCreateAccountByUser(context.Background(), auth.UserAuth{UserId: userID})
	if err != nil {
		t.Fatal(err)
	}

	err = manager.CreateGroups(context.Background(), account.Id, userID, []*types.Group{
		{
			ID:    "group_1",
			Name:  "group_name_1",
			Peers: []string{},
		},
		{
			ID:    "group_2",
			Name:  "group_name_2",
			Peers: []string{},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	expiresIn := time.Hour
	keyName := "my-test-key"

	key, err := manager.CreateSetupKey(context.Background(), account.Id, keyName, types.SetupKeyReusable, expiresIn, []string{},
		types.SetupKeyUnlimitedUsage, userID, false, false)
	if err != nil {
		t.Fatal(err)
	}

	autoGroups := []string{"group_1", "group_2"}
	revoked := true
	newKey, err := manager.SaveSetupKey(context.Background(), account.Id, &types.SetupKey{
		Id:         key.Id,
		Revoked:    revoked,
		AutoGroups: autoGroups,
	}, userID)
	if err != nil {
		t.Fatal(err)
	}

	assertKey(t, newKey, keyName, revoked, "reusable", 0, key.CreatedAt, key.GetExpiresAt(),
		key.Id, time.Now().UTC(), autoGroups, true)

	// check the corresponding events that should have been generated
	ev := getEvent(t, account.Id, manager, activity.SetupKeyRevoked)

	assert.NotNil(t, ev)
	assert.Equal(t, account.Id, ev.AccountID)
	assert.Equal(t, keyName, ev.Meta["name"])
	assert.Equal(t, fmt.Sprint(key.Type), fmt.Sprint(ev.Meta["type"]))
	assert.NotEmpty(t, ev.Meta["key"])
	assert.Equal(t, userID, ev.InitiatorID)
	assert.Equal(t, key.Id, ev.TargetID)

	groupAll, err := account.GetGroupAll()
	assert.NoError(t, err)

	// saving setup key with All group assigned to auto groups should return error
	autoGroups = append(autoGroups, groupAll.ID)
	_, err = manager.SaveSetupKey(context.Background(), account.Id, &types.SetupKey{
		Id:         key.Id,
		Revoked:    revoked,
		AutoGroups: autoGroups,
	}, userID)
	assert.Error(t, err, "should not save setup key with All group assigned in auto groups")
}

func TestDefaultAccountManager_CreateSetupKey(t *testing.T) {
	manager, _, err := createManager(t)
	if err != nil {
		t.Fatal(err)
	}

	userID := "testingUser"
	account, err := manager.GetOrCreateAccountByUser(context.Background(), auth.UserAuth{UserId: userID})
	if err != nil {
		t.Fatal(err)
	}

	err = manager.CreateGroup(context.Background(), account.Id, userID, &types.Group{
		ID:    "group_1",
		Name:  "group_name_1",
		Peers: []string{},
	})
	if err != nil {
		t.Fatal(err)
	}

	err = manager.CreateGroup(context.Background(), account.Id, userID, &types.Group{
		ID:    "group_2",
		Name:  "group_name_2",
		Peers: []string{},
	})
	if err != nil {
		t.Fatal(err)
	}

	groupAll, err := account.GetGroupAll()
	assert.NoError(t, err)

	type testCase struct {
		name string

		expectedKeyName   string
		expectedUsedTimes int
		expectedType      string
		expectedGroups    []string
		expectedCreatedAt time.Time
		expectedUpdatedAt time.Time
		expectedExpiresAt time.Time
		expectedFailure   bool // indicates whether key creation should fail
	}

	now := time.Now().UTC()
	expiresIn := time.Hour
	testCase1 := testCase{
		name:              "Should Create Setup Key successfully",
		expectedKeyName:   "my-test-key",
		expectedUsedTimes: 0,
		expectedType:      "reusable",
		expectedGroups:    []string{"group_1", "group_2"},
		expectedCreatedAt: now,
		expectedUpdatedAt: now,
		expectedExpiresAt: now.Add(expiresIn),
		expectedFailure:   false,
	}
	testCase2 := testCase{
		name:            "Create Setup Key should fail because of unexistent group",
		expectedKeyName: "my-test-key",
		expectedGroups:  []string{"FAKE"},
		expectedFailure: true,
	}
	testCase3 := testCase{
		name:            "Create Setup Key should fail because of All group",
		expectedKeyName: "my-test-key",
		expectedGroups:  []string{groupAll.ID},
		expectedFailure: true,
	}

	for _, tCase := range []testCase{testCase1, testCase2, testCase3} {
		t.Run(tCase.name, func(t *testing.T) {
			key, err := manager.CreateSetupKey(context.Background(), account.Id, tCase.expectedKeyName, types.SetupKeyReusable, expiresIn,
				tCase.expectedGroups, types.SetupKeyUnlimitedUsage, userID, false, false)

			if tCase.expectedFailure {
				if err == nil {
					t.Fatal("expected to fail")
				}
				return
			}

			if err != nil {
				t.Fatal(err)
			}

			assertKey(t, key, tCase.expectedKeyName, false, tCase.expectedType, tCase.expectedUsedTimes,
				tCase.expectedCreatedAt, tCase.expectedExpiresAt, key.Id,
				tCase.expectedUpdatedAt, tCase.expectedGroups, false)

			// check the corresponding events that should have been generated
			ev := getEvent(t, account.Id, manager, activity.SetupKeyCreated)

			assert.NotNil(t, ev)
			assert.Equal(t, account.Id, ev.AccountID)
			assert.Equal(t, tCase.expectedKeyName, ev.Meta["name"])
			assert.Equal(t, tCase.expectedType, fmt.Sprint(ev.Meta["type"]))
			assert.NotEmpty(t, ev.Meta["key"])
		})
	}

}

func TestGetSetupKeys(t *testing.T) {
	manager, _, err := createManager(t)
	if err != nil {
		t.Fatal(err)
	}

	userID := "testingUser"
	account, err := manager.GetOrCreateAccountByUser(context.Background(), auth.UserAuth{UserId: userID})
	if err != nil {
		t.Fatal(err)
	}

	plainKey, err := manager.CreateSetupKey(context.Background(), account.Id, "key1", types.SetupKeyReusable, time.Hour, nil, types.SetupKeyUnlimitedUsage, userID, false, false)
	if err != nil {
		t.Fatal(err)
	}

	type testCase struct {
		name            string
		keyId           string
		expectedFailure bool
	}

	testCase1 := testCase{
		name:            "Should get existing Setup Key",
		keyId:           plainKey.Id,
		expectedFailure: false,
	}
	testCase2 := testCase{
		name:            "Should fail to get non-existent Setup Key",
		keyId:           "some key",
		expectedFailure: true,
	}

	for _, tCase := range []testCase{testCase1, testCase2} {
		t.Run(tCase.name, func(t *testing.T) {
			key, err := manager.GetSetupKey(context.Background(), account.Id, userID, tCase.keyId)

			if tCase.expectedFailure {
				if err == nil {
					t.Fatal("expected to fail")
				}
				return
			}

			assert.NotEqual(t, plainKey.Key, key.Key)
		})
	}
}

func TestGenerateDefaultSetupKey(t *testing.T) {
	expectedName := "Default key"
	expectedRevoke := false
	expectedType := "reusable"
	expectedUsedTimes := 0
	expectedCreatedAt := time.Now().UTC()
	expectedUpdatedAt := time.Now().UTC()
	expectedExpiresAt := time.Now().UTC().Add(24 * 30 * time.Hour)
	var expectedAutoGroups []string

	key, _ := types.GenerateDefaultSetupKey()

	assertKey(t, key, expectedName, expectedRevoke, expectedType, expectedUsedTimes, expectedCreatedAt,
		expectedExpiresAt, key.Id, expectedUpdatedAt, expectedAutoGroups, true)

}

func TestGenerateSetupKey(t *testing.T) {
	expectedName := "key"
	expectedRevoke := false
	expectedType := "one-off"
	expectedUsedTimes := 0
	expectedCreatedAt := time.Now().UTC()
	expectedExpiresAt := time.Now().UTC().Add(time.Hour)
	expectedUpdatedAt := time.Now().UTC()
	var expectedAutoGroups []string

	key, _ := types.GenerateSetupKey(expectedName, types.SetupKeyOneOff, time.Hour, []string{}, types.SetupKeyUnlimitedUsage, false, false)

	assertKey(t, key, expectedName, expectedRevoke, expectedType, expectedUsedTimes, expectedCreatedAt,
		expectedExpiresAt, key.Id, expectedUpdatedAt, expectedAutoGroups, true)

}

func TestSetupKey_IsValid(t *testing.T) {
	validKey, _ := types.GenerateSetupKey("valid key", types.SetupKeyOneOff, time.Hour, []string{}, types.SetupKeyUnlimitedUsage, false, false)
	if !validKey.IsValid() {
		t.Errorf("expected key to be valid, got invalid %v", validKey)
	}

	// expired
	expiredKey, _ := types.GenerateSetupKey("invalid key", types.SetupKeyOneOff, -time.Hour, []string{}, types.SetupKeyUnlimitedUsage, false, false)
	if expiredKey.IsValid() {
		t.Errorf("expected key to be invalid due to expiration, got valid %v", expiredKey)
	}

	// revoked
	revokedKey, _ := types.GenerateSetupKey("invalid key", types.SetupKeyOneOff, time.Hour, []string{}, types.SetupKeyUnlimitedUsage, false, false)
	revokedKey.Revoked = true
	if revokedKey.IsValid() {
		t.Errorf("expected revoked key to be invalid, got valid %v", revokedKey)
	}

	// overused
	overUsedKey, _ := types.GenerateSetupKey("invalid key", types.SetupKeyOneOff, time.Hour, []string{}, types.SetupKeyUnlimitedUsage, false, false)
	overUsedKey.UsedTimes = 1
	if overUsedKey.IsValid() {
		t.Errorf("expected overused key to be invalid, got valid %v", overUsedKey)
	}

	// overused
	reusableKey, _ := types.GenerateSetupKey("valid key", types.SetupKeyReusable, time.Hour, []string{}, types.SetupKeyUnlimitedUsage, false, false)
	reusableKey.UsedTimes = 99
	if !reusableKey.IsValid() {
		t.Errorf("expected reusable key to be valid when used many times, got valid %v", reusableKey)
	}
}

func assertKey(t *testing.T, key *types.SetupKey, expectedName string, expectedRevoke bool, expectedType string,
	expectedUsedTimes int, expectedCreatedAt time.Time, expectedExpiresAt time.Time, expectedID string,
	expectedUpdatedAt time.Time, expectedAutoGroups []string, expectHashedKey bool) {
	t.Helper()
	if key.Name != expectedName {
		t.Errorf("expected setup key to have Name %v, got %v", expectedName, key.Name)
	}

	if key.Revoked != expectedRevoke {
		t.Errorf("expected setup key to have Revoke %v, got %v", expectedRevoke, key.Revoked)
	}

	if string(key.Type) != expectedType {
		t.Errorf("expected setup key to have Type %v, got %v", expectedType, key.Type)
	}

	if key.UsedTimes != expectedUsedTimes {
		t.Errorf("expected setup key to have UsedTimes = %v, got %v", expectedUsedTimes, key.UsedTimes)
	}

	if key.GetExpiresAt().Sub(expectedExpiresAt).Round(time.Hour) != 0 {
		t.Errorf("expected setup key to have ExpiresAt ~ %v, got %v", expectedExpiresAt, key.GetExpiresAt())
	}

	if key.UpdatedAt.Sub(expectedUpdatedAt).Round(time.Hour) != 0 {
		t.Errorf("expected setup key to have UpdatedAt ~ %v, got %v", expectedUpdatedAt, key.UpdatedAt)
	}

	if key.CreatedAt.Sub(expectedCreatedAt).Round(time.Hour) != 0 {
		t.Errorf("expected setup key to have CreatedAt ~ %v, got %v", expectedCreatedAt, key.CreatedAt)
	}

	if expectHashedKey {
		if !isValidBase64SHA256(key.Key) {
			t.Errorf("expected key to be hashed, got %v", key.Key)
		}
	} else {
		_, err := uuid.Parse(key.Key)
		if err != nil {
			t.Errorf("expected key to be a valid UUID, got %v, %v", key.Key, err)
		}
	}

	if !strings.HasSuffix(key.KeySecret, "****") {
		t.Errorf("expected key secret to be secure, got %v", key.Key)
	}

	if key.Id != expectedID {
		t.Errorf("expected key Id %v, got %v", expectedID, key.Id)
	}

	if len(key.AutoGroups) != len(expectedAutoGroups) {
		t.Errorf("expected key AutoGroups size=%d, got %d", len(expectedAutoGroups), len(key.AutoGroups))
	}
	assert.ElementsMatch(t, key.AutoGroups, expectedAutoGroups, "expected key AutoGroups to be equal")
}

func isValidBase64SHA256(encodedKey string) bool {
	decoded, err := base64.StdEncoding.DecodeString(encodedKey)
	if err != nil {
		return false
	}

	if len(decoded) != sha256.Size {
		return false
	}

	return true
}

func TestSetupKey_Copy(t *testing.T) {

	key, _ := types.GenerateSetupKey("key name", types.SetupKeyOneOff, time.Hour, []string{}, types.SetupKeyUnlimitedUsage, false, false)
	keyCopy := key.Copy()

	assertKey(t, keyCopy, key.Name, key.Revoked, string(key.Type), key.UsedTimes, key.CreatedAt, key.GetExpiresAt(), key.Id,
		key.UpdatedAt, key.AutoGroups, true)

}

func TestSetupKeyAccountPeersUpdate(t *testing.T) {
	runPeerUpdateTest(t, func(t *testing.T) {
		manager, updateManager, account, peer1, peer2, peer3 := setupNetworkMapTest(t)

		err := manager.CreateGroup(context.Background(), account.Id, userID, &types.Group{
			ID:    "groupA",
			Name:  "GroupA",
			Peers: []string{peer1.ID, peer2.ID, peer3.ID},
		})
		assert.NoError(t, err)

		policy := &types.Policy{
			Enabled: true,
			Rules: []*types.PolicyRule{
				{
					Enabled:       true,
					Sources:       []string{"groupA"},
					Destinations:  []string{"group"},
					Bidirectional: true,
					Action:        types.PolicyTrafficActionAccept,
				},
			},
		}
		_, err = manager.SavePolicy(context.Background(), account.Id, userID, policy, true)
		require.NoError(t, err)

		updMsg := updateManager.CreateChannel(context.Background(), peer1.ID)
		t.Cleanup(func() {
			updateManager.CloseChannel(context.Background(), peer1.ID)
		})

		// The setup policy above dispatches affected-peer updates asynchronously; drain
		// any in-flight ones so the assertions only observe the setup-key operations.
		settleAffectedUpdates(updMsg)

		var setupKey *types.SetupKey

		// Creating setup key should not update account peers and not send peer update
		step(t, "creating setup key", func(t *testing.T) {
			done := make(chan struct{})
			go func() {
				peerShouldNotReceiveUpdate(t, updMsg)
				close(done)
			}()

			setupKey, err = manager.CreateSetupKey(context.Background(), account.Id, "key1", types.SetupKeyReusable, time.Hour, nil, 999, userID, false, false)
			assert.NoError(t, err)

			select {
			case <-done:
			case <-time.After(time.Second):
				t.Error("timeout waiting for peerShouldNotReceiveUpdate")
			}
		})

		// Saving setup key should not update account peers and not send peer update
		step(t, "saving setup key", func(t *testing.T) {
			done := make(chan struct{})
			go func() {
				peerShouldNotReceiveUpdate(t, updMsg)
				close(done)
			}()

			_, err = manager.SaveSetupKey(context.Background(), account.Id, setupKey, userID)
			require.NoError(t, err)

			select {
			case <-done:
			case <-time.After(time.Second):
				t.Error("timeout waiting for peerShouldNotReceiveUpdate")
			}
		})
	})
}

func TestDefaultAccountManager_CreateSetupKey_ShouldNotAllowToUpdateRevokedKey(t *testing.T) {
	manager, _, err := createManager(t)
	if err != nil {
		t.Fatal(err)
	}

	userID := "testingUser"
	account, err := manager.GetOrCreateAccountByUser(context.Background(), auth.UserAuth{UserId: userID})
	if err != nil {
		t.Fatal(err)
	}

	key, err := manager.CreateSetupKey(context.Background(), account.Id, "testName", types.SetupKeyReusable, time.Hour, nil, types.SetupKeyUnlimitedUsage, userID, false, false)
	assert.NoError(t, err)

	// revoke the key
	updateKey := key.Copy()
	updateKey.Revoked = true
	_, err = manager.SaveSetupKey(context.Background(), account.Id, updateKey, userID)
	assert.NoError(t, err)

	// re-activate revoked key
	updateKey.Revoked = false
	_, err = manager.SaveSetupKey(context.Background(), account.Id, updateKey, userID)
	assert.Error(t, err, "should not allow to update revoked key")

}

func TestCreateSetupKeyOwner(t *testing.T) {
	manager, _, err := createManager(t)
	require.NoError(t, err)

	ctx := context.Background()
	creatorID := "account_creator"
	account, err := createAccount(manager, "setup-key-owner-account", creatorID, "")
	require.NoError(t, err)

	owner := types.NewOwnerUser("target_owner", "owner@example.com", "Target Owner")
	owner.AccountID = account.Id
	require.NoError(t, manager.Store.SaveUser(ctx, owner))

	otherAccount, err := createAccount(manager, "other-account", "other_creator", "")
	require.NoError(t, err)

	t.Run("defaults owner to creator", func(t *testing.T) {
		key, err := manager.CreateSetupKey(ctx, account.Id, "default-owner", types.SetupKeyReusable,
			time.Hour, nil, types.SetupKeyUnlimitedUsage, creatorID, false, false)
		require.NoError(t, err)

		assert.Equal(t, creatorID, key.OwnerUserID, "creator should own the key when no owner is given")
	})

	t.Run("stores provided owner", func(t *testing.T) {
		key, err := manager.CreateSetupKey(ctx, account.Id, "explicit-owner", types.SetupKeyReusable,
			time.Hour, nil, types.SetupKeyUnlimitedUsage, creatorID, false, false, owner.Id)
		require.NoError(t, err)

		assert.Equal(t, owner.Id, key.OwnerUserID, "provided owner should be stored on the key")

		stored, err := manager.GetSetupKey(ctx, account.Id, creatorID, key.Id)
		require.NoError(t, err)
		assert.Equal(t, owner.Id, stored.OwnerUserID, "owner should be persisted")
	})

	t.Run("rejects owner from another account", func(t *testing.T) {
		_, err := manager.CreateSetupKey(ctx, account.Id, "foreign-owner", types.SetupKeyReusable,
			time.Hour, nil, types.SetupKeyUnlimitedUsage, creatorID, false, false, otherAccount.CreatedBy)
		require.Error(t, err)
		errStatus, ok := status.FromError(err)
		require.True(t, ok, "expected a status error")
		assert.Equal(t, status.InvalidArgument, errStatus.Type())
	})
}

func TestAddPeerWithSetupKeyAssignsOwner(t *testing.T) {
	manager, _, err := createManager(t)
	require.NoError(t, err)

	ctx := context.Background()
	creatorID := "account_creator"
	account, err := createAccount(manager, "setup-key-peer-owner-account", creatorID, "domain.com")
	require.NoError(t, err)

	owner := types.NewOwnerUser("peer_owner", "owner@example.com", "Peer Owner")
	owner.AccountID = account.Id
	require.NoError(t, manager.Store.SaveUser(ctx, owner))

	key, err := manager.CreateSetupKey(ctx, account.Id, "owned-peer-key", types.SetupKeyReusable,
		time.Hour, nil, types.SetupKeyUnlimitedUsage, creatorID, false, false, owner.Id)
	require.NoError(t, err)

	peerKey, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)

	addedPeer, _, _, _, err := manager.AddPeer(ctx, "", key.Key, "", &nbpeer.Peer{
		Key:  peerKey.PublicKey().String(),
		Meta: nbpeer.PeerSystemMeta{Hostname: "owned-peer"},
	}, false)
	require.NoError(t, err)

	assert.Equal(t, owner.Id, addedPeer.UserID, "peer registered with a setup key should inherit the key owner")
	assert.False(t, addedPeer.LoginExpirationEnabled, "login expiration stays disabled for setup-key peers")
	assert.False(t, addedPeer.InactivityExpirationEnabled, "inactivity expiration stays disabled for setup-key peers")
}

func peerGroupIDs(t *testing.T, manager *DefaultAccountManager, accountID, peerID string) []string {
	t.Helper()

	groups, err := manager.Store.GetPeerGroups(context.Background(), store.LockingStrengthNone, accountID, peerID)
	require.NoError(t, err)

	ids := make([]string, 0, len(groups))
	for _, group := range groups {
		ids = append(ids, group.ID)
	}
	return ids
}

func assertGroupMembershipOnce(t *testing.T, groupIDs []string, want ...string) {
	t.Helper()

	for _, groupID := range want {
		count := 0
		for _, id := range groupIDs {
			if id == groupID {
				count++
			}
		}
		assert.Equal(t, 1, count, "peer should be in group %s exactly once", groupID)
	}
}

func TestAddPeerWithSetupKeyInheritsOwnerAutoGroups(t *testing.T) {
	manager, _, err := createManager(t)
	require.NoError(t, err)

	ctx := context.Background()
	creatorID := "account_creator"
	account, err := createAccount(manager, "setup-key-autogroups-account", creatorID, "domain.com")
	require.NoError(t, err)

	keyGroup := &types.Group{ID: "key-group", Name: "key-group"}
	sharedGroup := &types.Group{ID: "shared-group", Name: "shared-group"}
	ownerGroup := &types.Group{ID: "owner-group", Name: "owner-group"}
	for _, group := range []*types.Group{keyGroup, sharedGroup, ownerGroup} {
		require.NoError(t, manager.CreateGroup(ctx, account.Id, creatorID, group))
	}

	owner := types.NewOwnerUser("autogroup_owner", "owner@example.com", "Auto Group Owner")
	owner.AccountID = account.Id
	owner.AutoGroups = []string{sharedGroup.ID, ownerGroup.ID}
	require.NoError(t, manager.Store.SaveUser(ctx, owner))

	key, err := manager.CreateSetupKey(ctx, account.Id, "autogroup-key", types.SetupKeyReusable,
		time.Hour, []string{keyGroup.ID, sharedGroup.ID}, types.SetupKeyUnlimitedUsage, creatorID, false, false, owner.Id)
	require.NoError(t, err)

	peerKey, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)
	addedPeer, _, _, _, err := manager.AddPeer(ctx, "", key.Key, "", &nbpeer.Peer{
		Key:  peerKey.PublicKey().String(),
		Meta: nbpeer.PeerSystemMeta{Hostname: "autogroup-peer"},
	}, false)
	require.NoError(t, err)
	assert.Equal(t, owner.Id, addedPeer.UserID)

	assertGroupMembershipOnce(t, peerGroupIDs(t, manager, account.Id, addedPeer.ID), keyGroup.ID, sharedGroup.ID, ownerGroup.ID)

	// The attributed peer must keep following later changes to the owner's auto groups.
	storedAccount, err := manager.Store.GetAccount(ctx, account.Id)
	require.NoError(t, err)
	storedAccount.Settings.GroupsPropagationEnabled = true
	require.NoError(t, manager.Store.SaveAccount(ctx, storedAccount))

	laterGroup := &types.Group{ID: "later-group", Name: "later-group"}
	require.NoError(t, manager.CreateGroup(ctx, account.Id, creatorID, laterGroup))

	_, err = manager.SaveUser(ctx, account.Id, activity.SystemInitiator, &types.User{
		Id:         owner.Id,
		AccountID:  account.Id,
		Role:       owner.Role,
		AutoGroups: []string{sharedGroup.ID, ownerGroup.ID, laterGroup.ID},
	})
	require.NoError(t, err)

	assert.Contains(t, peerGroupIDs(t, manager, account.Id, addedPeer.ID), laterGroup.ID,
		"later auto group changes should reach peers attributed to the owner")
}

func TestAddPeerWithSetupKeyUsesKeyGroupsWhenOwnerMissing(t *testing.T) {
	manager, _, err := createManager(t)
	require.NoError(t, err)

	ctx := context.Background()
	creatorID := "account_creator"
	account, err := createAccount(manager, "setup-key-missing-owner-account", creatorID, "domain.com")
	require.NoError(t, err)

	keyGroup := &types.Group{ID: "missing-owner-key-group", Name: "missing-owner-key-group"}
	ownerGroup := &types.Group{ID: "missing-owner-owner-group", Name: "missing-owner-owner-group"}
	for _, group := range []*types.Group{keyGroup, ownerGroup} {
		require.NoError(t, manager.CreateGroup(ctx, account.Id, creatorID, group))
	}

	owner := types.NewOwnerUser("missing_owner", "missing@example.com", "Missing Owner")
	owner.AccountID = account.Id
	owner.AutoGroups = []string{ownerGroup.ID}
	require.NoError(t, manager.Store.SaveUser(ctx, owner))

	key, err := manager.CreateSetupKey(ctx, account.Id, "missing-owner-key", types.SetupKeyReusable,
		time.Hour, []string{keyGroup.ID}, types.SetupKeyUnlimitedUsage, creatorID, false, false, owner.Id)
	require.NoError(t, err)
	require.NoError(t, manager.Store.DeleteUser(ctx, account.Id, owner.Id))

	peerKey, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)
	addedPeer, _, _, _, err := manager.AddPeer(ctx, "", key.Key, "", &nbpeer.Peer{
		Key:  peerKey.PublicKey().String(),
		Meta: nbpeer.PeerSystemMeta{Hostname: "missing-owner-peer"},
	}, false)
	require.NoError(t, err, "a missing owner must not fail registration")

	groupIDs := peerGroupIDs(t, manager, account.Id, addedPeer.ID)
	assert.Contains(t, groupIDs, keyGroup.ID, "key auto groups still apply")
	assert.NotContains(t, groupIDs, ownerGroup.ID, "an unresolvable owner contributes no auto groups")
}
