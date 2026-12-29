package networkmap_sqlite_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	networkmap_sqlite "github.com/netbirdio/netbird/management/internals/network_map_db/sqlite"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/shared/management/networkmap/nmdata"
)

// GetPoliciesQuery names its columns explicitly, while the schema they live in
// comes from AutoMigrate over types.PolicyRule. Nothing makes the compiler
// relate the two, so a column added to the query without a matching model field
// only fails at runtime, on every policy read. Run the real query against a
// real migrated store.
func TestGetPolicies_QueryMatchesMigratedSchema(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("NETBIRD_STORE_ENGINE", string(types.SqliteStoreEngine))

	_, cleanup, err := store.NewTestStoreFromSQL(context.Background(), "", dir)
	require.NoError(t, err)
	t.Cleanup(cleanup)

	conn, err := networkmap_sqlite.NewSqliteStore("store.db", dir)
	require.NoError(t, err)

	_, _, _, _, err = conn.UsingConn().GetPolicies(context.Background(), "nonexistent-account")
	require.NoError(t, err, "every column GetPoliciesQuery selects must exist in the migrated schema")
}

func TestGetPolicies_PreservesUserLists(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("NETBIRD_STORE_ENGINE", string(types.SqliteStoreEngine))

	s, cleanup, err := store.NewTestStoreFromSQL(context.Background(), "", dir)
	require.NoError(t, err)
	t.Cleanup(cleanup)

	const accountID = "user-list-account"
	require.NoError(t, s.CreatePolicy(context.Background(), &types.Policy{
		ID:        "user-list-policy",
		AccountID: accountID,
		Enabled:   true,
		Rules: []*types.PolicyRule{{
			Enabled:           true,
			Sources:           []string{"group-src"},
			SourcesUsers:      []string{"user-src"},
			Destinations:      []string{"group-dst"},
			DestinationsUsers: []string{"user-dst"},
			Action:            types.PolicyTrafficActionAccept,
			Protocol:          types.PolicyRuleProtocolALL,
		}},
	}))

	conn, err := networkmap_sqlite.NewSqliteStore("store.db", dir)
	require.NoError(t, err)

	policies, _, _, _, err := conn.UsingConn().GetPolicies(context.Background(), accountID)
	require.NoError(t, err)
	require.Len(t, policies, 1)
	require.Len(t, policies[0].Rules, 1)
	assert := require.New(t)
	assert.ElementsMatch([]string{"group-src"}, policies[0].Rules[0].Sources)
	assert.ElementsMatch([]string{"user-src"}, policies[0].Rules[0].SourcesUsers)
	assert.ElementsMatch([]string{"group-dst"}, policies[0].Rules[0].Destinations)
	assert.ElementsMatch([]string{"user-dst"}, policies[0].Rules[0].DestinationsUsers)
}

// Destination network and multi-resource targets must survive the SQLite
// network-map query and populate the per-network and per-resource indexes.
func TestGetPolicies_PreservesDestinationTargets(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("NETBIRD_STORE_ENGINE", string(types.SqliteStoreEngine))

	s, cleanup, err := store.NewTestStoreFromSQL(context.Background(), "", dir)
	require.NoError(t, err)
	t.Cleanup(cleanup)

	const accountID = "dest-target-account"
	require.NoError(t, s.CreatePolicy(context.Background(), &types.Policy{
		ID:        "dest-target-policy",
		AccountID: accountID,
		Enabled:   true,
		Rules: []*types.PolicyRule{{
			Enabled:              true,
			Sources:              []string{"group-src"},
			DestinationNetworks:  []string{"net-1", "net-2"},
			DestinationResources: []types.Resource{{ID: "res-1", Type: types.ResourceTypeHost}},
			Action:               types.PolicyTrafficActionAccept,
			Protocol:             types.PolicyRuleProtocolALL,
		}},
	}))

	conn, err := networkmap_sqlite.NewSqliteStore("store.db", dir)
	require.NoError(t, err)

	policies, resourceIdx, _, networkIdx, err := conn.UsingConn().GetPolicies(context.Background(), accountID)
	require.NoError(t, err)
	require.Len(t, policies, 1)
	require.Len(t, policies[0].Rules, 1)
	rule := policies[0].Rules[0]
	assert := require.New(t)
	assert.ElementsMatch([]string{"net-1", "net-2"}, rule.DestinationNetworks)
	assert.Equal([]nmdata.Resource{{ID: "res-1", Type: "host"}}, rule.DestinationResources)
	assert.Equal(map[string]map[string]any{
		"dest-target-policy": {"res-1": struct{}{}},
	}, resourceIdx)
	assert.Equal(map[string]map[string]any{
		"dest-target-policy": {"net-1": struct{}{}, "net-2": struct{}{}},
	}, networkIdx)
}
