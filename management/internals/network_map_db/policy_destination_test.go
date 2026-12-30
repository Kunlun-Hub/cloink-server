package networkmapdb_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/shared/management/networkmap/nmdata"
)

// Destination network and multi-resource rule targets must survive the
// network-map read on every store engine (SQLite by default, Postgres when
// NETBIRD_STORE_ENGINE=postgres). CLOINK: policy-network-dest.
func TestGetPolicies_PolicyDestinationTargets(t *testing.T) {
	ctx := context.Background()
	accountStore, nmStore := newEngineStores(t)

	const accountID = "acc-nmap-policy-dest"
	require.NoError(t, accountStore.SaveAccount(ctx, &types.Account{
		Id:        accountID,
		Peers:     map[string]*nbpeer.Peer{},
		Groups:    map[string]*types.Group{},
		Domain:    "dest.example.com",
		CreatedBy: "owner",
	}), "seed the account the policy belongs to")

	require.NoError(t, accountStore.CreatePolicy(ctx, &types.Policy{
		ID:        "policy-dest",
		PublicID:  "policy-dest-public",
		AccountID: accountID,
		Name:      "dest targets",
		Enabled:   true,
		Rules: []*types.PolicyRule{{
			Enabled:              true,
			Name:                 "rule-dest",
			Sources:              []string{"group-src"},
			DestinationNetworks:  []string{"net-1", "net-2"},
			DestinationResources: []types.Resource{{ID: "res-1", Type: types.ResourceTypeHost}},
			Action:               types.PolicyTrafficActionAccept,
			Protocol:             types.PolicyRuleProtocolALL,
		}},
	}))

	tx, err := nmStore.BeginTx(ctx)
	require.NoError(t, err, "begin networkmap read transaction")
	t.Cleanup(func() { _ = tx.RollbackTx(ctx) })

	policies, resourceIdx, groupIdx, networkIdx, err := tx.GetPolicies(ctx, accountID)
	require.NoError(t, err, "read policies")

	require.Len(t, policies, 1)
	require.Len(t, policies[0].Rules, 1)
	assert.ElementsMatch(t, []string{"net-1", "net-2"}, policies[0].Rules[0].DestinationNetworks,
		"destination networks must survive the query")
	assert.Equal(t, []nmdata.Resource{{ID: "res-1", Type: "host"}}, policies[0].Rules[0].DestinationResources,
		"destination resources must survive the query")
	assert.Equal(t, map[string]map[string]any{
		"policy-dest": {"res-1": struct{}{}},
	}, resourceIdx)
	assert.Empty(t, groupIdx)
	assert.Equal(t, map[string]map[string]any{
		"policy-dest": {"net-1": struct{}{}, "net-2": struct{}{}},
	}, networkIdx)
}
