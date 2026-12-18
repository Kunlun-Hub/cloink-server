package store

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/management/internals/modules/networktraffic"
	"github.com/netbirdio/netbird/management/server/types"
)

func TestSqlStoreNetworkTrafficEventsIdempotenceFiltersAndCleanup(t *testing.T) {
	ctx := context.Background()
	dbStore, cleanup, err := NewTestStoreFromSQL(ctx, "", t.TempDir())
	require.NoError(t, err)
	t.Cleanup(cleanup)
	// Policies carry an account foreign key that Postgres enforces, so the
	// account has to exist before the policy is created.
	require.NoError(t, dbStore.SaveAccount(ctx, &types.Account{
		Id:        "account-1",
		CreatedAt: time.Now().UTC(),
	}))
	require.NoError(t, dbStore.CreatePolicy(ctx, &types.Policy{
		ID: "policy-1", AccountID: "account-1", Name: "Allow Web",
		Rules: []*types.PolicyRule{{ID: "rule-1", PolicyID: "policy-1", Name: "HTTPS"}},
	}))
	policy, err := dbStore.GetNetworkTrafficPolicy(ctx, LockingStrengthNone, "account-1", "rule-1")
	require.NoError(t, err)
	require.Equal(t, "policy-1", policy.ID)
	require.Equal(t, "Allow Web", policy.Name)

	now := time.Now().UTC().Truncate(time.Microsecond)
	base := func(id string, timestamp time.Time) *networktraffic.Event {
		return &networktraffic.Event{
			ID: "event-" + id, AccountID: "account-1", FlowID: "flow-" + id,
			Timestamp: timestamp, WindowStart: timestamp, WindowEnd: timestamp,
			EventType: networktraffic.EndpointTypeUnknown, Direction: "EGRESS", Protocol: 6,
			UserEmail: "Alice@Example.com", SourceName: "Laptop", DestinationName: "Server",
		}
	}

	require.NoError(t, dbStore.CreateNetworkTrafficEvent(ctx, base("old", now.Add(-2*time.Hour))))
	require.NoError(t, dbStore.CreateNetworkTrafficEvent(ctx, base("new-1", now.Add(-10*time.Minute))))
	require.NoError(t, dbStore.CreateNetworkTrafficEvent(ctx, base("new-2", now.Add(-5*time.Minute))))
	retryOriginal := base("new-3", now)
	retryOriginal.RxBytes = 30
	require.NoError(t, dbStore.CreateNetworkTrafficEvent(ctx, retryOriginal))
	// A retry keeps the first persisted payload even if a malformed replay changes it.
	retryChanged := base("new-3", now)
	retryChanged.FlowID = "changed-flow"
	retryChanged.RxBytes = 999
	require.NoError(t, dbStore.CreateNetworkTrafficEvent(ctx, retryChanged))

	start := now.Add(-30 * time.Minute)
	end := now.Add(time.Minute)
	filter := networktraffic.Filter{
		Page: 1, PageSize: 10, SortBy: "timestamp", SortOrd: "desc",
		Search:    func() *string { value := "alice@example"; return &value }(),
		StartDate: &start, EndDate: &end,
	}
	events, total, err := dbStore.GetAccountNetworkTrafficEvents(ctx, LockingStrengthNone, "account-1", filter)
	require.NoError(t, err)
	require.Equal(t, int64(3), total)
	require.Len(t, events, 3)

	deleted, err := dbStore.CleanupNetworkTrafficEvents(ctx, now.Add(-time.Hour), 2)
	require.NoError(t, err)
	require.Equal(t, int64(2), deleted)

	filter.Search = nil
	filter.StartDate = nil
	filter.EndDate = nil
	events, total, err = dbStore.GetAccountNetworkTrafficEvents(ctx, LockingStrengthNone, "account-1", filter)
	require.NoError(t, err)
	require.Equal(t, int64(2), total)
	require.Len(t, events, 2)
	require.Equal(t, "event-new-3", events[0].ID)
	require.Equal(t, "event-new-2", events[1].ID)
	response := events[0].ToAPIResponse()
	require.Equal(t, "event-new-3", response.Id)
	require.Equal(t, "flow-new-3", response.FlowId)
	require.Equal(t, "flow-new-3", events[0].FlowID)
	require.Equal(t, int64(30), events[0].RxBytes)
}

func TestSqlStoreNetworkTrafficResourceOnlyFilter(t *testing.T) {
	ctx := context.Background()
	dbStore, cleanup, err := NewTestStoreFromSQL(ctx, "", t.TempDir())
	require.NoError(t, err)
	t.Cleanup(cleanup)

	now := time.Now().UTC().Truncate(time.Microsecond)
	event := func(id, sourceType, destinationType string, offset time.Duration) *networktraffic.Event {
		return &networktraffic.Event{
			ID: "event-" + id, AccountID: "account-1", FlowID: "flow-" + id,
			Timestamp: now.Add(offset), WindowStart: now.Add(offset), WindowEnd: now.Add(offset),
			EventType: networktraffic.EndpointTypeUnknown, Direction: "EGRESS", Protocol: 6,
			ReporterID: "peer-1", SourceID: "peer-1", SourceType: sourceType, SourceName: "Laptop",
			DestinationID: "endpoint-" + id, DestinationType: destinationType, DestinationName: "Target",
		}
	}

	require.NoError(t, dbStore.CreateNetworkTrafficEvent(ctx, event("p2p", networktraffic.EndpointTypePeer, networktraffic.EndpointTypePeer, -4*time.Minute)))
	require.NoError(t, dbStore.CreateNetworkTrafficEvent(ctx, event("resource", networktraffic.EndpointTypePeer, networktraffic.EndpointTypeHostResource, -3*time.Minute)))
	require.NoError(t, dbStore.CreateNetworkTrafficEvent(ctx, event("reverse", networktraffic.EndpointTypeHostResource, networktraffic.EndpointTypePeer, -2*time.Minute)))
	require.NoError(t, dbStore.CreateNetworkTrafficEvent(ctx, event("subnet", networktraffic.EndpointTypePeer, networktraffic.EndpointTypeSubnetResource, -90*time.Second)))
	require.NoError(t, dbStore.CreateNetworkTrafficEvent(ctx, event("unknown", networktraffic.EndpointTypeUnknown, networktraffic.EndpointTypeUnknown, -time.Minute)))
	require.NoError(t, dbStore.CreateNetworkTrafficEvent(ctx, event("domain", networktraffic.EndpointTypePeer, networktraffic.EndpointTypeDomainResource, -30*time.Second)))

	base := networktraffic.Filter{Page: 1, PageSize: 10, SortBy: "timestamp", SortOrd: "desc"}
	events, total, err := dbStore.GetAccountNetworkTrafficEvents(ctx, LockingStrengthNone, "account-1", base)
	require.NoError(t, err)
	require.Equal(t, int64(6), total)
	require.Len(t, events, 6)

	// Resource access keeps both directions of a resource flow and drops P2P.
	resourceOnly := base
	resourceOnly.ResourceOnly = true
	events, total, err = dbStore.GetAccountNetworkTrafficEvents(ctx, LockingStrengthNone, "account-1", resourceOnly)
	require.NoError(t, err)
	require.Equal(t, int64(4), total)
	require.Len(t, events, 4)
	require.Equal(t, "event-domain", events[0].ID)
	require.Equal(t, "event-subnet", events[1].ID)
	require.Equal(t, "event-reverse", events[2].ID)
	require.Equal(t, "event-resource", events[3].ID)

	destinationType := networktraffic.EndpointTypeHostResource
	byDestination := base
	byDestination.DestinationType = &destinationType
	events, total, err = dbStore.GetAccountNetworkTrafficEvents(ctx, LockingStrengthNone, "account-1", byDestination)
	require.NoError(t, err)
	require.Equal(t, int64(1), total)
	require.Len(t, events, 1)
	require.Equal(t, "event-resource", events[0].ID)

	// Grouped queries share the same filter, so the page totals stay consistent.
	groups, groupTotal, err := dbStore.GetAccountNetworkTrafficGroups(ctx, LockingStrengthNone, "account-1", resourceOnly)
	require.NoError(t, err)
	require.Equal(t, int64(4), groupTotal)
	require.Len(t, groups, 4)
}
