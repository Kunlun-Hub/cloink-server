package networktraffic

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestEventToAPIResponseUsesPersistedEventID(t *testing.T) {
	now := time.Now().UTC()
	event := &Event{
		ID:          "event-id",
		FlowID:      "shared-flow-id",
		Timestamp:   now,
		WindowStart: now,
		WindowEnd:   now,
	}

	response := event.ToAPIResponse()
	require.Equal(t, "event-id", response.Id)
	require.Equal(t, "shared-flow-id", response.FlowId)
}

func TestIsResourceEndpointType(t *testing.T) {
	for _, endpointType := range ResourceEndpointTypes {
		require.True(t, IsResourceEndpointType(endpointType), "type %q must count as resource access", endpointType)
	}
	require.False(t, IsResourceEndpointType(EndpointTypePeer))
	require.False(t, IsResourceEndpointType(EndpointTypeUnknown))
	require.False(t, IsResourceEndpointType(""))
}
