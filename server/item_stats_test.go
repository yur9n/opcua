package server_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/ka1hung/opcua/id"
	"github.com/ka1hung/opcua/server"
	"github.com/ka1hung/opcua/ua"
)

// Stats reports the monitored items of the whole server, and clients can
// read the limits.
func TestMonitoredItemTotalAndCapabilities(t *testing.T) {
	maxItems := ua.NewNumericNodeID(0, id.Server_ServerCapabilities_MaxMonitoredItems)
	perSub := ua.NewNumericNodeID(0, id.Server_ServerCapabilities_MaxMonitoredItemsPerSubscription)

	f := newFixture(t, server.SetLimits(server.Limits{MaxMonitoredItems: 5}))
	a, b := f.anon(t), f.anon(t)
	subA := newSub(t, a)
	monitor(t, f, subA, 3)
	monitor(t, f, newSub(t, b), 4)
	require.Equal(t, 5, f.srv.Stats().MonitoredItems)
	require.NoError(t, subA.Cancel(context.Background()))
	require.Equal(t, 2, f.srv.Stats().MonitoredItems)
	require.Equal(t, uint32(5), read(t, a, maxItems).Value.Value())
	require.Equal(t, uint32(server.DefaultLimits().MaxMonitoredItemsPerSubscription), read(t, a, perSub).Value.Value())

	// 0 and below are no limit, which clients read as 0.
	f = newFixture(t, server.SetLimits(server.Limits{MaxMonitoredItems: -1}))
	require.Equal(t, uint32(0), read(t, f.anon(t), maxItems).Value.Value())
}
