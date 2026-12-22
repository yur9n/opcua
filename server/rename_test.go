package server_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/ka1hung/opcua"
	"github.com/ka1hung/opcua/id"
	"github.com/ka1hung/opcua/server"
	"github.com/ka1hung/opcua/ua"
)

// Renaming a node keeps its NodeId, so subscriptions keep working.
func TestSetDisplayNameAndDescription(t *testing.T) {
	f := newFixture(t)
	c := f.anon(t)
	ctx := context.Background()
	ch, st := subscribe(t, c, f.id("Temp"), nil)
	require.Equal(t, ua.StatusOK, st)
	require.NotNil(t, next(t, ch, 2*time.Second), "initial value")

	require.NoError(t, f.srv.SetDisplayName(f.id("Temp"), "Supply air temperature"))
	require.NoError(t, f.srv.SetDescription(f.id("Temp"), "AHU 1, °C"))

	resp, err := c.Read(ctx, &ua.ReadRequest{NodesToRead: []*ua.ReadValueID{
		{NodeID: f.id("Temp"), AttributeID: ua.AttributeIDDisplayName},
		{NodeID: f.id("Temp"), AttributeID: ua.AttributeIDDescription},
		{NodeID: f.id("Temp"), AttributeID: ua.AttributeIDBrowseName},
	}})
	require.NoError(t, err)
	require.Equal(t, "Supply air temperature", resp.Results[0].Value.LocalizedText().Text)
	require.Equal(t, "AHU 1, °C", resp.Results[1].Value.LocalizedText().Text)
	require.Equal(t, "Temp", resp.Results[2].Value.QualifiedName().Name, "BrowseName is unchanged")

	refs, err := c.Browse(ctx, &ua.BrowseRequest{NodesToBrowse: []*ua.BrowseDescription{{
		NodeID: f.id("Points"), BrowseDirection: ua.BrowseDirectionForward,
		ReferenceTypeID: ua.NewNumericNodeID(0, id.HierarchicalReferences), IncludeSubtypes: true,
		ResultMask: uint32(ua.BrowseResultMaskAll),
	}}})
	require.NoError(t, err)
	names := map[string]string{}
	for _, r := range refs.Results[0].References {
		names[r.NodeID.NodeID.String()] = r.DisplayName.Text
	}
	require.Equal(t, "Supply air temperature", names[f.id("Temp").String()])

	// The value subscription is not affected.
	require.NoError(t, f.srv.SetValue(f.id("Temp"), 30.0, ua.StatusOK, time.Time{}))
	dv := next(t, ch, 2*time.Second)
	require.NotNil(t, dv)
	require.Equal(t, 30.0, dv.Value.Value())

	// An empty name falls back to the BrowseName.
	require.NoError(t, f.srv.SetDisplayName(f.id("Temp"), ""))
	resp, err = c.Read(ctx, &ua.ReadRequest{NodesToRead: []*ua.ReadValueID{{NodeID: f.id("Temp"), AttributeID: ua.AttributeIDDisplayName}}})
	require.NoError(t, err)
	require.Equal(t, "Temp", resp.Results[0].Value.LocalizedText().Text)

	require.ErrorIs(t, f.srv.SetDisplayName(f.id("Missing"), "x"), ua.StatusBadNodeIDUnknown)
	require.Error(t, f.srv.SetDescription(server.ObjectsFolder, "x"), "standard nodes stay as they are")
}

// A monitored item of the DisplayName attribute reports a rename.
func TestDisplayNameMonitoredItem(t *testing.T) {
	f := newFixture(t)
	c := f.anon(t)
	ctx := context.Background()
	ch := make(chan *opcua.PublishNotificationData, 32)
	sub, err := c.Subscribe(ctx, &opcua.SubscriptionParameters{Interval: 50 * time.Millisecond}, ch)
	require.NoError(t, err)
	defer sub.Cancel(ctx)
	req := opcua.NewMonitoredItemCreateRequestWithDefaults(f.id("Temp"), ua.AttributeIDDisplayName, 1)
	req.RequestedParameters.SamplingInterval = 50
	res, err := sub.Monitor(ctx, ua.TimestampsToReturnBoth, req)
	require.NoError(t, err)
	require.Equal(t, ua.StatusOK, res.Results[0].StatusCode)
	require.Equal(t, "Temp", next(t, ch, 2*time.Second).Value.LocalizedText().Text)

	require.NoError(t, f.srv.SetDisplayName(f.id("Temp"), "Renamed"))
	dv := next(t, ch, 2*time.Second)
	require.NotNil(t, dv)
	require.Equal(t, "Renamed", dv.Value.LocalizedText().Text)
}
