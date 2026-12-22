package server_test

import (
	"bytes"
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/ka1hung/opcua/server"
	"github.com/ka1hung/opcua/ua"
)

// MaxMessageSize lets clients send requests larger than the default
// 2 MiB.
func TestMaxMessageSize(t *testing.T) {
	big := bytes.Repeat([]byte{7}, 3<<20)
	for _, tc := range []struct {
		name string
		opts []server.Option
		ok   bool
	}{
		{"default 2 MiB", nil, false},
		{"8 MiB", []server.Option{server.MaxMessageSize(8 << 20)}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, tc.opts...)
			_, err := f.srv.AddVariable(f.id("Points"), server.VariableSpec{
				NodeID: f.id("Blob"), BrowseName: "Blob", DataType: ua.TypeIDByteString, Writable: true,
			})
			require.NoError(t, err)
			c, err := f.client(t, ua.SecurityPolicyURINone, "admin", "secret")
			require.NoError(t, err)
			if !tc.ok {
				resp, err := c.Write(context.Background(), &ua.WriteRequest{NodesToWrite: []*ua.WriteValue{{
					NodeID: f.id("Blob"), AttributeID: ua.AttributeIDValue,
					Value: &ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant(big)},
				}}})
				require.True(t, err != nil || resp.Results[0] != ua.StatusOK, "the server refuses a 3 MiB request")
				return
			}
			require.Equal(t, ua.StatusOK, write(t, c, f.id("Blob"), big))
			v, err := f.srv.Value(f.id("Blob"))
			require.NoError(t, err)
			require.Len(t, v.Value.Value(), len(big))
		})
	}
}
