package server_test

import (
	"context"
	"crypto/x509"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/ka1hung/opcua"
	"github.com/ka1hung/opcua/certs"
	"github.com/ka1hung/opcua/server"
	"github.com/ka1hung/opcua/ua"
)

// SessionInfo tells the security of a session and which client
// certificate it uses, so an application can show it and disconnect the
// sessions of a certificate it no longer trusts.
func TestSessionInfoSecurityAndCertificate(t *testing.T) {
	f := newFixture(t)
	f.anon(t)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	eps, err := opcua.GetEndpoints(ctx, f.ep)
	require.NoError(t, err)
	var ep *ua.EndpointDescription
	for _, e := range eps {
		if e.SecurityPolicyURI == ua.SecurityPolicyURIBasic256Sha256 {
			ep = e
		}
	}
	cert, key := testCert(t, "urn:test:client")
	c, err := opcua.NewClient(ep.EndpointURL, opcua.AutoReconnect(false),
		opcua.SecurityFromEndpoint(ep, ua.UserTokenTypeAnonymous),
		opcua.Certificate(cert), opcua.PrivateKey(key), opcua.ApplicationURI("urn:test:client"))
	require.NoError(t, err)
	require.NoError(t, c.Connect(ctx))
	defer c.Close(context.Background())

	parsed, err := x509.ParseCertificate(cert)
	require.NoError(t, err)
	thumb := certs.Thumbprint(parsed)

	var none, secured int
	for _, s := range f.srv.Stats().Sessions {
		switch s.SecurityPolicyURI {
		case ua.SecurityPolicyURINone:
			none++
			require.Equal(t, ua.MessageSecurityModeNone, s.SecurityMode)
			require.Empty(t, s.ClientCertThumbprint)
		case ua.SecurityPolicyURIBasic256Sha256:
			secured++
			require.Equal(t, ua.MessageSecurityModeSignAndEncrypt, s.SecurityMode)
			require.Equal(t, thumb, s.ClientCertThumbprint)
		}
	}
	require.Equal(t, 1, none)
	require.Equal(t, 1, secured)

	// Closing by thumbprint (any case) closes just the secured session.
	require.Equal(t, 1, f.srv.CloseSessionsWithCertificate(strings.ToLower(thumb)))
	require.Len(t, f.srv.Stats().Sessions, 1)
	require.Equal(t, 0, f.srv.CloseSessionsWithCertificate(thumb))
	require.Equal(t, 0, f.srv.CloseSessionsWithCertificate(""))
	_, err = c.Read(ctx, &ua.ReadRequest{NodesToRead: []*ua.ReadValueID{{NodeID: f.id("Temp"), AttributeID: ua.AttributeIDValue}}})
	require.ErrorIs(t, err, ua.StatusBadSessionIDInvalid)
}

// A CreateSession that passed the trust check while the application
// untrusted the certificate and called CloseSessionsWithCertificate must
// not leave a session with that certificate.
func TestCloseSessionsWithCertificateDuringCreate(t *testing.T) {
	store, err := certs.Open(t.TempDir(), certs.Options{})
	require.NoError(t, err)
	cert, key := testCert(t, "urn:test:client")
	parsed, err := x509.ParseCertificate(cert)
	require.NoError(t, err)
	require.NoError(t, store.Trust(parsed))
	thumb := certs.Thumbprint(parsed)

	entered, release := make(chan struct{}, 1), make(chan struct{})
	server.SetCreateSessionHook(func() {
		entered <- struct{}{}
		<-release
	})
	t.Cleanup(func() { server.SetCreateSessionHook(nil) })
	f := newFixture(t, server.TrustStore(store))

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	eps, err := opcua.GetEndpoints(ctx, f.ep)
	require.NoError(t, err)
	var ep *ua.EndpointDescription
	for _, e := range eps {
		if e.SecurityPolicyURI == ua.SecurityPolicyURIBasic256Sha256 {
			ep = e
		}
	}
	c, err := opcua.NewClient(ep.EndpointURL, opcua.AutoReconnect(false),
		opcua.SecurityFromEndpoint(ep, ua.UserTokenTypeAnonymous),
		opcua.Certificate(cert), opcua.PrivateKey(key), opcua.ApplicationURI("urn:test:client"))
	require.NoError(t, err)
	done := make(chan error, 1)
	go func() { done <- c.Connect(ctx) }()
	defer c.Close(context.Background())

	select {
	case <-entered:
	case err := <-done:
		t.Fatalf("connected without CreateSession: %v", err)
	}
	require.NoError(t, store.Untrust(thumb))
	require.Equal(t, 0, f.srv.CloseSessionsWithCertificate(thumb), "the session is not listed yet")
	close(release)
	require.Error(t, <-done)
	for _, s := range f.srv.Stats().Sessions {
		require.NotEqual(t, thumb, s.ClientCertThumbprint, "a session with the untrusted certificate is left")
	}
}
