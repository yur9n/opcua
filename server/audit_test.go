package server_test

import (
	"context"
	"crypto/x509"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/ka1hung/opcua/certs"
	"github.com/ka1hung/opcua/server"
	"github.com/ka1hung/opcua/ua"
	"github.com/ka1hung/opcua/uacp"
	"github.com/ka1hung/opcua/uapolicy"
	"github.com/ka1hung/opcua/uasc"
)

// auditLog collects the events of an AuditHook.
type auditLog struct {
	mu     sync.Mutex
	events []server.AuditEvent
}

func (l *auditLog) hook(ev server.AuditEvent) {
	l.mu.Lock()
	l.events = append(l.events, ev)
	l.mu.Unlock()
}

// wait returns the first event of type t, waiting for it a little.
func (l *auditLog) wait(t *testing.T, typ server.AuditEventType) server.AuditEvent {
	t.Helper()
	var found *server.AuditEvent
	require.Eventually(t, func() bool {
		l.mu.Lock()
		defer l.mu.Unlock()
		for i := range l.events {
			if l.events[i].Type == typ {
				found = &l.events[i]
				return true
			}
		}
		return false
	}, 3*time.Second, 20*time.Millisecond, "no %s event", typ)
	return *found
}

func (l *auditLog) reset() {
	l.mu.Lock()
	l.events = nil
	l.mu.Unlock()
}

func TestAuditSessionLifecycle(t *testing.T) {
	log := &auditLog{}
	f := newFixture(t, server.AuditHook(log.hook))

	c, err := f.client(t, ua.SecurityPolicyURINone, "admin", "secret")
	require.NoError(t, err)
	created := log.wait(t, server.AuditSessionCreated)
	require.NotEmpty(t, created.Session.ID)
	require.Contains(t, created.ClientAddr, "127.0.0.1:")
	require.Equal(t, ua.SecurityPolicyURINone, created.SecurityPolicyURI)

	act := log.wait(t, server.AuditSessionActivated)
	require.Equal(t, created.Session.ID, act.Session.ID)
	require.Equal(t, "admin", act.User)
	require.Equal(t, ua.UserTokenTypeUserName, act.TokenType)
	require.True(t, act.Session.Activated)

	require.NoError(t, c.Close(context.Background()))
	closed := log.wait(t, server.AuditSessionClosed)
	require.Equal(t, created.Session.ID, closed.Session.ID)
	require.Equal(t, ua.StatusOK, closed.Status)
	require.Equal(t, "admin", closed.Session.User)
	require.Equal(t, ua.SecurityPolicyURINone, closed.Session.SecurityPolicyURI)

	// The application closes a session.
	log.reset()
	f.anon(t)
	id := log.wait(t, server.AuditSessionActivated).Session.ID
	require.NoError(t, f.srv.CloseSession(id))
	closed = log.wait(t, server.AuditSessionClosed)
	require.Equal(t, id, closed.Session.ID)
	require.Equal(t, ua.StatusBadSessionClosed, closed.Status)
}

func TestAuditRejectedUser(t *testing.T) {
	log := &auditLog{}
	f := newFixture(t, server.AuditHook(log.hook))
	_, err := f.client(t, ua.SecurityPolicyURIBasic256Sha256, "admin", "wrong")
	require.Error(t, err)
	ev := log.wait(t, server.AuditActivationRejected)
	require.Equal(t, "admin", ev.User)
	require.Equal(t, ua.UserTokenTypeUserName, ev.TokenType)
	require.Equal(t, ua.StatusBadUserAccessDenied, ev.Status)
	require.Contains(t, ev.ClientAddr, "127.0.0.1:")
	require.Equal(t, ua.SecurityPolicyURIBasic256Sha256, ev.SecurityPolicyURI)
	require.NotEmpty(t, ev.ClientCertificate, "the client's application certificate")
	require.False(t, ev.Session.Activated)
}

func TestAuditTooManySessions(t *testing.T) {
	log := &auditLog{}
	f := newFixture(t, server.AuditHook(log.hook), server.SetLimits(server.Limits{MaxSessions: 1}))
	f.anon(t)
	_, err := f.client(t, ua.SecurityPolicyURINone, "", "")
	require.Error(t, err)
	ev := log.wait(t, server.AuditSessionRejected)
	require.Equal(t, ua.StatusBadTooManySessions, ev.Status)
	require.Empty(t, ev.Session.ID)
	require.Contains(t, ev.ClientAddr, "127.0.0.1:")
}

func TestAuditShutdownClosesSessions(t *testing.T) {
	log := &auditLog{}
	f := newFixture(t, server.AuditHook(log.hook))
	f.anon(t)
	log.wait(t, server.AuditSessionActivated)
	require.NoError(t, f.srv.Close())
	require.Equal(t, ua.StatusBadShutdown, log.wait(t, server.AuditSessionClosed).Status)
}

// An untrusted client certificate, and one with a key too short to be
// used, are reported when the secure channel is refused.
func TestAuditChannelRejected(t *testing.T) {
	log := &auditLog{}
	store, err := certs.Open(t.TempDir(), certs.Options{})
	require.NoError(t, err)
	srvCert, srvKey := testCert(t, "urn:test:server")
	ep := startSecuredServer(t, srvCert, srvKey,
		server.EnableSecurity("Basic256Sha256", ua.MessageSecurityModeSignAndEncrypt),
		server.TrustStore(store), server.AuditHook(log.hook))

	cliCert, cliKey := testCert(t, "urn:test:client")
	require.Error(t, openChannelAs(t, ep, srvCert, cliCert, cliKey))
	ev := log.wait(t, server.AuditChannelRejected)
	require.Equal(t, ua.StatusBadCertificateUntrusted, ev.Status)
	require.Equal(t, cliCert, ev.ClientCertificate)
	require.Equal(t, ua.SecurityPolicyURIBasic256Sha256, ev.SecurityPolicyURI)
	require.Contains(t, ev.ClientAddr, "127.0.0.1:")
	require.Empty(t, ev.Session.ID)

	// A trusted certificate whose key is too short is refused when the
	// server sets up the asymmetric algorithm. (This package's client
	// will not use a short key of its own, so the test pairs the short
	// certificate with a long signing key; the server never gets that far.)
	log.reset()
	weak, _ := testCertBits(t, "urn:test:weak", 1024)
	wc, err := x509.ParseCertificate(weak)
	require.NoError(t, err)
	require.NoError(t, store.Trust(wc))
	require.Error(t, openChannelAs(t, ep, srvCert, weak, cliKey))
	ev = log.wait(t, server.AuditChannelRejected)
	require.Equal(t, weak, ev.ClientCertificate)
	require.ErrorContains(t, ev.Err, "key size")

	// Any other reason to refuse the channel is reported the same way,
	// such as a policy the server does not offer.
	log.reset()
	require.ErrorIs(t, openChannel(t, ep, srvCert, ua.SecurityPolicyURIAes256Sha256RsaPss, ua.MessageSecurityModeSignAndEncrypt),
		ua.StatusBadSecurityPolicyRejected)
	ev = log.wait(t, server.AuditChannelRejected)
	require.Equal(t, ua.StatusBadSecurityPolicyRejected, ev.Status)
	require.Empty(t, ev.SecurityPolicyURI)
}

// A panic in the hook does not take the server down.
func TestAuditHookPanic(t *testing.T) {
	f := newFixture(t, server.AuditHook(func(server.AuditEvent) { panic("boom") }))
	c := f.anon(t)
	require.Equal(t, ua.StatusOK, read(t, c, f.id("Temp")).Status)
}

// A CreateSession whose certificate is not the channel's is reported with
// the channel certificate, which the client proved it holds, not with the
// one it claims.
func TestAuditSessionRejectedChannelCertificate(t *testing.T) {
	log := &auditLog{}
	srvCert, srvKey := testCert(t, "urn:test:server")
	ep := startSecuredServer(t, srvCert, srvKey,
		server.EnableSecurity("Basic256Sha256", ua.MessageSecurityModeSignAndEncrypt),
		server.AuditHook(log.hook))
	cliCert, cliKey := testCert(t, "urn:test:client")
	other, _ := testCert(t, "urn:test:other")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := uacp.Dial(ctx, ep)
	require.NoError(t, err)
	defer conn.Close()
	sc, err := uasc.NewSecureChannel(ep, conn, &uasc.Config{
		SecurityPolicyURI: ua.SecurityPolicyURIBasic256Sha256,
		SecurityMode:      ua.MessageSecurityModeSignAndEncrypt,
		Certificate:       cliCert,
		LocalKey:          cliKey,
		RemoteCertificate: srvCert,
		Thumbprint:        uapolicy.Thumbprint(srvCert),
		Lifetime:          uint32(time.Hour / time.Millisecond),
		RequestTimeout:    3 * time.Second,
	}, make(chan error, 4))
	require.NoError(t, err)
	require.NoError(t, sc.Open(ctx))
	defer sc.Close()

	req := &ua.CreateSessionRequest{
		ClientDescription:       &ua.ApplicationDescription{ApplicationURI: "urn:test:other"},
		EndpointURL:             ep,
		SessionName:             "claims another certificate",
		ClientNonce:             make([]byte, 32),
		ClientCertificate:       other,
		RequestedSessionTimeout: 60000,
	}
	_ = sc.SendRequest(ctx, req, nil, func(ua.Response) error { return nil })
	ev := log.wait(t, server.AuditSessionRejected)
	require.Equal(t, ua.StatusBadSecurityChecksFailed, ev.Status)
	require.Equal(t, cliCert, ev.ClientCertificate)
}

// A session that does not log in within ActivationTimeout is reported with
// a reason of its own, not as timed out.
func TestAuditActivationTimeout(t *testing.T) {
	log := &auditLog{}
	f := newFixture(t, server.AuditHook(log.hook), server.SetLimits(server.Limits{ActivationTimeout: 500 * time.Millisecond}))
	_, err := f.client(t, ua.SecurityPolicyURINone, "admin", "wrong")
	require.Error(t, err)
	rejected := log.wait(t, server.AuditActivationRejected)
	closed := log.wait(t, server.AuditSessionClosed)
	require.Equal(t, ua.StatusBadSessionNotActivated, closed.Status)
	require.Equal(t, rejected.Session.ID, closed.Session.ID)
	require.False(t, closed.Session.Activated)
}

// Closing by certificate reports the same reason as CloseSession.
func TestAuditCloseSessionsWithCertificate(t *testing.T) {
	log := &auditLog{}
	f := newFixture(t, server.AuditHook(log.hook))
	_, err := f.client(t, ua.SecurityPolicyURIBasic256Sha256, "admin", "secret")
	require.NoError(t, err)
	thumb := log.wait(t, server.AuditSessionActivated).Session.ClientCertThumbprint
	require.Equal(t, 1, f.srv.CloseSessionsWithCertificate(thumb))
	closed := log.wait(t, server.AuditSessionClosed)
	require.Equal(t, ua.StatusBadSessionClosed, closed.Status)
	require.Equal(t, thumb, closed.Session.ClientCertThumbprint)
	require.NotEmpty(t, closed.ClientCertificate)
}

// Sessions Reconfigure closes are reported with what is no longer enabled.
func TestAuditReconfigure(t *testing.T) {
	log := &auditLog{}
	f := newReconfFixture(t, server.AuditHook(log.hook))
	_, err := f.client(t, ua.SecurityPolicyURIBasic256Sha256, "admin", "secret")
	require.NoError(t, err)
	log.reset()
	require.NoError(t, f.srv.Reconfigure(f.withLimits(server.Limits{})...), "only None now")
	closed := log.wait(t, server.AuditSessionClosed)
	require.Equal(t, ua.StatusBadSecurityPolicyRejected, closed.Status)
	require.Equal(t, ua.SecurityPolicyURIBasic256Sha256, closed.Session.SecurityPolicyURI)

	f.anon(t)
	log.reset()
	require.NoError(t, f.srv.Reconfigure(f.with(
		server.EnableSecurity("None", ua.MessageSecurityModeNone),
		server.EnableAuthMode(ua.UserTokenTypeUserName),
	)...))
	require.Equal(t, ua.StatusBadIdentityTokenRejected, log.wait(t, server.AuditSessionClosed).Status)
}

// The AuditHook may call Reconfigure, even for the sessions Reconfigure
// closes.
func TestReconfigureFromAuditHook(t *testing.T) {
	cert, key := testCert(t, "urn:test:server")
	port := freePort(t)
	var srv *server.Server
	var anonOnly []server.Option
	hookErr := make(chan error, 8)
	hook := server.AuditHook(func(ev server.AuditEvent) {
		if ev.Type == server.AuditSessionClosed {
			hookErr <- srv.Reconfigure(anonOnly...) // must not deadlock
		}
	})
	anonOnly = []server.Option{
		server.Certificate(cert), server.PrivateKey(key), server.EndPoint("127.0.0.1", port),
		server.EnableSecurity("None", ua.MessageSecurityModeNone),
		server.EnableAuthMode(ua.UserTokenTypeAnonymous),
		hook,
	}
	srv = server.New(append(anonOnly,
		server.EnableAuthMode(ua.UserTokenTypeUserName),
		server.UserNameAuthenticator(func(ctx context.Context, user, pass string) (*server.Identity, error) {
			return &server.Identity{}, nil
		}))...)
	require.NoError(t, srv.Start(context.Background()))
	defer srv.Close()
	f := &fixture{srv: srv, ep: endpointURL(port)}
	_, err := f.client(t, ua.SecurityPolicyURINone, "admin", "x")
	require.NoError(t, err)

	done := make(chan error, 1)
	go func() { done <- srv.Reconfigure(anonOnly...) }()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("Reconfigure deadlocked with an AuditHook that calls it")
	}
	select {
	case err := <-hookErr:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("no AuditSessionClosed")
	}
}
