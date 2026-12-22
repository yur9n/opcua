package server_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/ka1hung/opcua"
	"github.com/ka1hung/opcua/id"
	"github.com/ka1hung/opcua/server"
	"github.com/ka1hung/opcua/ua"
)

// reconfFixture is a fixture together with the options it was built from,
// so a test can pass a changed set to Reconfigure.
type reconfFixture struct {
	*fixture
	base []server.Option
}

func newReconfFixture(t *testing.T, extra ...server.Option) *reconfFixture {
	t.Helper()
	cert, key := testCert(t, "urn:test:server")
	port := freePort(t)
	base := []server.Option{
		server.Certificate(cert),
		server.PrivateKey(key),
		server.EndPoint("127.0.0.1", port),
		server.UserNameAuthenticator(func(ctx context.Context, user, pass string) (*server.Identity, error) {
			if user == "admin" && pass == "secret" {
				return &server.Identity{Roles: []string{"admin"}}, nil
			}
			return nil, errors.New("bad password")
		}),
	}
	base = append(base, extra...)
	opts := append(append([]server.Option(nil), base...),
		server.EnableSecurity("None", ua.MessageSecurityModeNone),
		server.EnableSecurity("Basic256Sha256", ua.MessageSecurityModeSignAndEncrypt),
		server.EnableAuthMode(ua.UserTokenTypeAnonymous),
		server.EnableAuthMode(ua.UserTokenTypeUserName),
	)
	srv := server.New(opts...)
	ns := srv.AddNamespace("urn:test:points")
	for _, name := range []string{"Temp", "ReadOnly"} {
		_, err := srv.AddVariable(server.ObjectsFolder, server.VariableSpec{
			NodeID: ua.NewStringNodeID(ns, name), BrowseName: name, DataType: ua.TypeIDDouble, Value: 21.5,
		})
		require.NoError(t, err)
	}
	require.NoError(t, srv.Start(context.Background()))
	t.Cleanup(func() { _ = srv.Close() })
	return &reconfFixture{fixture: &fixture{srv: srv, ep: endpointURL(port), cert: cert, ns: ns}, base: base}
}

func (f *reconfFixture) with(opts ...server.Option) []server.Option {
	return append(append([]server.Option(nil), f.base...), opts...)
}

func policies(t *testing.T, ep string) map[string]bool {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	eps, err := opcua.GetEndpoints(ctx, ep)
	require.NoError(t, err)
	out := map[string]bool{}
	for _, e := range eps {
		out[e.SecurityPolicyURI] = true
	}
	return out
}

// Disabling a security policy closes the sessions that use it and leaves
// the others connected.
func TestReconfigureSecurityPolicy(t *testing.T) {
	f := newReconfFixture(t)
	anon := f.anon(t)
	secured, err := f.client(t, ua.SecurityPolicyURIBasic256Sha256, "admin", "secret")
	require.NoError(t, err)
	require.True(t, policies(t, f.ep)[ua.SecurityPolicyURIBasic256Sha256])

	require.NoError(t, f.srv.Reconfigure(f.with(
		server.EnableSecurity("None", ua.MessageSecurityModeNone),
		server.EnableAuthMode(ua.UserTokenTypeAnonymous),
		server.EnableAuthMode(ua.UserTokenTypeUserName),
	)...))

	sessions := f.srv.Stats().Sessions
	require.Len(t, sessions, 1)
	require.Equal(t, ua.SecurityPolicyURINone, sessions[0].SecurityPolicyURI)
	require.Equal(t, ua.StatusOK, read(t, anon, f.id("Temp")).Status, "the None session stays")
	_, err = secured.Read(context.Background(), &ua.ReadRequest{NodesToRead: []*ua.ReadValueID{{NodeID: f.id("Temp"), AttributeID: ua.AttributeIDValue}}})
	require.Error(t, err)

	require.False(t, policies(t, f.ep)[ua.SecurityPolicyURIBasic256Sha256], "GetEndpoints no longer offers it")
	cert, key := testCert(t, "urn:test:client")
	require.Error(t, connectAs(t, f.ep, f.cert, cert, key, "urn:test:client"), "and it cannot be used any more")

	// Enabled again, it works again.
	require.NoError(t, f.srv.Reconfigure(f.with(
		server.EnableSecurity("None", ua.MessageSecurityModeNone),
		server.EnableSecurity("Basic256Sha256", ua.MessageSecurityModeSignAndEncrypt),
		server.EnableAuthMode(ua.UserTokenTypeAnonymous),
	)...))
	require.NoError(t, connectAs(t, f.ep, f.cert, cert, key, "urn:test:client"))
}

// Disabling a user token type closes the sessions that logged in with it.
func TestReconfigureAuthMode(t *testing.T) {
	f := newReconfFixture(t)
	f.anon(t)
	admin, err := f.client(t, ua.SecurityPolicyURINone, "admin", "secret")
	require.NoError(t, err)

	require.NoError(t, f.srv.Reconfigure(f.with(
		server.EnableSecurity("None", ua.MessageSecurityModeNone),
		server.EnableSecurity("Basic256Sha256", ua.MessageSecurityModeSignAndEncrypt),
		server.EnableAuthMode(ua.UserTokenTypeUserName),
	)...))
	sessions := f.srv.Stats().Sessions
	require.Len(t, sessions, 1)
	require.Equal(t, "admin", sessions[0].User)
	require.Equal(t, ua.StatusOK, read(t, admin, f.id("Temp")).Status)

	_, err = f.client(t, ua.SecurityPolicyURINone, "", "")
	require.Error(t, err, "anonymous login is no longer offered")
}

// Limits and the authenticator change without a restart.
func TestReconfigureLimitsAndAuthenticator(t *testing.T) {
	f := newReconfFixture(t)
	c := f.anon(t)
	sec := []server.Option{
		server.EnableSecurity("None", ua.MessageSecurityModeNone),
		server.EnableAuthMode(ua.UserTokenTypeAnonymous),
		server.EnableAuthMode(ua.UserTokenTypeUserName),
	}
	require.NoError(t, f.srv.Reconfigure(append(f.with(sec...),
		server.SetLimits(server.Limits{MaxSessions: 1, MaxNodesPerRequest: 123}),
		server.UserNameAuthenticator(func(ctx context.Context, user, pass string) (*server.Identity, error) {
			if user == "admin" && pass == "new" {
				return &server.Identity{}, nil
			}
			return nil, errors.New("bad password")
		}),
	)...))

	dv := read(t, c, ua.NewNumericNodeID(0, id.Server_ServerCapabilities_OperationLimits_MaxNodesPerRead))
	require.Equal(t, uint32(123), dv.Value.Value())
	_, err := f.client(t, ua.SecurityPolicyURINone, "", "")
	require.ErrorIs(t, err, ua.StatusBadTooManySessions, "the new MaxSessions applies")
	require.Equal(t, ua.StatusOK, read(t, c, f.id("Temp")).Status, "the existing session stays")

	require.NoError(t, f.srv.Reconfigure(append(f.with(sec...), server.UserNameAuthenticator(func(ctx context.Context, user, pass string) (*server.Identity, error) {
		if user == "admin" && pass == "new" {
			return &server.Identity{}, nil
		}
		return nil, errors.New("bad password")
	}))...))
	_, err = f.client(t, ua.SecurityPolicyURINone, "admin", "secret")
	require.Error(t, err, "the old password no longer works")
	_, err = f.client(t, ua.SecurityPolicyURINone, "admin", "new")
	require.NoError(t, err)
}

// Options that need a new server are refused, and nothing changes.
func TestReconfigureRestartRequired(t *testing.T) {
	f := newReconfFixture(t)
	other, otherKey := testCert(t, "urn:test:server")
	err := f.srv.Reconfigure(
		server.Certificate(other), server.PrivateKey(otherKey),
		server.EndPoint("127.0.0.1", 1),
		server.EnableSecurity("None", ua.MessageSecurityModeNone),
		server.EnableAuthMode(ua.UserTokenTypeAnonymous),
	)
	require.ErrorIs(t, err, server.ErrRestartRequired)
	require.True(t, policies(t, f.ep)[ua.SecurityPolicyURIBasic256Sha256], "nothing changed")

	// A configuration Start would refuse is refused as well.
	require.Error(t, f.srv.Reconfigure(f.with(server.EnableSecurity("None", ua.MessageSecurityModeNone))...), "no auth mode")
	require.True(t, policies(t, f.ep)[ua.SecurityPolicyURIBasic256Sha256])
}

// Before Start, Reconfigure just replaces the options.
func TestReconfigureBeforeStart(t *testing.T) {
	cert, key := testCert(t, "urn:test:server")
	port := freePort(t)
	base := []server.Option{server.Certificate(cert), server.PrivateKey(key), server.EndPoint("127.0.0.1", port)}
	srv := server.New(base...)
	require.NoError(t, srv.Reconfigure(append(base,
		server.EnableSecurity("None", ua.MessageSecurityModeNone),
		server.EnableAuthMode(ua.UserTokenTypeAnonymous))...))
	require.NoError(t, srv.Start(context.Background()))
	defer srv.Close()
	require.True(t, policies(t, endpointURL(port))[ua.SecurityPolicyURINone])
}

// A login that is being checked while Reconfigure disables its user token
// type must not end with an activated session: either Reconfigure sees
// the session activated and closes it, or the activation sees the new
// options.
func TestReconfigureDuringActivation(t *testing.T) {
	log := &auditLog{}
	cert, key := testCert(t, "urn:test:server")
	port := freePort(t)
	entered, release := make(chan struct{}, 1), make(chan struct{})
	base := []server.Option{
		server.Certificate(cert), server.PrivateKey(key), server.EndPoint("127.0.0.1", port),
		server.AuditHook(log.hook),
		server.EnableSecurity("None", ua.MessageSecurityModeNone),
		server.EnableAuthMode(ua.UserTokenTypeAnonymous),
		server.UserNameAuthenticator(func(ctx context.Context, user, pass string) (*server.Identity, error) {
			entered <- struct{}{}
			<-release
			return &server.Identity{}, nil
		}),
	}
	srv := server.New(append(base, server.EnableAuthMode(ua.UserTokenTypeUserName))...)
	require.NoError(t, srv.Start(context.Background()))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	eps, err := opcua.GetEndpoints(ctx, endpointURL(port))
	require.NoError(t, err)
	c, err := opcua.NewClient(eps[0].EndpointURL, opcua.AutoReconnect(false),
		opcua.AuthUsername("admin", "secret"), opcua.SecurityFromEndpoint(eps[0], ua.UserTokenTypeUserName))
	require.NoError(t, err)
	done := make(chan error, 1)
	go func() { done <- c.Connect(ctx) }()
	defer c.Close(context.Background())

	select {
	case <-entered:
	case err := <-done:
		t.Fatalf("connected without the authenticator: %v", err)
	}
	require.NoError(t, srv.Reconfigure(base...), "only anonymous logins now")
	close(release)
	require.ErrorIs(t, <-done, ua.StatusBadIdentityTokenRejected, "the login finishes after its token type was disabled")

	for _, s := range srv.Stats().Sessions {
		require.False(t, s.Activated && s.User == "admin", "an activated admin session is left: %+v", s)
	}
	ev := log.wait(t, server.AuditActivationRejected)
	require.Equal(t, ua.StatusBadIdentityTokenRejected, ev.Status)
	require.Equal(t, ua.StatusBadIdentityTokenRejected, log.wait(t, server.AuditSessionClosed).Status)
}

// withLimits returns options that allow None and every login, with l.
func (f *reconfFixture) withLimits(l server.Limits) []server.Option {
	return f.with(
		server.EnableSecurity("None", ua.MessageSecurityModeNone),
		server.EnableAuthMode(ua.UserTokenTypeAnonymous),
		server.EnableAuthMode(ua.UserTokenTypeUserName),
		server.SetLimits(l),
	)
}

// The monitored item limits apply to what exists when they change: items
// made without a limit count toward it, and stay when it is lower.
func TestReconfigureMonitoredItemLimits(t *testing.T) {
	f := newReconfFixture(t)
	a, b := f.anon(t), f.anon(t)
	subA, subB := newSub(t, a), newSub(t, b)
	ids, refused := monitor(t, f.fixture, subA, 10)
	require.Zero(t, refused)
	maxItems := ua.NewNumericNodeID(0, id.Server_ServerCapabilities_MaxMonitoredItems)
	require.Equal(t, uint32(0), read(t, a, maxItems).Value.Value())

	require.NoError(t, f.srv.Reconfigure(f.withLimits(server.Limits{MaxMonitoredItems: 6})...))
	require.Equal(t, uint32(6), read(t, a, maxItems).Value.Value())
	require.Equal(t, 10, f.srv.Stats().MonitoredItems, "existing items stay")
	_, refused = monitor(t, f.fixture, subB, 1)
	require.Equal(t, 1, refused)
	_, err := subA.Unmonitor(context.Background(), ids[:6]...)
	require.NoError(t, err)
	_, refused = monitor(t, f.fixture, subB, 3)
	require.Equal(t, 1, refused, "4 of 6 are left")

	require.NoError(t, f.srv.Reconfigure(f.withLimits(server.Limits{MaxMonitoredItems: 20, MaxMonitoredItemsPerSession: 5})...))
	_, refused = monitor(t, f.fixture, subA, 3)
	require.Equal(t, 2, refused, "the session had 4")
	_, refused = monitor(t, f.fixture, subB, 3)
	require.Zero(t, refused, "the session had 2")

	require.NoError(t, f.srv.Reconfigure(f.withLimits(server.Limits{})...))
	_, refused = monitor(t, f.fixture, subA, 30)
	require.Zero(t, refused)
	require.NoError(t, subA.Cancel(context.Background()))
	require.NoError(t, subB.Cancel(context.Background()))
	require.Zero(t, f.srv.Stats().MonitoredItems)
}

// Limits may change while clients add and delete items; the counts stay
// right.
func TestReconfigureLimitsConcurrent(t *testing.T) {
	f := newReconfFixture(t)
	stop := make(chan struct{})
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	ctx := context.Background()
	for i := 0; i < 4; i++ {
		c := f.anon(t)
		sub := newSub(t, c)
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					if err := sub.Cancel(ctx); err != nil {
						errs <- err
					}
					return
				default:
				}
				reqs := make([]*ua.MonitoredItemCreateRequest, 5)
				for i := range reqs {
					reqs[i] = opcua.NewMonitoredItemCreateRequestWithDefaults(f.id("Temp"), ua.AttributeIDValue, uint32(i))
				}
				res, err := sub.Monitor(ctx, ua.TimestampsToReturnBoth, reqs...)
				if err != nil {
					errs <- err
					return
				}
				var ids []uint32
				for _, r := range res.Results {
					if r.StatusCode == ua.StatusOK {
						ids = append(ids, r.MonitoredItemID)
					}
				}
				if len(ids) < 2 {
					continue
				}
				if _, err := sub.Unmonitor(ctx, ids[1:]...); err != nil {
					errs <- err
					return
				}
			}
		}()
	}
	for i := 0; i < 100; i++ {
		require.NoError(t, f.srv.Reconfigure(f.withLimits(server.Limits{
			MaxMonitoredItems: i % 3 * 10, MaxMonitoredItemsPerSession: i % 4 * 5,
		})...))
		time.Sleep(5 * time.Millisecond)
	}
	close(stop)
	wg.Wait()
	select {
	case err := <-errs:
		t.Fatal(err)
	default:
	}
	require.Zero(t, f.srv.Stats().MonitoredItems)
}

// A shorter ActivationTimeout also closes sessions that were waiting to
// log in; those that did stay.
func TestReconfigureActivationTimeout(t *testing.T) {
	f := newReconfFixture(t)
	f.anon(t)
	_, err := f.client(t, ua.SecurityPolicyURINone, "admin", "wrong")
	require.Error(t, err)
	require.Len(t, f.srv.Stats().Sessions, 2, "the rejected session waits for ActivationTimeout")
	require.NoError(t, f.srv.Reconfigure(f.withLimits(server.Limits{ActivationTimeout: 100 * time.Millisecond})...))
	require.Eventually(t, func() bool { return len(f.srv.Stats().Sessions) == 1 }, 5*time.Second, 50*time.Millisecond)
	require.True(t, f.srv.Stats().Sessions[0].Activated)
}
