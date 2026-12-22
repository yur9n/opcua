[繁體中文](README.md) | **English**

# opcua

An OPC UA server and client for industrial controllers, written in pure Go.

Made to run on controllers and gateways: it exposes field points as `ns=2;s=<point name>` to SCADA, BMS and MES systems for reading, writing and subscriptions, with alarms and history, and connects as a client to PLCs and other OPC UA servers.

- **Pure Go, no cgo**: one `CGO_ENABLED=0` build for Windows amd64, Linux amd64 and Linux armv7.
- **Secure by default**: the server accepts only the security combinations you enable and cannot be downgraded to None; client certificates go through a trust list; anonymous users are read-only by default.
- **Full server**: read/write, browse, subscriptions (with deadband and Republish), methods, events, Alarms & Conditions, history (Raw, AtTime, Processed, Events).
- **Practical client**: picks the most secure endpoint, batch reads, writes with automatic type conversion, reconnects on its own.

## Installing

```
go get github.com/ka1hung/opcua
```

Needs Go 1.23 or later.

## Quick start

### Server

```go
cert, key, _, _, err := certs.LoadOrCreate("pki/own/cert.der", "pki/own/key.pem",
	certs.Spec{ApplicationURI: "urn:host:app", Hosts: []string{"192.168.1.10"}}, true)
store, err := certs.Open("pki", certs.Options{})

srv := server.New(
	server.Certificate(cert), server.PrivateKey(key),
	server.EndPoint("192.168.1.10", 4840), server.ListenAddress("0.0.0.0:4840"),
	server.EnableSecurity("None", ua.MessageSecurityModeNone),
	server.EnableSecurity("Basic256Sha256", ua.MessageSecurityModeSignAndEncrypt),
	server.EnableAuthMode(ua.UserTokenTypeAnonymous), // anonymous is read-only
	server.EnableAuthMode(ua.UserTokenTypeUserName),
	server.UserNameAuthenticator(func(ctx context.Context, user, pass string) (*server.Identity, error) { ... }),
	server.TrustStore(store),
	server.RequireTrustStore(true), // Start fails, rather than accepting every certificate, if TrustStore is missing
)

ns := srv.AddNamespace("urn:host:app:points") // the first custom namespace is always ns=2
folder, _ := srv.AddFolder(server.ObjectsFolder, ua.NewStringNodeID(ns, "Points"), "Points")
srv.AddVariable(folder.ID(), server.VariableSpec{
	NodeID: ua.NewStringNodeID(ns, "AHU01_Temp"), BrowseName: "AHU01_Temp",
	DataType: ua.TypeIDDouble, Writable: true, Unit: "°C", EURange: &server.Range{Low: 0, High: 50},
	CanWrite: func(who *server.Identity) bool { return who.UserName == "admin" },
})
srv.OnWrite(func(ctx context.Context, who *server.Identity, node *ua.NodeID, v *ua.Variant) ua.StatusCode { ... })
srv.Start(ctx)

// when field data changes
srv.SetValue(ua.NewStringNodeID(ns, "AHU01_Temp"), 21.5, ua.StatusOK, time.Now())
srv.SetAlarm(server.Alarm{Source: id, Name: "High", Active: true, Severity: 700, Message: "AHU01 temperature high"})

// rename, or change the description: the NodeId stays, so clients' subscriptions keep working
srv.SetDisplayName(ua.NewStringNodeID(ns, "AHU01_Temp"), "AHU 1 supply air temperature")
srv.SetDescription(ua.NewStringNodeID(ns, "AHU01_Temp"), "°C")
```

### Client

```go
c, err := client.Dial(ctx, "opc.tcp://plc:4840", client.Options{
	Security: client.Auto(client.MinSign), // fails if no endpoint is secure enough; never falls back to None
	Auth:     client.UserPass("user", "pw"),
})
results := c.ReadMany(ctx, []string{"ns=2;s=A", "ns=2;s=B"})
err = c.WriteAuto(ctx, "ns=2;s=Setpoint", 23)
sub, _, err := c.Subscribe(ctx, ids, 500*time.Millisecond, func(id string, r client.Result) { ... })
```

The client covers what the server offers:

| Server offers | Client |
|---|---|
| Endpoints and security | `client.Endpoints` (list endpoints before connecting), `Dial` |
| Read and write | `ReadMany`, `WriteAuto`, `Attributes` (data type, access, description and more) |
| Browse | `Browse`, `Translate` (find a node by path) |
| Subscriptions | `Subscribe`, `SubscribeWith` (deadband, queue, sampling, trigger) |
| Methods | `MethodArguments`, `Call` (arguments converted to the method's types) |
| Events and alarms | `SubscribeEvents`, `Refresh` (alarms already active), `Acknowledge` |
| History | `HistoryRaw`, `HistoryAtTime`, `HistoryProcessed`, `HistoryEvents` |
| Server information | `ServerStatus`, `Namespaces` |

```go
events, err := c.SubscribeEvents(ctx, client.ServerObject, time.Second, func(e client.Event) {
	if e.IsCondition() && e.Active && !e.Acked {
		_ = c.Acknowledge(ctx, e, "handled")
	}
})
_ = events.Refresh(ctx) // also send the alarms that were active before connecting

out, err := c.Call(ctx, "ns=2;s=Plant", "ns=2;s=Plant.Reset", "maintenance")
avg, err := c.HistoryProcessed(ctx, "ns=2;s=AHU01_Temp", client.Average, start, end, 10*time.Minute)
```

## Security policies

Policies `server.EnableSecurity` accepts:

| Policy | Notes |
|---|---|
| `Aes256_Sha256_RsaPss` | Newest and strongest; use it for new projects |
| `Aes128_Sha256_RsaOaep` | Newer policy, strong enough, a little cheaper than Aes256 |
| `Basic256Sha256` | Most common on existing systems, widest compatibility |
| `Basic256`, `Basic128Rsa15` | Deprecated by the specification (SHA-1); enable only for very old devices |
| `None` | No security; next to other policies it serves endpoint discovery only, not sessions |

Each policy goes with `ua.MessageSecurityModeSign` or `ua.MessageSecurityModeSignAndEncrypt`. Enable several so that each upper system picks its own:

```go
server.EnableSecurity("Aes256_Sha256_RsaPss", ua.MessageSecurityModeSignAndEncrypt),
server.EnableSecurity("Aes128_Sha256_RsaOaep", ua.MessageSecurityModeSignAndEncrypt),
server.EnableSecurity("Basic256Sha256", ua.MessageSecurityModeSignAndEncrypt),
```

The client picks the most secure endpoint with `client.Auto(...)`, or a given one with `client.Explicit("Aes256_Sha256_RsaPss", "SignAndEncrypt")`.

## Many points

By default the server allows 10 subscriptions per session and 10,000 items per subscription: at most 100,000 points per connection. Raise them with `server.SetLimits` for more:

```go
server.SetLimits(server.Limits{
	MaxSubscriptionsPerSession:       20,
	MaxMonitoredItemsPerSubscription: 50000, // up to 1,000,000 points per connection
}),
```

To keep a misconfigured client from using up the memory, `MaxMonitoredItemsPerSession` bounds the monitored items of one session and `MaxMonitoredItems` those of the whole server (default 0, no limit); items above a limit get `BadTooManyMonitoredItems`.

The client's `Subscribe` takes any number of points; it splits them by the server's limits and opens more subscriptions as needed.

Some clients (gopcua, for one) recreate all items of a subscription in one request after a reconnect, so keep `MaxNodesPerRequest` at least `MaxMonitoredItemsPerSubscription`; otherwise a larger subscription keeps failing with `Bad_TooManyOperations` after a reconnect. Such a request can also pass the server's default message size limit of 2 MiB (about 50 bytes per item, some 40,000 items); raise it with `server.MaxMessageSize(8 << 20)` if needed.

For reference (240,000 points, every point updated each second, all subscribed by one client, Aes256 SignAndEncrypt, Linux amd64):

| | Memory (RSS) |
|---|---|
| Server with 240,000 points, no subscriptions | about 420 MB |
| Server, all 240,000 points subscribed | 650–950 MB, peak about 1.1 GB |
| Client subscribed to 240,000 points | about 130–155 MB |

Subscribing to 240,000 points takes about 11 seconds. On a gateway with little memory, measure first with uatester.

The table was measured with v0.2.4. Later versions use smaller nodes: 240,000 variables (500 × 48 × 10, plus 24,000 objects) take a Go heap of about 185 MB instead of 268 MB after loading, or 436 MB instead of 574 MB when every variable has a `Unit` (Windows amd64, no subscriptions, HeapAlloc after GC). `Unit` and `EURange` add a property node each per variable; with many points, set them only where needed.

## Disconnecting clients

When an account is disabled, close the sessions it already has:

```go
for _, s := range srv.Stats().Sessions {
	if s.User == "someone" {
		_ = srv.CloseSession(s.ID)
	}
}
```

`CloseSession` deletes the session and its subscriptions. The client gets `Bad_SessionIdInvalid` on its next request and usually reconnects. To keep it out:

- `UserNameAuthenticator` must check the account's **current** state on every call (not a result cached at login), so the reconnect is refused.
- Do not enable `ua.UserTokenTypeAnonymous` if the client must not come back anonymously to read.
- If the variables' `CanRead` / `CanWrite` also check the current state, subscriptions send `BadUserAccessDenied` instead of the next new value, even before the session is closed. A variable whose value no longer changes gets no new value; call `srv.RecheckAccess()` after changing access, and its monitored items get `BadUserAccessDenied` at once (call it again when access is back to send the current value again).

`srv.SessionOf(ctx)` tells write, method and acknowledge callbacks which client the request came from.

`ClientCertThumbprint` in `SessionInfo` is the thumbprint of the client certificate (in the format of `certs.Thumbprint`). Untrusting a client certificate does not end the sessions already using it; close them as well:

```go
_ = store.Untrust(thumb)
srv.CloseSessionsWithCertificate(thumb) // a new CreateSession checks the trust list again and fails
```

## Changing settings without a restart

`srv.Reconfigure(opts...)` replaces the options of a running server, without `Close` and a new server (which disconnects every client for a few seconds). Pass the **complete** list of options, as to `New`; options left out return to their defaults:

```go
err := srv.Reconfigure(
	server.Certificate(cert), server.PrivateKey(key), server.EndPoint("192.168.1.10", 4840),
	server.EnableSecurity("Basic256Sha256", ua.MessageSecurityModeSignAndEncrypt), // None removed
	server.EnableAuthMode(ua.UserTokenTypeUserName),                              // anonymous removed
	server.UserNameAuthenticator(auth), server.TrustStore(store),
	server.SetLimits(server.Limits{MaxSessions: 20}),
)
if errors.Is(err, server.ErrRestartRequired) {
	// the certificate, key, ApplicationURI, endpoints, listen address, BuildInfo names and MaxMessageSize need a new server
}
```

- Can change: security policies and modes, user token types, `AnonymousReadOnly`, `LenientWriteTypes`, the authenticators, trust stores, `RequireTrustStore`, limits, `HelloTimeout`, the logger, `AuditHook`.
- At once: `GetEndpoints` returns the new endpoints; sessions on a policy or user token type that is no longer enabled are closed (audit event `AuditSessionClosed` with `Bad_SecurityPolicyRejected` / `Bad_IdentityTokenRejected`).
- From the next request on: a new authenticator or trust store checks later logins and connections only; a lower limit does not remove the sessions, subscriptions and monitored items that exist, it refuses new ones.

## Audit events

`server.AuditHook` gives the application the connection and login events for an audit log, with the client's address, certificate and the reason:

```go
server.AuditHook(func(ev server.AuditEvent) {
	slog.Info("opcua audit", "type", ev.Type, "addr", ev.ClientAddr, "user", ev.User,
		"session", ev.Session.ID, "status", ev.Status, "err", ev.Err)
}),
```

| Event | When |
|---|---|
| `AuditChannelRejected` | A secure channel was refused: client certificate not trusted, key too short, policy not offered, ...; also a connection that fails before the channel is open (e.g. reset by the client after Hello, `Bad_TcpInternalError`); see `Err` for the cause |
| `AuditSessionCreated` / `AuditSessionRejected` | CreateSession succeeded / was refused (e.g. `MaxSessions` reached, certificate does not match the ApplicationUri) |
| `AuditSessionActivated` / `AuditActivationRejected` | Login succeeded / was refused (wrong password, token type not enabled, bad signature); `User` and `TokenType` say who tried |
| `AuditSessionClosed` | A session ended; `Status`: Good = the client closed it, `Bad_Timeout` = timed out, `Bad_SessionNotActivated` = not logged in within `Limits.ActivationTimeout` (default 30 s), `Bad_SessionClosed` = the application called `CloseSession` / `CloseSessionsWithCertificate`, `Bad_Shutdown` = the server was closed, `Bad_SecurityPolicyRejected` / `Bad_IdentityTokenRejected` = `Reconfigure` disabled its security policy / user token type |

`ev.User` and `ev.TokenType` are set only for the two login events. For `AuditSessionClosed`, read the user and security policy from `ev.Session.User` and `ev.Session.SecurityPolicyURI`; the event's own `User`, `TokenType` and `SecurityPolicyURI` are empty.

The hook is called synchronously from the goroutine that handles the event, without locks held (it may call methods such as `CloseSession`); return quickly. A panic in it is recovered and logged.

## Layout

| Path | Contents |
|---|---|
| `server/` | Server |
| `client/` | High-level client (use this one in applications) |
| `certs/` | Self-signed certificates, trust list (trusted / issuers / rejected folders) |
| `ua/`, `uasc/`, `uacp/`, `uapolicy/` | Encoding, secure channel, transport, security policies |
| root (`opcua`) | Low-level client that `client/` is built on |
| `cmd/id/`, `cmd/service/`, `cmd/status/`, `schema/` | Generate `ua/` and `id/` code from the OPC UA specification files (`go generate`) |
| `tests/` | Integration and conformance tests |
| `docs/` | Change log against gopcua, interop results |

## Test tool: uatester

[**uatester**](https://github.com/ka1hung/uatester) is an OPC UA test tool built on this package: a simulated server and a client that can test each other, or other products (UaExpert, SCADA, PLCs). After each opcua release, uatester is upgraded to it separately, by hand.

| Edition | Used for |
|---|---|
| Desktop `uatester` (Windows / macOS / Linux) | One window on a laptop with both server and client: simulated points, manual values, alarms and events, history charts, certificate trust, connected clients |
| Command line `uatest` (Windows / macOS / Linux amd64, arm64, armv7) | Long runs on headless controllers and quick field diagnostics; a single executable, nothing to install |

**Download** from [uatester Releases](https://github.com/ka1hung/uatester/releases), or build the command line tool (Go 1.26 or later):

```
go install github.com/ka1hung/uatester/cmd/uatest@latest
```

**Common commands**:

```
uatest server    -addr 0.0.0.0:4840 -points 3000 -interval 500ms          # simulated server
uatest endpoints -ep opc.tcp://192.168.1.10:4840                           # endpoints and security
uatest browse    -ep opc.tcp://192.168.1.10:4840 -node i=85                # browse
uatest read      -ep ... -node "ns=2;s=P0000_Temp"                         # read
uatest subscribe -ep ... -node "ns=2;s=P0000_Temp" -interval 500ms         # subscribe
uatest stress    -ep ... -clients 10 -points 3000 -duration 5m             # load test
```

Use `-security auto` or `-security Aes256_Sha256_RsaPss:SignAndEncrypt` for security; `uatest <command> -h` lists every flag. See the [uatester README](https://github.com/ka1hung/uatester#readme) for the rest.

## Testing

```
go test ./...                                  # unit tests
go test -tags=integration ./tests/go/...       # client against this server
go test -tags=conformance ./tests/...          # conformance tests
scripts/fuzz.sh 1h                             # fuzz, one hour per target
```

`-race` needs a C compiler (cgo); on Windows without one, rely on the GitHub Actions run.

## Documents

- [docs/CHANGES.md](docs/CHANGES.md): every difference from the gopcua base; each lower-layer change is logged so upstream security fixes can be compared later (Chinese only)
- [docs/interop.md](docs/interop.md): interop results and the UaExpert manual checklist (Chinese only)
- [tests/README.en.md](tests/README.en.md): the larger tests and how they are written
- [CHANGELOG.en.md](CHANGELOG.en.md): release history

## Credits

This package stands on two open-source projects:

- **[gopcua/opcua](https://github.com/gopcua/opcua)** (MIT): this project branched from its v0.9.2 (commit `b76fd80`). Encoding, transport, secure channel, security policies and the low-level client come from gopcua, with the server-side security checks strengthened; the server was rewritten from the OPC UA specification.
- **[awcullen/opcua](https://github.com/awcullen/opcua)** (MIT): reference for the server's feature scope and API design (methods, events, authentication, history). Only the design was consulted; none of its code is used.

This project is maintained independently and does not contribute upstream; please do not report its issues to either project.

## License

MIT; see [LICENSE](LICENSE) and [NOTICE](NOTICE). Files inherited from gopcua keep their original copyright notices.
