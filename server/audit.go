package server

import (
	"crypto/x509"
	"time"

	"github.com/ka1hung/opcua/ua"
	"github.com/ka1hung/opcua/uasc"
)

// AuditEventType says what an AuditEvent reports.
type AuditEventType int

const (
	// AuditChannelRejected: a secure channel could not be opened, e.g.
	// because the client certificate is not trusted, its key is too short
	// or the security policy is not offered. It is also reported when the
	// connection fails before the channel is open, e.g. the client resets
	// it after Hello (Bad_TcpInternalError); Err tells the cause. Session
	// is empty.
	AuditChannelRejected AuditEventType = iota + 1
	// AuditSessionCreated: CreateSession succeeded; the session is not
	// activated yet.
	AuditSessionCreated
	// AuditSessionRejected: CreateSession was refused, e.g. because of
	// MaxSessions or because the client certificate is not trusted for the
	// ApplicationUri the client gave. Session has no ID.
	AuditSessionRejected
	// AuditSessionActivated: ActivateSession succeeded; Session.User is the
	// user. A session that is activated again (another user, or another
	// channel after a reconnect) reports it again.
	AuditSessionActivated
	// AuditActivationRejected: ActivateSession was refused, e.g. because
	// the user name or password is wrong, the token type is not enabled,
	// or the client's signature or certificate does not match. User and
	// TokenType say who tried.
	AuditActivationRejected
	// AuditSessionClosed: the session ended. Status says why: Good when
	// the client closed it, Bad_Timeout when it timed out,
	// Bad_SessionNotActivated after Limits.ActivationTimeout,
	// Bad_SessionClosed when the application called CloseSession or
	// CloseSessionsWithCertificate, Bad_Shutdown when the server was closed, and
	// Bad_SecurityPolicyRejected or Bad_IdentityTokenRejected when
	// Reconfigure disabled its security policy or user token type. Who
	// it was is in Session (Session.User, Session.SecurityPolicyURI);
	// the event's own User, TokenType and SecurityPolicyURI are empty.
	AuditSessionClosed
)

func (t AuditEventType) String() string {
	switch t {
	case AuditChannelRejected:
		return "ChannelRejected"
	case AuditSessionCreated:
		return "SessionCreated"
	case AuditSessionRejected:
		return "SessionRejected"
	case AuditSessionActivated:
		return "SessionActivated"
	case AuditActivationRejected:
		return "ActivationRejected"
	case AuditSessionClosed:
		return "SessionClosed"
	}
	return "Unknown"
}

// AuditEvent describes a security-relevant event for an audit log.
type AuditEvent struct {
	Type AuditEventType
	Time time.Time
	// ClientAddr is the remote address of the connection.
	ClientAddr string
	// Session describes the session as far as it is known: empty for
	// AuditChannelRejected, without ID for AuditSessionRejected.
	Session SessionInfo
	// SecurityPolicyURI is the policy of the secure channel. It is empty
	// for an AuditChannelRejected whose policy itself was refused
	// (Bad_SecurityPolicyRejected), and for AuditSessionClosed: see
	// Session.SecurityPolicyURI.
	SecurityPolicyURI string
	// ClientCertificate is the client's application certificate (DER, leaf
	// only), if it sent one.
	ClientCertificate []byte
	// User and TokenType are the user an ActivateSession named, for
	// AuditSessionActivated and AuditActivationRejected; User is empty for
	// anonymous users and is the subject's common name for X509 tokens.
	// They are not set for other events: use Session.User, e.g. for
	// AuditSessionClosed.
	User      string
	TokenType ua.UserTokenType
	// Status is why a request was rejected or a session closed.
	Status ua.StatusCode
	// Err is the error behind a rejection, with details Status cannot
	// carry (e.g. "remote key size should be 256-512 bytes"); nil if
	// there is none.
	Err error
}

// AuditHook sets a function the server calls for every AuditEvent: secure
// channels and sessions refused, sessions created, activated and closed,
// users rejected. It is called synchronously from the goroutine that
// handles the event, without locks held, so it may call methods of the
// server such as CloseSession; it should return quickly, as the request
// waits for it. A panic in it is recovered and logged.
func AuditHook(f func(AuditEvent)) Option {
	return func(s *serverConfig) { s.audit = f }
}

// audit reports ev to the AuditHook, if any.
func (s *Server) audit(ev AuditEvent) {
	f := s.conf().audit
	if f == nil {
		return
	}
	if ev.Time.IsZero() {
		ev.Time = time.Now()
	}
	if ev.ClientAddr == "" {
		ev.ClientAddr = ev.Session.ClientAddr
	}
	defer func() {
		if p := recover(); p != nil {
			s.logError("panic in audit hook for %s: %v", ev.Type, p)
		}
	}()
	f(ev)
}

// auditSession reports an event of sess on channel sc.
func (s *Server) auditSession(t AuditEventType, sess *Session, sc *uasc.SecureChannel, status ua.StatusCode, err error) {
	if s.conf().audit == nil {
		return
	}
	ev := AuditEvent{Type: t, Session: s.sessionInfo(sess), Status: status, Err: err}
	ev.ClientCertificate = sess.clientCert
	if sc != nil {
		ev.SecurityPolicyURI = sc.SecurityPolicyURI()
	}
	s.audit(ev)
}

// tokenUser returns the type and user name of a user identity token.
func tokenUser(tok *ua.ExtensionObject) (ua.UserTokenType, string) {
	if tok == nil || tok.Value == nil {
		return ua.UserTokenTypeAnonymous, ""
	}
	switch t := tok.Value.(type) {
	case *ua.UserNameIdentityToken:
		return ua.UserTokenTypeUserName, t.UserName
	case *ua.X509IdentityToken:
		if c, err := x509.ParseCertificate(t.CertificateData); err == nil {
			return ua.UserTokenTypeCertificate, c.Subject.CommonName
		}
		return ua.UserTokenTypeCertificate, ""
	case *ua.IssuedIdentityToken:
		return ua.UserTokenTypeIssuedToken, ""
	}
	return ua.UserTokenTypeAnonymous, ""
}
