package server

import (
	"bytes"
	"errors"
	"fmt"
	"slices"

	"github.com/ka1hung/opcua/ua"
	"github.com/ka1hung/opcua/uasc"
)

// ErrRestartRequired is returned by Reconfigure for options that only take
// effect in a new server.
var ErrRestartRequired = errors.New("server: option cannot change while the server runs")

// Reconfigure replaces the server's options without closing it, so that
// clients whose connection is still allowed are not disconnected. Pass the
// complete set of options, as to New: options left out return to their
// defaults.
//
// These can change: the security policies and modes (EnableSecurity), the
// user token types (EnableAuthMode), AnonymousReadOnly, LenientWriteTypes,
// the authenticators, TrustStore, UserTrustStore, RequireTrustStore,
// SetLimits, HelloTimeout, SetLogger and AuditHook. The certificate and
// private key, ApplicationURI, endpoints, ListenAddress, MaxMessageSize
// and the names and version in BuildInfo cannot; Reconfigure returns an
// error wrapping ErrRestartRequired and changes nothing if they differ,
// and the application has to Close the server and start a new one.
//
// When the server runs, the new options are checked as Start checks them,
// the endpoints GetEndpoints returns are rebuilt, and sessions that the new
// options no longer allow are closed: those on a security policy and mode
// that is no longer enabled (AuditSessionClosed with
// Bad_SecurityPolicyRejected; their secure channel is closed too) and those
// whose user token type is no longer enabled (Bad_IdentityTokenRejected).
// A secure channel without a session whose policy was disabled stays open,
// but cannot create or activate a session any more.
//
// The other changes apply from the next request on: a new user
// authenticator or trust store checks the next login or connection, not
// the sessions already open. A lower limit does not remove what exists:
// sessions, subscriptions and monitored items above it stay, only new ones
// are refused. RequestsPerChannel and MaxPublishRequestsPerSession apply to
// new channels and sessions, MinSessionTimeout and MaxSessionTimeout to new
// sessions; ActivationTimeout also to sessions that have not logged in yet.
func (s *Server) Reconfigure(opts ...Option) error {
	s.reconfMu.Lock()
	old := s.conf()
	cfg := buildConfig(opts)
	if name := fixedChanged(old, cfg); name != "" {
		s.reconfMu.Unlock()
		return fmt.Errorf("%w: %s", ErrRestartRequired, name)
	}
	s.mu.Lock()
	running := s.l != nil && s.state == ua.ServerStateRunning
	s.mu.Unlock()
	if running {
		if err := cfg.check(); err != nil {
			s.reconfMu.Unlock()
			return fmt.Errorf("server: reconfigure: %w", err)
		}
	}
	s.cfg.Store(cfg)
	if !running {
		s.reconfMu.Unlock()
		return nil
	}
	if cfg.trustStore == nil && cfg.securedPolicyEnabled() {
		s.logWarn("no trust store configured: every client certificate is accepted; use server.TrustStore")
	}
	s.initEndpoints()
	// Sessions are closed without reconfMu held: closing reports to the
	// AuditHook, which may call Reconfigure. They are checked against the
	// options current then, which a later Reconfigure may have replaced.
	s.reconfMu.Unlock()
	s.closeDisallowedSessions(s.conf())
	return nil
}

// fixedChanged returns the name of an option that differs between a and b
// but cannot change while the server runs, or "".
func fixedChanged(a, b *serverConfig) string {
	switch {
	case !bytes.Equal(a.certificate, b.certificate):
		return "Certificate"
	case (a.privateKey == nil) != (b.privateKey == nil) || a.privateKey != nil && !a.privateKey.Equal(b.privateKey):
		return "PrivateKey"
	case a.applicationURI != b.applicationURI:
		return "ApplicationURI"
	case !slices.Equal(a.endpoints, b.endpoints):
		return "EndPoint"
	case a.listenAddr != b.listenAddr:
		return "ListenAddress"
	case a.maxMessageSize != b.maxMessageSize:
		return "MaxMessageSize"
	case a.applicationName != b.applicationName:
		return "ServerName"
	case a.manufacturerName != b.manufacturerName:
		return "ManufacturerName"
	case a.productName != b.productName:
		return "ProductName"
	case a.productURI != b.productURI:
		return "ProductURI"
	case a.softwareVersion != b.softwareVersion:
		return "SoftwareVersion"
	}
	return ""
}

// closeDisallowedSessions closes the sessions cfg no longer allows.
func (s *Server) closeDisallowedSessions(cfg *serverConfig) {
	for _, sess := range s.sessions.list() {
		sess.mu.Lock()
		policy, mode, channelID := sess.secPolicy, sess.secMode, sess.channelID
		activated, who := sess.activated, sess.identity
		sess.mu.Unlock()
		switch {
		case !cfg.securityEnabled(policy, mode):
			s.logInfo("session %s closed: %s/%s is no longer enabled", sess.id, policy, mode)
			s.sessions.closeAudited(sess, true, ua.StatusBadSecurityPolicyRejected)
			if policy != ua.SecurityPolicyURINone {
				s.cb.closeChannel(channelID)
			}
		case activated && !cfg.authEnabled(tokenType(who)):
			s.logInfo("session %s closed: user token type %s is no longer enabled", sess.id, tokenType(who))
			s.sessions.closeAudited(sess, true, ua.StatusBadIdentityTokenRejected)
		}
	}
}

// activationAllowed checks an activation that just completed against cfg:
// the channel's policy and mode and the user's token type must still be
// enabled. It returns the status to close the session with, or Good.
func (s *Server) activationAllowed(cfg *serverConfig, sc *uasc.SecureChannel, who *Identity) ua.StatusCode {
	switch {
	case !cfg.securityEnabled(sc.SecurityPolicyURI(), sc.SecurityMode()):
		return ua.StatusBadSecurityPolicyRejected
	case !cfg.authEnabled(tokenType(who)):
		return ua.StatusBadIdentityTokenRejected
	}
	return ua.StatusOK
}

func tokenType(who *Identity) ua.UserTokenType {
	if who == nil {
		return ua.UserTokenTypeAnonymous
	}
	return who.TokenType
}

// channelSecurityAllowed reports whether a session may be created or
// activated on sc: its policy and mode must still be enabled. None
// channels are limited to discovery by handleService instead.
func (s *Server) channelSecurityAllowed(policyURI string, mode ua.MessageSecurityMode) bool {
	return policyURI == ua.SecurityPolicyURINone || s.securityEnabled(policyURI, mode)
}
