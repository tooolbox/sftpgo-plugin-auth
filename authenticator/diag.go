// Copyright (C) 2023 Nicola Murino
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published
// by the Free Software Foundation, version 3.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program. If not, see <https://www.gnu.org/licenses/>.

package authenticator

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"

	"github.com/go-ldap/ldap/v3"
)

// Op identifies which step of an LDAP operation failed. Used by LDAPOpError to
// give callers (and the diagnose command) a structured way to know what went
// wrong without parsing strings.
type Op string

const (
	OpDial     Op = "dial"
	OpStartTLS Op = "starttls"
	OpBindSvc  Op = "service-bind"
	OpSearch   Op = "search"
	OpBindUser Op = "user-bind"
)

// LDAPOpError wraps an underlying LDAP/network/TLS error with the URL, the
// operation that produced it, and (where applicable) Active Directory specifics
// like the bind sub-code. errors.As(err, &*ldap.Error) and errors.As(err,
// &*LDAPOpError) both work, so existing call sites that key on the LDAP code
// keep working unchanged.
type LDAPOpError struct {
	Op       Op
	URL      string
	Username string
	BaseDN   string
	Filter   string
	Err      error

	LDAPCode    uint16
	LDAPCodeStr string
	ADSubCode   string
	ADReason    string
	Hint        string
}

func (e *LDAPOpError) Error() string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "ldap %s failed", e.Op)
	if e.URL != "" {
		fmt.Fprintf(&sb, " (url=%s)", e.URL)
	}
	if e.LDAPCode != 0 {
		fmt.Fprintf(&sb, ": code=%d", e.LDAPCode)
		if e.LDAPCodeStr != "" {
			fmt.Fprintf(&sb, " (%s)", e.LDAPCodeStr)
		}
	}
	if e.ADSubCode != "" {
		fmt.Fprintf(&sb, " ad_sub=%s", e.ADSubCode)
		if e.ADReason != "" {
			fmt.Fprintf(&sb, " reason=%q", e.ADReason)
		}
	}
	if e.Filter != "" {
		fmt.Fprintf(&sb, " filter=%q", e.Filter)
	}
	if e.BaseDN != "" {
		fmt.Fprintf(&sb, " base=%q", e.BaseDN)
	}
	if e.Username != "" {
		fmt.Fprintf(&sb, " user=%q", e.Username)
	}
	if e.Err != nil {
		fmt.Fprintf(&sb, ": %v", e.Err)
	}
	if e.Hint != "" {
		fmt.Fprintf(&sb, " | hint: %s", e.Hint)
	}
	return sb.String()
}

func (e *LDAPOpError) Unwrap() error { return e.Err }

// adSubCodes maps the hex sub-code from AcceptSecurityContext (the trailing
// "data XYZ" inside an AD bind diagnostic message) to a short reason. AD
// returns LDAPResultInvalidCredentials (49) for *all* bind failures and stuffs
// the real cause in here. See:
// https://learn.microsoft.com/en-us/windows/win32/api/ntsecapi/nf-ntsecapi-ldap_bind_s
var adSubCodes = map[string]string{
	"525": "user not found",
	"52e": "invalid credentials (wrong password)",
	"530": "not permitted to logon at this time",
	"531": "not permitted to logon from this workstation",
	"532": "password expired",
	"533": "account disabled",
	"568": "logon failure: too many open events",
	"701": "account expired",
	"773": "user must reset password before next logon",
	"775": "account locked out",
}

// adDataRe extracts the "data XYZ" hex value from an AD bind diagnostic
// message. The full string typically looks like:
//
//	80090308: LdapErr: DSID-0C0903C5, comment: AcceptSecurityContext error, data 52e, v4f7c
var adDataRe = regexp.MustCompile(`(?i)\bdata\s+([0-9a-f]+)\b`)

// parseADSubCode pulls the sub-code and a human reason out of a *ldap.Error
// message. Returns empty strings if the message isn't in AD's format.
func parseADSubCode(msg string) (sub, reason string) {
	m := adDataRe.FindStringSubmatch(msg)
	if len(m) != 2 {
		return "", ""
	}
	sub = strings.ToLower(m[1])
	reason = adSubCodes[sub]
	return sub, reason
}

// ldapResultCodeName returns a human label for a numeric LDAP result code, or
// "" if it isn't one of the well-known ones. The go-ldap package exposes
// constants but no name lookup; this covers what the plugin can hit.
func ldapResultCodeName(code uint16) string {
	switch code {
	case ldap.LDAPResultSuccess:
		return "success"
	case ldap.LDAPResultOperationsError:
		return "operations error"
	case ldap.LDAPResultProtocolError:
		return "protocol error"
	case ldap.LDAPResultTimeLimitExceeded:
		return "time limit exceeded"
	case ldap.LDAPResultSizeLimitExceeded:
		return "size limit exceeded"
	case ldap.LDAPResultAuthMethodNotSupported:
		return "auth method not supported"
	case ldap.LDAPResultStrongAuthRequired:
		return "stronger auth required"
	case ldap.LDAPResultReferral:
		return "referral"
	case ldap.LDAPResultNoSuchAttribute:
		return "no such attribute"
	case ldap.LDAPResultUndefinedAttributeType:
		return "undefined attribute type"
	case ldap.LDAPResultInappropriateMatching:
		return "inappropriate matching"
	case ldap.LDAPResultConstraintViolation:
		return "constraint violation"
	case ldap.LDAPResultAttributeOrValueExists:
		return "attribute or value exists"
	case ldap.LDAPResultInvalidAttributeSyntax:
		return "invalid attribute syntax"
	case ldap.LDAPResultNoSuchObject:
		return "no such object"
	case ldap.LDAPResultAliasProblem:
		return "alias problem"
	case ldap.LDAPResultInvalidDNSyntax:
		return "invalid DN syntax"
	case ldap.LDAPResultInappropriateAuthentication:
		return "inappropriate authentication"
	case ldap.LDAPResultInvalidCredentials:
		return "Invalid Credentials"
	case ldap.LDAPResultInsufficientAccessRights:
		return "insufficient access rights"
	case ldap.LDAPResultBusy:
		return "busy"
	case ldap.LDAPResultUnavailable:
		return "unavailable"
	case ldap.LDAPResultUnwillingToPerform:
		return "unwilling to perform"
	case ldap.LDAPResultLoopDetect:
		return "loop detect"
	case ldap.LDAPResultNamingViolation:
		return "naming violation"
	case ldap.LDAPResultObjectClassViolation:
		return "object class violation"
	case ldap.LDAPResultNotAllowedOnNonLeaf:
		return "not allowed on non-leaf"
	case ldap.LDAPResultNotAllowedOnRDN:
		return "not allowed on RDN"
	case ldap.LDAPResultEntryAlreadyExists:
		return "entry already exists"
	case ldap.LDAPResultObjectClassModsProhibited:
		return "object class mods prohibited"
	case ldap.ErrorNetwork:
		return "network error"
	case ldap.ErrorEmptyPassword:
		return "empty password"
	case ldap.ErrorUnexpectedMessage:
		return "unexpected message"
	case ldap.ErrorUnexpectedResponse:
		return "unexpected response"
	}
	return ""
}

// ConnCtx carries the contextual fields Classify uses to produce a useful
// error message. All fields are optional; supply what you have.
type ConnCtx struct {
	URL      string
	Username string
	BaseDN   string
	Filter   string
	StartTLS bool
}

// Classify wraps a raw error with operation and connection context. If err is
// nil it returns nil. If err is already an *LDAPOpError it is returned as-is
// so wrapping is idempotent.
func Classify(op Op, ctx ConnCtx, err error) error {
	if err == nil {
		return nil
	}
	var existing *LDAPOpError
	if errors.As(err, &existing) {
		return err
	}

	out := &LDAPOpError{
		Op:       op,
		URL:      ctx.URL,
		Username: ctx.Username,
		BaseDN:   ctx.BaseDN,
		Filter:   ctx.Filter,
		Err:      err,
	}

	var ldapErr *ldap.Error
	if errors.As(err, &ldapErr) {
		out.LDAPCode = ldapErr.ResultCode
		out.LDAPCodeStr = ldapResultCodeName(ldapErr.ResultCode)
		// AD sub-code parsing only makes sense on bind failures, but the
		// "data XXX" string only ever appears in those messages anyway, so
		// it's safe to attempt unconditionally.
		if msg := ldapErrMessage(ldapErr); msg != "" {
			if sub, reason := parseADSubCode(msg); sub != "" {
				out.ADSubCode = sub
				out.ADReason = reason
			}
		}
		out.Hint = hintForLDAP(op, ctx, ldapErr, out.ADSubCode)
		return out
	}

	// Network / DNS / generic transport errors.
	out.Hint = hintForTransport(op, ctx, err)
	return out
}

// ldapErrMessage flattens a *ldap.Error into a single string for sub-code
// matching. The library puts the server's diagnostic message in different
// places depending on version, so we check both.
func ldapErrMessage(e *ldap.Error) string {
	if e == nil {
		return ""
	}
	var parts []string
	if e.Err != nil {
		parts = append(parts, e.Err.Error())
	}
	// The Error() method returns the formatted string including ResultCode +
	// any matched DN + the inner Err message; that's what the AD diagnostic
	// usually surfaces in.
	parts = append(parts, e.Error())
	return strings.Join(parts, " | ")
}

func hintForLDAP(op Op, ctx ConnCtx, e *ldap.Error, adSub string) string {
	switch e.ResultCode {
	case ldap.LDAPResultInvalidCredentials:
		switch adSub {
		case "525":
			return "verify the bind DN exists; for end users, check that the search query produced the right DN"
		case "52e":
			return "password is wrong; if recently changed, verify which DC has replicated"
		case "530", "531":
			return "AD logon-hour or workstation restriction is rejecting the bind"
		case "532", "773":
			return "password is expired or must be changed; reset it in AD"
		case "533":
			return "account is disabled in AD"
		case "701":
			return "account is past its expiration date in AD"
		case "775":
			return "account is locked out; unlock it or wait for the lockout duration"
		}
		if op == OpBindSvc {
			return "verify the service bind DN and password; on AD this is the most common cause of an opaque \"49 Invalid Credentials\""
		}
		return "if this is a user bind, the password is most likely wrong; AD masks all bind failures as code 49"
	case ldap.LDAPResultStrongAuthRequired:
		return "server is rejecting plaintext bind; enable STARTTLS or use ldaps://"
	case ldap.LDAPResultUnwillingToPerform:
		return "server refused the request; check that the bind DN has read access to the search base"
	case ldap.LDAPResultInsufficientAccessRights:
		return "service account lacks rights to read the requested attributes"
	case ldap.LDAPResultReferral:
		return "server returned a referral; the user may live on a different DC — point ldap-url at the right one"
	case ldap.LDAPResultNoSuchObject:
		if op == OpSearch {
			return "base DN does not exist on this server; check ldap-base-dn"
		}
	case ldap.ErrorNetwork:
		return hintForTransport(op, ctx, e.Err)
	case 2: // ldap.LDAPResultProtocolError shadow; glauth's STARTTLS rejection comes back here too
		if op == OpStartTLS {
			return "server does not support STARTTLS, or it's already on a TLS port; if the URL is ldaps:// disable STARTTLS"
		}
	}
	return ""
}

func hintForTransport(op Op, ctx ConnCtx, err error) string {
	if err == nil {
		return ""
	}
	msg := err.Error()
	lower := strings.ToLower(msg)

	// TLS verification specifics.
	var verifyErr *tls.CertificateVerificationError
	if errors.As(err, &verifyErr) {
		var hostnameErr x509.HostnameError
		if errors.As(err, &hostnameErr) {
			return fmt.Sprintf("server cert is not valid for the dialed hostname (cert CN/SANs: %s); use the matching hostname or set skip-tls-verify=1 only for testing", hostnameErr.Certificate.Subject.CommonName)
		}
		var unknownAuthErr x509.UnknownAuthorityError
		if errors.As(err, &unknownAuthErr) {
			return "server cert was signed by a CA that isn't in the trust store; add the CA via --ca-certificates or trust it system-wide"
		}
		return "TLS verification failed; inspect the server certificate (issuer, validity, SANs) and the trust store"
	}

	// Plain net.OpError (refused, unreachable, timeout).
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		if opErr.Timeout() {
			return "TCP connect timed out; check firewall, port, and that the LDAP service is listening"
		}
		if strings.Contains(lower, "refused") {
			return fmt.Sprintf("connection refused on %s; verify the LDAP port is open and the service is running", ctx.URL)
		}
		if strings.Contains(lower, "no such host") {
			return "DNS lookup failed; verify the hostname is resolvable from this machine"
		}
		if strings.Contains(lower, "unreachable") {
			return "host unreachable; check routing and firewall"
		}
	}

	// Bare URL parse errors from ldap.DialURL.
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		return "the LDAP URL is malformed or unsupported; expected ldap://host:389 or ldaps://host:636"
	}

	// EOF during TLS handshake: usually a plain LDAP port answering on TLS or
	// a TLS port without STARTTLS.
	if strings.Contains(lower, "eof") && op == OpStartTLS {
		return "server closed the connection during STARTTLS; the URL may already be ldaps:// (no STARTTLS) or the server doesn't support STARTTLS"
	}
	if strings.Contains(lower, "tls handshake") {
		return "TLS handshake failed; common causes: ldap:// URL on a TLS-only port, ldaps:// URL on a plaintext port, or unsupported TLS version"
	}

	return ""
}
