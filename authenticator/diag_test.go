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
	"errors"
	"net"
	"strings"
	"testing"

	"github.com/go-ldap/ldap/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseADSubCode(t *testing.T) {
	cases := []struct {
		name       string
		msg        string
		wantSub    string
		wantReason string
	}{
		{
			name:       "wrong password (52e)",
			msg:        "80090308: LdapErr: DSID-0C0903C5, comment: AcceptSecurityContext error, data 52e, v4f7c",
			wantSub:    "52e",
			wantReason: "invalid credentials (wrong password)",
		},
		{
			name:       "account locked (775)",
			msg:        "80090308: LdapErr: DSID-0C0903C5, comment: AcceptSecurityContext error, data 775, v4f7c",
			wantSub:    "775",
			wantReason: "account locked out",
		},
		{
			name:       "user not found (525)",
			msg:        "80090308: LdapErr: DSID-0C0903C5, comment: AcceptSecurityContext error, data 525, v4f7c",
			wantSub:    "525",
			wantReason: "user not found",
		},
		{
			name:       "must reset (773)",
			msg:        "80090308: LdapErr: DSID-x, comment: AcceptSecurityContext error, data 773, v4f7c",
			wantSub:    "773",
			wantReason: "user must reset password before next logon",
		},
		{
			name:       "uppercase hex still parses",
			msg:        "AcceptSecurityContext error, DATA 52E, v4f7c",
			wantSub:    "52e",
			wantReason: "invalid credentials (wrong password)",
		},
		{
			name:       "unknown sub-code returns blank reason",
			msg:        "AcceptSecurityContext error, data abc, v4f7c",
			wantSub:    "abc",
			wantReason: "",
		},
		{
			name:       "non-AD message returns nothing",
			msg:        "LDAP Result Code 49 \"Invalid Credentials\": some other server",
			wantSub:    "",
			wantReason: "",
		},
		{
			name:       "empty",
			msg:        "",
			wantSub:    "",
			wantReason: "",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			sub, reason := parseADSubCode(c.msg)
			assert.Equal(t, c.wantSub, sub)
			assert.Equal(t, c.wantReason, reason)
		})
	}
}

func TestClassifyLDAPError(t *testing.T) {
	t.Run("AD bind failure decodes sub-code", func(t *testing.T) {
		raw := &ldap.Error{
			ResultCode: ldap.LDAPResultInvalidCredentials,
			Err:        errors.New("80090308: LdapErr: DSID-0C0903C5, comment: AcceptSecurityContext error, data 775, v4f7c"),
		}
		wrapped := Classify(OpBindUser, ConnCtx{URL: "ldaps://dc.corp.local:636", Username: "cn=alice,dc=corp,dc=local"}, raw)
		var op *LDAPOpError
		require.True(t, errors.As(wrapped, &op))
		assert.Equal(t, OpBindUser, op.Op)
		assert.Equal(t, "ldaps://dc.corp.local:636", op.URL)
		assert.Equal(t, uint16(ldap.LDAPResultInvalidCredentials), op.LDAPCode)
		assert.Equal(t, "Invalid Credentials", op.LDAPCodeStr)
		assert.Equal(t, "775", op.ADSubCode)
		assert.Equal(t, "account locked out", op.ADReason)
		assert.NotEmpty(t, op.Hint)
		assert.Contains(t, op.Hint, "locked")
		// Underlying *ldap.Error must remain reachable so existing call sites
		// that key on the LDAP code still work.
		var le *ldap.Error
		require.True(t, errors.As(wrapped, &le))
		assert.Equal(t, raw, le)
	})

	t.Run("strong auth required offers tls hint", func(t *testing.T) {
		raw := &ldap.Error{ResultCode: ldap.LDAPResultStrongAuthRequired, Err: errors.New("strong auth required")}
		wrapped := Classify(OpBindSvc, ConnCtx{URL: "ldap://dc:389"}, raw)
		var op *LDAPOpError
		require.True(t, errors.As(wrapped, &op))
		assert.Contains(t, op.Hint, "STARTTLS")
	})

	t.Run("network error retains code", func(t *testing.T) {
		raw := &ldap.Error{ResultCode: ldap.ErrorNetwork, Err: errors.New("dial tcp: connection refused")}
		wrapped := Classify(OpDial, ConnCtx{URL: "ldap://x:389"}, raw)
		var op *LDAPOpError
		require.True(t, errors.As(wrapped, &op))
		assert.Equal(t, OpDial, op.Op)
		assert.Equal(t, uint16(ldap.ErrorNetwork), op.LDAPCode)
	})

	t.Run("transport DNS failure produces hint", func(t *testing.T) {
		raw := &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("lookup nope.invalid: no such host")}
		wrapped := Classify(OpDial, ConnCtx{URL: "ldap://nope.invalid:389"}, raw)
		var op *LDAPOpError
		require.True(t, errors.As(wrapped, &op))
		assert.NotEmpty(t, op.Hint)
		assert.Contains(t, strings.ToLower(op.Hint), "dns")
	})

	t.Run("nil passes through", func(t *testing.T) {
		assert.NoError(t, Classify(OpDial, ConnCtx{}, nil))
	})

	t.Run("idempotent on already-classified error", func(t *testing.T) {
		first := Classify(OpDial, ConnCtx{URL: "x"}, errors.New("boom"))
		second := Classify(OpDial, ConnCtx{URL: "y"}, first)
		assert.Same(t, first, second)
	})
}

func TestLDAPOpErrorMessageIncludesEverything(t *testing.T) {
	e := &LDAPOpError{
		Op:          OpBindUser,
		URL:         "ldaps://dc:636",
		Username:    "cn=alice,dc=x",
		BaseDN:      "dc=x",
		LDAPCode:    49,
		LDAPCodeStr: "Invalid Credentials",
		ADSubCode:   "775",
		ADReason:    "account locked out",
		Hint:        "unlock the account",
		Err:         errors.New("LDAP Result Code 49"),
	}
	msg := e.Error()
	for _, want := range []string{"user-bind", "ldaps://dc:636", "Invalid Credentials", "775", "account locked out", "unlock the account", "alice"} {
		assert.Contains(t, msg, want, "expected %q in error message", want)
	}
}

func TestHasLDAPCodeWalksJoinedErrors(t *testing.T) {
	a := &ldap.Error{ResultCode: ldap.LDAPResultInvalidCredentials, Err: errors.New("a")}
	b := &ldap.Error{ResultCode: ldap.ErrorNetwork, Err: errors.New("b")}
	joined := errors.Join(a, b)
	assert.True(t, hasLDAPCode(joined, ldap.LDAPResultInvalidCredentials))
	assert.True(t, hasLDAPCode(joined, ldap.ErrorNetwork))
	assert.False(t, hasLDAPCode(joined, ldap.LDAPResultBusy))

	// Wrapped through fmt.Errorf with %w.
	wrappedJoin := errors.Join(&LDAPOpError{Op: OpBindSvc, Err: a, LDAPCode: a.ResultCode}, b)
	assert.True(t, hasLDAPCode(wrappedJoin, ldap.LDAPResultInvalidCredentials))
	assert.True(t, hasLDAPCode(wrappedJoin, ldap.ErrorNetwork))
}

func TestParseLDAPURL(t *testing.T) {
	cases := []struct {
		in     string
		host   string
		port   string
		scheme string
		err    bool
	}{
		{"ldap://example.com:389", "example.com", "389", "ldap", false},
		{"ldaps://example.com", "example.com", "636", "ldaps", false},
		{"ldap://example.com", "example.com", "389", "ldap", false},
		{"LDAPS://EXAMPLE.COM:1636", "EXAMPLE.COM", "1636", "ldaps", false},
		{"http://example.com", "", "", "", true},
	}
	for _, c := range cases {
		t.Run(c.in, func(t *testing.T) {
			h, p, s, err := parseLDAPURL(c.in)
			if c.err {
				assert.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, c.host, h)
			assert.Equal(t, c.port, p)
			assert.Equal(t, c.scheme, s)
		})
	}
}
