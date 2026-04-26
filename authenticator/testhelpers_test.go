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
	"github.com/go-ldap/ldap/v3"
)

// hasLDAPCode walks an arbitrary error tree (including errors.Join trees) and
// returns true if any *ldap.Error in the tree carries the given code. We need
// this because errors.As only returns the *first* *ldap.Error and would short-
// circuit before discovering a different code deeper in the join. The
// multi-auth path joins errors from every backend; we want to assert that a
// specific failure mode is present somewhere in the chain.
func hasLDAPCode(err error, code uint16) bool {
	if err == nil {
		return false
	}
	if le, ok := err.(*ldap.Error); ok && le.ResultCode == code {
		return true
	}
	type multiUnwrap interface{ Unwrap() []error }
	if mw, ok := err.(multiUnwrap); ok {
		for _, e := range mw.Unwrap() {
			if hasLDAPCode(e, code) {
				return true
			}
		}
		return false
	}
	type singleUnwrap interface{ Unwrap() error }
	if sw, ok := err.(singleUnwrap); ok {
		return hasLDAPCode(sw.Unwrap(), code)
	}
	return false
}
