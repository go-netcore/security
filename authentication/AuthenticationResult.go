// Copyright (c) 2025 18lii. All rights reserved. Use of this
// source code is governed by Apache-style license that can
// be found in the LICENSE file.

package authentication

import (
	"github.com/go-netcore/abs/security"
	"github.com/go-netcore/abs/security/authentication"
	"github.com/go-netcore/core"
	"github.com/go-netcore/security/authentication/internal"
)

type AuthenticateResult struct {
	_ticket    authentication.IAuthenticationTicket
	_principal *security.ClaimsPrincipal
	_failure   error
	_none      bool
}

func (t *AuthenticateResult) Ctor() {}

func (t *AuthenticateResult) Ctor4Error(failure error) {
	t._failure = failure
	t._none = false
}

func (t *AuthenticateResult) Ctor4Ticket(principal *security.ClaimsPrincipal, authenticationScheme string) {
	t._principal = principal
	ticket := &internal.AuthenticationTicket{}
	ticket.Ctor_(principal, authenticationScheme)
	t._ticket = ticket
	t._none = false
	t._failure = nil
}

func (t *AuthenticateResult) Ticket() core.Property[authentication.IAuthenticationTicket] {
	return core.PropertyFactory(func() authentication.IAuthenticationTicket {
		return t._ticket
	}, func(r authentication.IAuthenticationTicket) {
		t._ticket = r
	})
}

func (t *AuthenticateResult) Principal() core.Property[*security.ClaimsPrincipal] {
	return core.PropertyFactory(func() *security.ClaimsPrincipal {
		return t._principal
	}, func(r *security.ClaimsPrincipal) {
		t._principal = r
	})
}

func (t *AuthenticateResult) None() core.Property[bool] {
	return core.PropertyFactory(func() bool {
		return t._none
	}, func(r bool) {
		t._none = r
	})
}

func (t *AuthenticateResult) Failure() core.Property[error] {
	return core.PropertyFactory(func() error {
		return t._failure
	}, func(err error) {
		t._failure = err
	})
}

func (t *AuthenticateResult) Succeeded() bool {
	return t._ticket != nil && t._principal != nil
}
