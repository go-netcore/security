// Copyright (c) 2025 18lii. All rights reserved. Use of this
// source code is governed by Apache-style license that can
// be found in the LICENSE file.

package internal

import (
	"github.com/go-netcore/abs/security"
	"github.com/go-netcore/abs/security/authentication"
	"github.com/go-netcore/core"
)

type HttpAuthenticationFeature struct {
	_user   *security.ClaimsPrincipal
	_result authentication.IAuthenticateResult
}

func (t *HttpAuthenticationFeature) Ctor() {}

func (t *HttpAuthenticationFeature) Ctor_(r authentication.IAuthenticateResult) {
	t._result = r
	if r != nil && r.Succeeded() {
		t._user = r.Principal().Get()
	}
}

func (t *HttpAuthenticationFeature) AuthenticationResult() core.Property[authentication.IAuthenticateResult] {
	return core.PropertyFactory(func() authentication.IAuthenticateResult {
		return t._result
	}, func(r authentication.IAuthenticateResult) {
		t._result = r
	})
}

func (t *HttpAuthenticationFeature) User() core.Property[*security.ClaimsPrincipal] {
	return core.PropertyFactory(func() *security.ClaimsPrincipal {
		if t._user == nil && t._result != nil && t._result.Succeeded() {
			t._user = t._result.Principal().Get()
		}
		return t._user
	}, func(r *security.ClaimsPrincipal) {
		t._user = r
	})
}
