// Copyright (c) 2025 18lii. All rights reserved. Use of this
// source code is governed by Apache-style license that can
// be found in the LICENSE file.

package internal

import (
	"github.com/go-netcore/abs/routing"
	"github.com/go-netcore/abs/security/authentication"
	"github.com/go-netcore/abs/security/authorization"
	"github.com/go-netcore/core/threading"
)

type AuthorizationService struct {
	_policies authorization.IAuthorizationPolicyProvider
}

func (t *AuthorizationService) Ctor() {}

func (t *AuthorizationService) Ctor_(p authorization.IAuthorizationPolicyProvider) { t._policies = p }

func (t *AuthorizationService) AuthorizeAsync(ctx authorization.IAuthorizationHandleContext, result authentication.IAuthenticateResult) threading.Task {
	context := ctx.(*HandlerContext)
	policy := t._policies.GetPolicy(context._typ, context._name)
	return policy.Handler()(context)
}

func (t *AuthorizationService) FailAsync(context routing.IHttpContext) threading.Task {
	context.Response().StatusCode().Set(401)
	return context.Response().CompleteAsync()
}
