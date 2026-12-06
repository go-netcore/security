// Copyright (c) 2025 18lii. All rights reserved. Use of this
// source code is governed by Apache-style license that can
// be found in the LICENSE file.

package internal

import (
	"errors"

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
	context, ok := ctx.(*HandlerContext)
	if !ok || context == nil {
		return threading.CompletedTask()
	}
	if result == nil || !result.Succeeded() || result.Principal().Get() == nil {
		context.Fail(errors.New("authenticated principal is required for authorization"))
		return threading.CompletedTask()
	}
	if t == nil || t._policies == nil {
		context.Fail(errors.New("authorization policy provider is not configured"))
		return threading.CompletedTask()
	}
	policy := t._policies.GetPolicy(context._typ, context._name)
	if policy == nil || policy.Handler() == nil {
		context.Fail(errors.New("authorization policy is not registered"))
		return threading.CompletedTask()
	}
	return policy.Handler()(context)
}

func (t *AuthorizationService) FailAsync(context routing.IHttpContext) threading.Task {
	if context == nil {
		return threading.CompletedTask()
	}
	context.Response().StatusCode().Set(403)
	return context.Response().CompleteAsync()
}
