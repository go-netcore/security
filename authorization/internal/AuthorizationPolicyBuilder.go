// Copyright (c) 2025 18lii. All rights reserved. Use of this
// source code is governed by Apache-style license that can
// be found in the LICENSE file.

package internal

import (
	"github.com/go-netcore/abs/security/authorization"
	"github.com/go-netcore/core"
	"github.com/go-netcore/core/collection"
	"github.com/go-netcore/core/collection/generic"
	"github.com/go-netcore/core/threading"
)

type AuthorizationPolicyBuilder struct {
	_services     core.IServiceProvider
	_requirements collection.List[core.F11[authorization.AuthorizeHandler, authorization.AuthorizeHandler]]
}

func (t *AuthorizationPolicyBuilder) Ctor() {
	t._requirements = core.New[collection.List[core.F11[authorization.AuthorizeHandler, authorization.AuthorizeHandler]]]()
}

func (t *AuthorizationPolicyBuilder) AddRequirement(requirement authorization.IAuthorizationHandler) {
	t._requirements.Add(func(next authorization.AuthorizeHandler) authorization.AuthorizeHandler {
		return func(context authorization.IAuthorizationHandleContext) threading.Task {
			requirement.HandleAsync(context).Wait()
			if context.Succeeded() {
				return next(context).Wait()
			}
			return threading.CompletedTask()
		}
	})
}

func (t *AuthorizationPolicyBuilder) RequireAuthenticatedUser() {
	t._requirements.Add(func(next authorization.AuthorizeHandler) authorization.AuthorizeHandler {
		return func(context authorization.IAuthorizationHandleContext) threading.Task {
			requirement := core.New[*AuthenticatedRequirement]()
			requirement.HandleAsync(context).Wait()
			if context.Succeeded() {
				return next(context).Wait()
			}
			return threading.CompletedTask()
		}
	})
}
func (t *AuthorizationPolicyBuilder) RequireClaim(claimType string, allowedValues ...generic.StringValue) {
	t._requirements.Add(func(next authorization.AuthorizeHandler) authorization.AuthorizeHandler {
		return func(context authorization.IAuthorizationHandleContext) threading.Task {
			requirement := core.New[*ClaimRequirement](claimType, allowedValues)
			requirement.HandleAsync(context).Wait()
			if context.Succeeded() {
				return next(context).Wait()
			}
			return threading.CompletedTask()
		}
	})
}
func (t *AuthorizationPolicyBuilder) RequireRoleClaim(role ...generic.StringValue) {
	t._requirements.Add(func(next authorization.AuthorizeHandler) authorization.AuthorizeHandler {
		return func(context authorization.IAuthorizationHandleContext) threading.Task {
			requirement := core.New[*RoleClaimRequirement](role)
			requirement.HandleAsync(context).Wait()
			if context.Succeeded() {
				return next(context).Wait()
			}
			return threading.CompletedTask()
		}
	})
}
func (t *AuthorizationPolicyBuilder) RequireUserName(name string) {
	t._requirements.Add(func(next authorization.AuthorizeHandler) authorization.AuthorizeHandler {
		return func(context authorization.IAuthorizationHandleContext) threading.Task {
			requirement := core.New[*UserNameRequirement](name)
			requirement.HandleAsync(context).Wait()
			if context.Succeeded() {
				return next(context).Wait()
			}
			return threading.CompletedTask()
		}
	})
}

func (t *AuthorizationPolicyBuilder) Build() authorization.IAuthorizationPolicy {

	handler := func(context authorization.IAuthorizationHandleContext) threading.Task {
		return threading.CompletedTask()
	}
	t._requirements.Reverse().ForEach(func(_ int, p core.F11[authorization.AuthorizeHandler, authorization.AuthorizeHandler]) {
		handler = p(handler)
	})
	return core.New[*AuthorizationPolicy](handler)
}
