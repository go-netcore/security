// Copyright (c) 2025 18lii. All rights reserved. Use of this
// source code is governed by Apache-style license that can
// be found in the LICENSE file.

package internal

import (
	"errors"
	"fmt"
	"strings"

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
	if requirement == nil {
		panic("authorization requirement cannot be nil")
	}
	t.addRequirementFactory("authorization requirement", func() authorization.IAuthorizationHandler { return requirement })
}

func (t *AuthorizationPolicyBuilder) RequireAuthenticatedUser() {
	t.addRequirementFactory("authenticated user requirement", func() authorization.IAuthorizationHandler {
		return core.New[*AuthenticatedRequirement]()
	})
}
func (t *AuthorizationPolicyBuilder) RequireClaim(claimType string, allowedValues ...generic.StringValue) {
	if strings.TrimSpace(claimType) == "" {
		panic("claim type cannot be empty")
	}
	t.addRequirementFactory("claim requirement", func() authorization.IAuthorizationHandler {
		return core.New[*ClaimRequirement](claimType, allowedValues)
	})
}
func (t *AuthorizationPolicyBuilder) RequireRoleClaim(role ...generic.StringValue) {
	if len(role) == 0 {
		panic("at least one role is required")
	}
	t.addRequirementFactory("role claim requirement", func() authorization.IAuthorizationHandler {
		return core.New[*RoleClaimRequirement](role)
	})
}
func (t *AuthorizationPolicyBuilder) RequireUserName(name string) {
	if strings.TrimSpace(name) == "" {
		panic("user name cannot be empty")
	}
	t.addRequirementFactory("user name requirement", func() authorization.IAuthorizationHandler {
		return core.New[*UserNameRequirement](name)
	})
}

func (t *AuthorizationPolicyBuilder) addRequirementFactory(name string, factory func() authorization.IAuthorizationHandler) {
	t._requirements.Add(func(next authorization.AuthorizeHandler) authorization.AuthorizeHandler {
		return func(context authorization.IAuthorizationHandleContext) threading.Task {
			requirement := factory()
			if requirement == nil {
				context.Fail(errors.New(name + " is not configured"))
				return threading.CompletedTask()
			}
			return handleRequirement(name, requirement, context, next)
		}
	})
}

func handleRequirement(name string, requirement authorization.IAuthorizationHandler,
	context authorization.IAuthorizationHandleContext, next authorization.AuthorizeHandler) (result threading.Task) {
	defer func() {
		if recovered := recover(); recovered != nil {
			context.Fail(fmt.Errorf("%s panicked: %v", name, recovered))
			result = threading.CompletedTask()
		}
	}()
	return continueRequirement(name, requirement.HandleAsync(context), context, next)
}

func continueRequirement(name string, task threading.Task, context authorization.IAuthorizationHandleContext, next authorization.AuthorizeHandler) threading.Task {
	if task == nil {
		context.Fail(errors.New(name + " returned a nil task"))
		return threading.CompletedTask()
	}
	return threading.ContinueWithTask(task, func(err error) threading.Task {
		if err != nil {
			context.Fail(err)
			return threading.CompletedTask()
		}
		if context.Failed() {
			return threading.CompletedTask()
		}
		if !context.Succeeded() {
			context.Fail(errors.New(name + " did not succeed"))
			return threading.CompletedTask()
		}
		return next(context)
	})
}

func (t *AuthorizationPolicyBuilder) Build() authorization.IAuthorizationPolicy {

	handler := func(context authorization.IAuthorizationHandleContext) threading.Task {
		if context != nil {
			context.Succeed()
		}
		return threading.CompletedTask()
	}
	t._requirements.Reverse().ForEach(func(_ int, p core.F11[authorization.AuthorizeHandler, authorization.AuthorizeHandler]) {
		handler = p(handler)
	})
	return core.New[*AuthorizationPolicy](handler)
}
