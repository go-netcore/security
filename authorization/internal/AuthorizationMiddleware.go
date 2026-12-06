// Copyright (c) 2025 18lii. All rights reserved. Use of this
// source code is governed by Apache-style license that can
// be found in the LICENSE file.

package internal

import (
	"errors"
	"strings"

	"github.com/go-netcore/abs/http"
	"github.com/go-netcore/abs/http/features"
	"github.com/go-netcore/abs/routing"
	"github.com/go-netcore/abs/security/authentication"
	authz "github.com/go-netcore/abs/security/authorization"
	"github.com/go-netcore/core/threading"
)

type AuthorizationMiddleware struct {
	_service authz.IAuthorizationService[routing.IHttpContext]
}

func (t *AuthorizationMiddleware) Ctor() {}

func (t *AuthorizationMiddleware) Ctor_(s authz.IAuthorizationService[routing.IHttpContext]) {
	t._service = s
}

func (t *AuthorizationMiddleware) InvokeAsync(context http.IHttpContext, next http.RequestHandler) threading.Task {
	ctx, ok := context.(routing.IHttpContext)
	if !ok || ctx == nil {
		return configurationFailure(context)
	}
	ctx.SetItem("__has__authorization_middleware", "")
	endpoint := ctx.GetEndPoint()
	if endpoint == nil {
		return next(context)
	}

	typ, policy, err := endpointAuthorization(endpoint)
	if err != nil {
		return configurationFailure(ctx)
	}
	if authz.AuthorizeType(typ) == authz.AllowAnonymous {
		return next(context)
	}

	feature := features.Get[authentication.IAuthenticateResultFeature](ctx.Features())
	if feature == nil {
		return configurationFailure(ctx)
	}
	result := feature.AuthenticationResult().Get()
	if result == nil || !result.Succeeded() || result.Ticket().Get() == nil || result.Principal().Get() == nil {
		return challenge(ctx)
	}
	if t._service == nil {
		return configurationFailure(ctx)
	}

	principal := result.Principal().Get()
	handlerContext := &HandlerContext{_typ: typ, _name: policy, _user: principal, _fail: true}
	task := t._service.AuthorizeAsync(handlerContext, result)
	if task == nil {
		return configurationFailure(ctx)
	}
	return threading.ContinueWithTask(task, func(err error) threading.Task {
		if err != nil {
			handlerContext.Fail(err)
		}
		if handlerContext.Failed() || !handlerContext.Succeeded() {
			if !handlerContext.Failed() {
				handlerContext.Fail(errors.New("authorization policy did not succeed"))
			}
			return t._service.FailAsync(ctx)
		}
		return next(context)
	})
}

func endpointAuthorization(endpoint routing.IEndpoint) (uint, string, error) {
	if endpoint == nil || endpoint.Metadata() == nil {
		return 0, "", nil
	}
	metadata := endpoint.Metadata().Get(endpoint.DisplayName())
	if len(metadata) == 0 {
		return 0, "", nil
	}
	if len(metadata) != 2 {
		return 0, "", errors.New("authorization endpoint metadata is malformed")
	}
	typ, ok := metadata[0].(uint)
	if !ok {
		return 0, "", errors.New("authorization endpoint metadata has an invalid type")
	}
	policy, ok := metadata[1].(string)
	if !ok {
		return 0, "", errors.New("authorization endpoint metadata has an invalid policy")
	}
	if typ > uint(authz.Roles) {
		return 0, "", errors.New("authorization endpoint metadata has an unknown authorization type")
	}
	if (authz.AuthorizeType(typ) == authz.Policy || authz.AuthorizeType(typ) == authz.Roles) && strings.TrimSpace(policy) == "" {
		return 0, "", errors.New("authorization endpoint policy cannot be empty")
	}
	return typ, policy, nil
}

func challenge(ctx routing.IHttpContext) threading.Task {
	if authenticationContext, ok := ctx.(authentication.IHttpContext); ok {
		return authenticationContext.ChallengeAsync("")
	}
	ctx.Response().StatusCode().Set(401)
	return ctx.Response().CompleteAsync()
}

func configurationFailure(ctx http.IHttpContext) threading.Task {
	ctx.Response().StatusCode().Set(500)
	return ctx.Response().CompleteAsync()
}
