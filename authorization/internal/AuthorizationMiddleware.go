// Copyright (c) 2025 18lii. All rights reserved. Use of this
// source code is governed by Apache-style license that can
// be found in the LICENSE file.

package internal

import (
	"github.com/go-netcore/abs/http"
	"github.com/go-netcore/abs/http/features"
	"github.com/go-netcore/abs/routing"
	"github.com/go-netcore/abs/security/authentication"
	"github.com/go-netcore/abs/security/authorization"
	"github.com/go-netcore/core/threading"
)

type AuthorizationMiddleware struct {
	_service authorization.IAuthorizationService[routing.IHttpContext]
}

func (t *AuthorizationMiddleware) Ctor() {}

func (t *AuthorizationMiddleware) Ctor_(s authorization.IAuthorizationService[routing.IHttpContext]) {
	t._service = s
}

func (t *AuthorizationMiddleware) InvokeAsync(context http.IHttpContext, next http.RequestHandler) threading.Task {
	ctx, ok := context.(routing.IHttpContext)
	if !ok {
		panic("not found routing component, using routing.UseRouting(...) or mvc.UseRouting(...) in application configure")
	}
	ctx.Items()["__has__authorization_middleware"] = ""
	endpoint := ctx.GetEndPoint()
	typ, policy := uint(0), ""
	if endpoint != nil {
		metas := endpoint.Metadata().Get(endpoint.DisplayName())
		if metas != nil && len(metas) == 2 {
			typ = metas[0].(uint)
			policy = metas[1].(string)
		}
		if typ == 0 {
			return next(ctx)
		}
	}
	feature := features.Get[authentication.IAuthenticateResultFeature](ctx.Features())
	if feature == nil {
		panic("not found authentication information, using security.UseAuthentication(...) in application configure")
	}
	result := feature.AuthenticationResult().Get()
	if result == nil || result.Ticket().Get() == nil {
		ctx.Response().StatusCode().Set(403)
		return ctx.Response().CompleteAsync()
	}
	hc := &HandlerContext{ _typ: typ, _name: policy, _user: result.Ticket().Get().Principal(), _fail: true }
	t._service.AuthorizeAsync(hc, result).Wait()
	if hc.Failed() {
		return t._service.FailAsync(ctx)
	}
	return next(context)
}
