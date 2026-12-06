// Copyright (c) 2025 18lii. All rights reserved. Use of this
// source code is governed by Apache-style license that can
// be found in the LICENSE file.

package internal

import (
	"github.com/go-netcore/abs/http"
	"github.com/go-netcore/abs/http/features"
	"github.com/go-netcore/abs/security/authentication"
	"github.com/go-netcore/core"
	"github.com/go-netcore/core/threading"
	"github.com/go-netcore/ginject"
)

type AuthenticationMiddleware struct {
	_schemes	authentication.ISchemeProvider
}

func (t *AuthenticationMiddleware) Ctor() {}

func (t *AuthenticationMiddleware) Ctor4Schemes(schemes authentication.ISchemeProvider) {
	t._schemes = schemes
}

func (t *AuthenticationMiddleware) InvokeAsync(ctx http.IHttpContext, next http.RequestHandler) threading.Task {
	ctx.Items()["__has__authentication_middleware"] = ""
	path := ctx.Request().Path().Get()
	pathBase := ctx.Request().PathBase().Get()
	ctx.Features().Set(core.TypeOf[authentication.IAuthenticationFeature](), &AuthenticationFeature{ Path: path, Base: pathBase })
	schemes := t._schemes.GetRequestHandlerSchemesAsync().Result()
	c, ok := ctx.(authentication.IHttpContext)
	if !ok {
		panic("not found routing component, using routing.UseRouting(...) or mvc.UseRouting(...) in application configure")
	}
	var r authentication.IAuthenticateResult
	var b bool
	handlers := ginject.GetRequiredService[authentication.IAuthenticationHandlerProvider](c.RequestServices().Get())
	for _, v := range schemes {
		handler := handlers.GetHandlerAsync(c, v.Name()).Result()
		if handler != nil {
			if h, ok := handler.(authentication.IAuthenticationRequestHandler); ok {
				b = h.HandleRequestAsync(c).Result()
			} else {
				r = handler.AuthenticateAsync(c).Result()
			}
		}
	}
	if !b || r == nil {
		r = c.AuthenticateAsync("").Result()
	}
	features.Set[features.IHttpAuthenticationFeature](&HttpAuthenticationFeature{ _result: r }, ctx.Features())
	features.Set[authentication.IAuthenticateResultFeature](&AuthenticationResultFeature{ _result: r }, ctx.Features())

	return next(ctx)
}
