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
	_schemes authentication.ISchemeProvider
}

func (t *AuthenticationMiddleware) Ctor() {}

func (t *AuthenticationMiddleware) Ctor4Schemes(schemes authentication.ISchemeProvider) {
	t._schemes = schemes
}

func (t *AuthenticationMiddleware) InvokeAsync(ctx http.IHttpContext, next http.RequestHandler) threading.Task {
	if ctx == nil {
		return threading.CompletedTask()
	}
	if t == nil || t._schemes == nil {
		return middlewareFailure(ctx)
	}
	ctx.SetItem("__has__authentication_middleware", "")
	path := ""
	pathBase := ""
	if request := ctx.Request(); request != nil {
		path = request.Path().Get()
		pathBase = request.PathBase().Get()
	}
	ctx.Features().Set(core.TypeOf[authentication.IAuthenticationFeature](), &AuthenticationFeature{Path: path, Base: pathBase})
	return threading.ContinueWithTask(threading.CompletedTask(), func(error) threading.Task {
		return t.invoke(ctx, next)
	})
}

func (t *AuthenticationMiddleware) invoke(ctx http.IHttpContext, next http.RequestHandler) threading.Task {
	schemeTask := t._schemes.GetRequestHandlerSchemesAsync()
	if schemeTask == nil {
		return middlewareFailure(ctx)
	}
	c, ok := ctx.(authentication.IHttpContext)
	if !ok {
		return middlewareFailure(ctx)
	}
	handlers := ginject.GetRequiredService[authentication.IAuthenticationHandlerProvider](c.RequestServices().Get())
	if handlers == nil || next == nil {
		return middlewareFailure(ctx)
	}
	return threading.ContinueWithTask(schemeTask, func(err error) threading.Task {
		if err != nil || schemeTask.IsCanceled() {
			return middlewareFailure(ctx)
		}
		return t.invokeRequestHandlers(ctx, c, handlers, schemeTask.Result(), 0, next)
	})
}

func (t *AuthenticationMiddleware) invokeRequestHandlers(ctx http.IHttpContext, authenticationContext authentication.IHttpContext,
	handlers authentication.IAuthenticationHandlerProvider, schemes []*authentication.Scheme, index int, next http.RequestHandler) threading.Task {
	for index < len(schemes) {
		scheme := schemes[index]
		index++
		if scheme == nil {
			continue
		}
		handlerTask := handlers.GetHandlerAsync(authenticationContext, scheme.Name())
		if handlerTask == nil {
			return middlewareFailure(ctx)
		}
		currentIndex := index
		return threading.ContinueWithTask(handlerTask, func(err error) threading.Task {
			if err != nil || handlerTask.IsCanceled() {
				return middlewareFailure(ctx)
			}
			handler := handlerTask.Result()
			if handler == nil {
				return t.invokeRequestHandlers(ctx, authenticationContext, handlers, schemes, currentIndex, next)
			}
			requestHandler, ok := handler.(authentication.IAuthenticationRequestHandler)
			if !ok {
				return t.invokeRequestHandlers(ctx, authenticationContext, handlers, schemes, currentIndex, next)
			}
			requestTask := requestHandler.HandleRequestAsync(authenticationContext)
			if requestTask == nil {
				return middlewareFailure(ctx)
			}
			return threading.ContinueWithTask(requestTask, func(err error) threading.Task {
				if err != nil || requestTask.IsCanceled() {
					return middlewareFailure(ctx)
				}
				if requestTask.Result() {
					// Request Handler 已经完成请求处理，必须终止后续管线。
					return threading.CompletedTask()
				}
				return t.invokeRequestHandlers(ctx, authenticationContext, handlers, schemes, currentIndex, next)
			})
		})
	}
	return authenticateDefaultScheme(ctx, authenticationContext, next)
}

func authenticateDefaultScheme(ctx http.IHttpContext, authenticationContext authentication.IHttpContext, next http.RequestHandler) threading.Task {
	authenticateTask := authenticationContext.AuthenticateAsync("")
	if authenticateTask == nil {
		return middlewareFailure(ctx)
	}
	return threading.ContinueWithTask(authenticateTask, func(err error) threading.Task {
		if err != nil || authenticateTask.IsCanceled() {
			return middlewareFailure(ctx)
		}
		r := authenticateTask.Result()
		publishAuthenticationResult(ctx, r)
		return next(ctx)
	})
}

func publishAuthenticationResult(ctx http.IHttpContext, r authentication.IAuthenticateResult) {
	authFeature := &HttpAuthenticationFeature{}
	authFeature.Ctor_(r)
	features.Set[features.IHttpAuthenticationFeature](authFeature, ctx.Features())
	resultFeature := &AuthenticationResultFeature{_result: r}
	features.Set[authentication.IAuthenticateResultFeature](resultFeature, ctx.Features())
}

func middlewareFailure(ctx http.IHttpContext) threading.Task {
	ctx.Response().StatusCode().Set(500)
	return ctx.Response().CompleteAsync()
}
