// Copyright (c) 2025 18lii. All rights reserved. Use of this
// source code is governed by Apache-style license that can
// be found in the LICENSE file.

package authentication

import (
	"github.com/go-netcore/abs/http"
	"github.com/go-netcore/abs/security/authentication"
	"github.com/go-netcore/core/threading"
	"github.com/go-netcore/options"
	"github.com/go-netcore/security/authentication/internal"
)

// Handler is an abstract type of authentication handler, and all
// implementation classes of authentication.IAuthenticationHandler
// must inherit from this class.
type Handler[T authentication.IAuthenticationSchemeOptions] struct {
	_result         threading.TaskAny[internal.AuthenticateResult]
	_optionsMonitor options.IOptionsMonitor[T]
	Scheme          *authentication.Scheme
	Events          any
	Options         T
}

func (t *Handler[T]) Ctor() {}

func (t *Handler[T]) CtorOptions(options options.IOptionsMonitor[T]) {
	t._optionsMonitor = options
}

// Initialize the handler by scheme.
func (t *Handler[T]) Initialize(scheme *authentication.Scheme) {
	if t == nil || scheme == nil {
		return
	}
	t.Scheme = scheme
	if t._optionsMonitor == nil {
		return
	}
	t.Options = t._optionsMonitor.Get(scheme.Name())
	if any(t.Options) == nil {
		return
	}
	t.Events = t.Options.Events().Get()
	//if t.Options.EventsType().Get() != nil {
	//	t.Events = context.RequestServices().Get().GetService(t.Options.EventsType().Get())
	//}
	if t.Events == nil {
		var e interface{}
		t.Events = e
	}
}

// Context get or set HTTP context of authentication handler.
//func (t *Handler[T]) Context() core.Property[http.IHttpContext] {
//	return core.PropertyFactory(func() http.IHttpContext {
//		return t._context
//	}, func(c http.IHttpContext) {
//		t._context = c
//	})
//}

// ChallengeAsync returns the status code 401 to HTTP response.
func (t *Handler[T]) ChallengeAsync(ctx http.IHttpContext) threading.Task {
	ctx.Response().StatusCode().Set(401)
	return ctx.Response().CompleteAsync()
}

// ForbidAsync returns the status code 403 to HTTP response.
func (t *Handler[T]) ForbidAsync(ctx http.IHttpContext) threading.Task {
	ctx.Response().StatusCode().Set(403)
	return ctx.Response().CompleteAsync()
}
