// Copyright (c) 2025 18lii. All rights reserved. Use of this
// source code is governed by Apache-style license that can
// be found in the LICENSE file.

package authentication

import (
	"github.com/go-netcore/abs/http"
	"github.com/go-netcore/abs/security/authentication"
)

type BaseContext[T authentication.IAuthenticationSchemeOptions] struct {
	_context http.IHttpContext
	_scheme  *authentication.Scheme
	_options T
}

func (t *BaseContext[T]) Ctor() {}

func (t *BaseContext[T]) Ctor_(context http.IHttpContext, scheme *authentication.Scheme, options T) {
	t._context = context
	t._scheme = scheme
	t._options = options
}

func (t *BaseContext[T]) Scheme() *authentication.Scheme {
	return t._scheme
}

func (t *BaseContext[T]) Options() T {
	return t._options
}

func (t *BaseContext[T]) HttpContext() http.IHttpContext {
	return t._context
}

func (t *BaseContext[T]) Request() http.IHttpRequest {
	return t._context.Request()
}

func (t *BaseContext[T]) Response() http.IHttpResponse {
	return t._context.Response()
}
