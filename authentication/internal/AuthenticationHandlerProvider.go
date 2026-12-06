// Copyright (c) 2025 18lii. All rights reserved. Use of this
// source code is governed by Apache-style license that can
// be found in the LICENSE file.

package internal

import (
	"github.com/go-netcore/abs/http"
	"github.com/go-netcore/abs/security/authentication"
	"github.com/go-netcore/core/threading"
	"sync"
)

type AuthenticationHandlerProvider struct {
	_schemes	authentication.ISchemeProvider
	_handler	map[string]authentication.IAuthenticationHandler
	_locker		sync.Mutex
}

func (t *AuthenticationHandlerProvider) Ctor() {
	t._handler = make(map[string]authentication.IAuthenticationHandler)
}

func (t *AuthenticationHandlerProvider) CtorSchemes(schemes authentication.ISchemeProvider) { t._schemes = schemes }

func (t *AuthenticationHandlerProvider) GetHandlerAsync(ctx http.IHttpContext, authenticationScheme string) threading.TaskAny[authentication.IAuthenticationHandler] {
	t._locker.Lock()
	defer t._locker.Unlock()
	if v, ok := t._handler[authenticationScheme]; ok {

		return threading.FromResult(v)
	}
	scheme := t._schemes.GetSchemeAsync(authenticationScheme).Result()
	if scheme == nil {
		return nil
	}
	var handler authentication.IAuthenticationHandler
	s := ctx.RequestServices().Get()
	obj := s.GetService(scheme.HandleType())
	if obj != nil {
		handler = obj.(authentication.IAuthenticationHandler)
	}
	if handler == nil {
		handler = s.CreateInstance(scheme.HandleType()).(authentication.IAuthenticationHandler)
	}
	handler.Initialize(scheme)
	t._handler[authenticationScheme] = handler
	return  threading.FromResult(handler)
}
