// Copyright (c) 2025 18lii. All rights reserved. Use of this
// source code is governed by Apache-style license that can
// be found in the LICENSE file.

package internal

import (
	"strings"
	"sync"

	"github.com/go-netcore/abs/http"
	"github.com/go-netcore/abs/security/authentication"
	"github.com/go-netcore/core/threading"
)

type AuthenticationHandlerProvider struct {
	_schemes authentication.ISchemeProvider
	_handler map[string]authentication.IAuthenticationHandler
	_locker  sync.Mutex
}

func (t *AuthenticationHandlerProvider) Ctor() {
	t._handler = make(map[string]authentication.IAuthenticationHandler)
}

func (t *AuthenticationHandlerProvider) CtorSchemes(schemes authentication.ISchemeProvider) {
	t._schemes = schemes
}

func (t *AuthenticationHandlerProvider) GetHandlerAsync(ctx http.IHttpContext, authenticationScheme string) threading.TaskAny[authentication.IAuthenticationHandler] {
	if t == nil || t._schemes == nil || ctx == nil || strings.TrimSpace(authenticationScheme) == "" {
		return threading.FromResult[authentication.IAuthenticationHandler](nil)
	}
	t._locker.Lock()
	if t._handler == nil {
		t._handler = make(map[string]authentication.IAuthenticationHandler)
	}
	if handler, ok := t._handler[authenticationScheme]; ok {
		t._locker.Unlock()
		return threading.FromResult[authentication.IAuthenticationHandler](handler)
	}
	t._locker.Unlock()

	schemeTask := t._schemes.GetSchemeAsync(authenticationScheme)
	if schemeTask == nil {
		return threading.FromResult[authentication.IAuthenticationHandler](nil)
	}
	return threading.ContinueWithTaskResult(schemeTask, func(err error) threading.TaskAny[authentication.IAuthenticationHandler] {
		if err != nil || schemeTask.IsCanceled() {
			return threading.FromResult[authentication.IAuthenticationHandler](nil)
		}
		scheme := schemeTask.Result()
		if scheme == nil {
			return threading.FromResult[authentication.IAuthenticationHandler](nil)
		}

		t._locker.Lock()
		defer t._locker.Unlock()
		if handler, ok := t._handler[authenticationScheme]; ok {
			return threading.FromResult[authentication.IAuthenticationHandler](handler)
		}
		services := ctx.RequestServices().Get()
		if services == nil {
			return threading.FromResult[authentication.IAuthenticationHandler](nil)
		}

		var handler authentication.IAuthenticationHandler
		if service := services.GetService(scheme.HandleType()); service != nil {
			handler, _ = service.(authentication.IAuthenticationHandler)
		}
		if handler == nil {
			handler, _ = services.CreateInstance(scheme.HandleType()).(authentication.IAuthenticationHandler)
		}
		if handler == nil {
			return threading.FromResult[authentication.IAuthenticationHandler](nil)
		}
		handler.Initialize(scheme)
		t._handler[authenticationScheme] = handler
		return threading.FromResult[authentication.IAuthenticationHandler](handler)
	})
}
