// Copyright (c) 2025 18lii. All rights reserved. Use of this
// source code is governed by Apache-style license that can
// be found in the LICENSE file.

package authentication

import (
	"github.com/go-netcore/abs/http"
	"github.com/go-netcore/abs/security"
	"github.com/go-netcore/abs/security/authentication"
	"github.com/go-netcore/core/threading"
	"github.com/go-netcore/options"
	"github.com/go-netcore/security/authentication/internal"
	"sync"
)

const exception string = "not found any authentication scheme, call ninject extension AddAuthentication().AddScheme(...) in application initialization"

type authenticationService struct {
	_schemes	authentication.ISchemeProvider
	_provider	authentication.IAuthenticationHandlerProvider
	_options	*Options
	_cache		map[string]*security.ClaimsPrincipal
	_locker		sync.Mutex
}

func (t *authenticationService) Ctor() {
	t._cache = make(map[string]*security.ClaimsPrincipal)
}
func (t *authenticationService) Ctor_(schemes authentication.ISchemeProvider, provider authentication.IAuthenticationHandlerProvider, options options.IOptions[*Options]) {
	t._schemes = schemes
	t._provider = provider
	t._options = options.Value()
}

func (t *authenticationService) AuthenticateAsync(context http.IHttpContext, scheme string) threading.TaskAny[authentication.IAuthenticateResult] {
	if scheme == "" {
		ds := t._schemes.GetDefaultAuthenticateSchemeAsync().Result()
		if ds == nil {
			panic(exception)
		}
		scheme = ds.Name()
	}
	handler := t._provider.GetHandlerAsync(context, scheme).Result()
	if handler == nil {
		panic(exception)
	}
	return handler.AuthenticateAsync(context).ContinueWithF21(func(result authentication.IAuthenticateResult, states ...any) authentication.IAuthenticateResult {
		if result == nil {
			return internal.NoResult
		}
		return result
	}).ContinueWithF21(func(result authentication.IAuthenticateResult, states ...any) authentication.IAuthenticateResult {
		if result.Succeeded() {
			principal := result.Principal().Get()
			t._locker.Lock()
			if _, ok := t._cache[principal.Identity().Name()]; ok {
				//处理过期token
			} else {
				t._cache[principal.Identity().Name()] = principal
			}
			t._locker.Unlock()
			ticket := &internal.AuthenticationTicket{}
			ticket.Ctor_(principal, result.Ticket().Get().AuthenticationScheme())
			return Success(ticket)
		}
		return Fail(result.Failure().Get())
	})
}
func (t *authenticationService) ChallengeAsync(ctx http.IHttpContext, scheme string) threading.Task {
	if scheme == "" {
		ds := t._schemes.GetDefaultChallengeSchemeAsync().Result()
		if ds == nil {
			panic("not found default challenge scheme")
		}
		scheme = ds.Name()
	}
	handler := t._provider.GetHandlerAsync(ctx, scheme).Result()
	if handler == nil {
		panic(exception)
	}
	return handler.ChallengeAsync(ctx)
}
func (t *authenticationService) ForbidAsync(ctx http.IHttpContext, scheme string) threading.Task {
	if scheme == "" {
		ds := t._schemes.GetDefaultChallengeSchemeAsync().Result()
		if ds == nil {
			panic("not found default challenge scheme")
		}
		scheme = ds.Name()
	}
	handler := t._provider.GetHandlerAsync(ctx, scheme).Result()
	if handler == nil {
		panic(exception)
	}
	return handler.ForbidAsync(ctx)
}
func (t *authenticationService) SignInAsync(ctx http.IHttpContext, scheme string, principal *security.ClaimsPrincipal) threading.Task {
	if scheme == "" {
		ds := t._schemes.GetDefaultSignInSchemeAsync().Result()
		if ds == nil {
			panic("not found default sign in scheme")
		}
		scheme = ds.Name()
	}
	handler := t._provider.GetHandlerAsync(ctx, scheme).Result()
	if handler == nil {
		panic(exception)
	}
	if h, ok := handler.(authentication.IAuthenticationSignHandler); ok {
		return h.SignInAsync(principal)
	}
	panic("the handler type is not IAuthenticationSignHandler")
}
func (t *authenticationService) SignOutAsync(ctx http.IHttpContext, scheme string) threading.Task {
	if scheme == "" {
		ds := t._schemes.GetDefaultSignOutSchemeAsync().Result()
		if ds == nil {
			panic("not found default sing out scheme")
		}
		scheme = ds.Name()
	}
	handler := t._provider.GetHandlerAsync(ctx, scheme).Result()
	if handler == nil {
		panic(exception)
	}
	if h, ok := handler.(authentication.IAuthenticationSignHandler); ok {
		return h.SignOutAsync()
	}
	panic("the handler type is not IAuthenticationSignHandler")
}

func Success(ticket authentication.IAuthenticationTicket) authentication.IAuthenticateResult {
	if ticket == nil {
		panic("argument 'ticket - AuthenticationTicket' cannot be null")
	}
	r := &internal.AuthenticateResult{}
	r.CtorTICKET(ticket)
	return r
}
func Fail(err error) authentication.IAuthenticateResult {
	r := &internal.AuthenticateResult{}
	r.CtorERROR(err)
	return r
}
