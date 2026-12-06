// Copyright (c) 2025 18lii. All rights reserved. Use of this
// source code is governed by Apache-style license that can
// be found in the LICENSE file.

package authentication

import (
	"errors"
	"fmt"

	"github.com/go-netcore/abs/http"
	"github.com/go-netcore/abs/security"
	"github.com/go-netcore/abs/security/authentication"
	"github.com/go-netcore/core/threading"
	"github.com/go-netcore/options"
	"github.com/go-netcore/security/authentication/internal"
)

const exception string = "not found any authentication scheme, call security.AddAuthentication(...).AddScheme(...) in application initialization"

type authenticationService struct {
	_schemes  authentication.ISchemeProvider
	_provider authentication.IAuthenticationHandlerProvider
}

type handlerResolution struct {
	handler authentication.IAuthenticationHandler
	err     error
}

func (t *authenticationService) Ctor() {}

func (t *authenticationService) Ctor_(schemes authentication.ISchemeProvider, provider authentication.IAuthenticationHandlerProvider, _ options.IOptions[*Options]) {
	t._schemes = schemes
	t._provider = provider
}

func (t *authenticationService) AuthenticateAsync(context http.IHttpContext, scheme string) threading.TaskAny[authentication.IAuthenticateResult] {
	resolutionTask := t.resolveHandlerAsync(context, scheme, schemeDefaultAuthenticate)
	return threading.ContinueWithTaskResult[authentication.IAuthenticateResult](resolutionTask, func(err error) threading.TaskAny[authentication.IAuthenticateResult] {
		if err != nil || resolutionTask.IsCanceled() {
			return threading.FromResult[authentication.IAuthenticateResult](Fail(handlerResolutionError("resolve authentication handler", err)))
		}
		resolution := resolutionTask.Result()
		if resolution.err != nil || resolution.handler == nil {
			return threading.FromResult[authentication.IAuthenticateResult](Fail(handlerResolutionError("resolve authentication handler", resolution.err)))
		}
		resultTask := resolution.handler.AuthenticateAsync(context)
		if resultTask == nil {
			return threading.FromResult[authentication.IAuthenticateResult](internal.NoResult)
		}
		return threading.ContinueWithTaskResult[authentication.IAuthenticateResult](resultTask, func(err error) threading.TaskAny[authentication.IAuthenticateResult] {
			if err != nil || resultTask.IsCanceled() {
				return threading.FromResult[authentication.IAuthenticateResult](Fail(fmt.Errorf("authentication handler failed: %w", handlerResolutionError("authenticate", err))))
			}
			result := resultTask.Result()
			if result == nil {
				return threading.FromResult[authentication.IAuthenticateResult](internal.NoResult)
			}
			if !result.Succeeded() {
				if result.Failure().Get() == nil {
					return threading.FromResult[authentication.IAuthenticateResult](Fail(errors.New("authentication failed without an error detail")))
				}
				return threading.FromResult(result)
			}
			principal := result.Principal().Get()
			resultTicket := result.Ticket().Get()
			if principal == nil || principal.Identity() == nil || resultTicket == nil {
				return threading.FromResult[authentication.IAuthenticateResult](Fail(errors.New("authentication handler returned an incomplete ticket")))
			}
			ticket := &internal.AuthenticationTicket{}
			ticket.Ctor_(principal, resultTicket.AuthenticationScheme())
			return threading.FromResult[authentication.IAuthenticateResult](Success(ticket))
		})
	})
}

func (t *authenticationService) ChallengeAsync(ctx http.IHttpContext, scheme string) threading.Task {
	resolutionTask := t.resolveHandlerAsync(ctx, scheme, schemeDefaultChallenge)
	return threading.ContinueWithTask(resolutionTask, func(err error) threading.Task {
		if err != nil || resolutionTask.IsCanceled() {
			return configurationFailure(ctx)
		}
		resolution := resolutionTask.Result()
		if resolution.err != nil || resolution.handler == nil {
			return configurationFailure(ctx)
		}
		return normalizeTask(resolution.handler.ChallengeAsync(ctx))
	})
}

func (t *authenticationService) ForbidAsync(ctx http.IHttpContext, scheme string) threading.Task {
	resolutionTask := t.resolveHandlerAsync(ctx, scheme, schemeDefaultForbid)
	return threading.ContinueWithTask(resolutionTask, func(err error) threading.Task {
		if err != nil || resolutionTask.IsCanceled() {
			return configurationFailure(ctx)
		}
		resolution := resolutionTask.Result()
		if resolution.err != nil || resolution.handler == nil {
			return configurationFailure(ctx)
		}
		return normalizeTask(resolution.handler.ForbidAsync(ctx))
	})
}

func (t *authenticationService) SignInAsync(ctx http.IHttpContext, scheme string, principal *security.ClaimsPrincipal) threading.Task {
	if principal == nil {
		return configurationFailure(ctx)
	}
	resolutionTask := t.resolveHandlerAsync(ctx, scheme, schemeDefaultSignIn)
	return threading.ContinueWithTask(resolutionTask, func(err error) threading.Task {
		if err != nil || resolutionTask.IsCanceled() {
			return configurationFailure(ctx)
		}
		resolution := resolutionTask.Result()
		if resolution.err != nil || resolution.handler == nil {
			return configurationFailure(ctx)
		}
		signHandler, ok := resolution.handler.(authentication.IAuthenticationSignHandler)
		if !ok {
			return configurationFailure(ctx)
		}
		return normalizeTask(signHandler.SignInAsync(principal))
	})
}

func (t *authenticationService) SignOutAsync(ctx http.IHttpContext, scheme string) threading.Task {
	resolutionTask := t.resolveHandlerAsync(ctx, scheme, schemeDefaultSignOut)
	return threading.ContinueWithTask(resolutionTask, func(err error) threading.Task {
		if err != nil || resolutionTask.IsCanceled() {
			return configurationFailure(ctx)
		}
		resolution := resolutionTask.Result()
		if resolution.err != nil || resolution.handler == nil {
			return configurationFailure(ctx)
		}
		signHandler, ok := resolution.handler.(authentication.IAuthenticationSignHandler)
		if !ok {
			return configurationFailure(ctx)
		}
		return normalizeTask(signHandler.SignOutAsync())
	})
}

type schemeDefault int

const (
	schemeDefaultAuthenticate schemeDefault = iota
	schemeDefaultChallenge
	schemeDefaultForbid
	schemeDefaultSignIn
	schemeDefaultSignOut
)

func (t *authenticationService) resolveHandlerAsync(ctx http.IHttpContext, scheme string, defaultKind schemeDefault) threading.TaskAny[handlerResolution] {
	if t == nil || t._schemes == nil || t._provider == nil || ctx == nil {
		return threading.FromResult(handlerResolution{err: errors.New("authentication service is not configured")})
	}
	if scheme == "" {
		var task threading.TaskAny[*authentication.Scheme]
		switch defaultKind {
		case schemeDefaultAuthenticate:
			task = t._schemes.GetDefaultAuthenticateSchemeAsync()
		case schemeDefaultChallenge:
			task = t._schemes.GetDefaultChallengeSchemeAsync()
		case schemeDefaultForbid:
			task = t._schemes.GetDefaultForbidSchemeAsync()
		case schemeDefaultSignIn:
			task = t._schemes.GetDefaultSignInSchemeAsync()
		case schemeDefaultSignOut:
			task = t._schemes.GetDefaultSignOutSchemeAsync()
		}
		if task == nil {
			return threading.FromResult(handlerResolution{err: errors.New(exception)})
		}
		return threading.ContinueWithTaskResult(task, func(err error) threading.TaskAny[handlerResolution] {
			if err != nil || task.IsCanceled() {
				return threading.FromResult(handlerResolution{err: handlerResolutionError(exception, err)})
			}
			defaultScheme := task.Result()
			if defaultScheme == nil {
				return threading.FromResult(handlerResolution{err: errors.New(exception)})
			}
			return t.resolveNamedHandlerAsync(ctx, defaultScheme.Name())
		})
	}
	return t.resolveNamedHandlerAsync(ctx, scheme)
}

func (t *authenticationService) resolveNamedHandlerAsync(ctx http.IHttpContext, scheme string) threading.TaskAny[handlerResolution] {
	handlerTask := t._provider.GetHandlerAsync(ctx, scheme)
	if handlerTask == nil {
		return threading.FromResult(handlerResolution{err: errors.New("authentication handler provider returned no task for scheme '" + scheme + "'")})
	}
	return threading.ContinueWithTaskResult(handlerTask, func(err error) threading.TaskAny[handlerResolution] {
		if err != nil || handlerTask.IsCanceled() {
			return threading.FromResult(handlerResolution{err: fmt.Errorf("authentication handler resolution failed for scheme %q: %w", scheme, handlerResolutionError("resolve handler", err))})
		}
		handler := handlerTask.Result()
		if handler == nil {
			return threading.FromResult(handlerResolution{err: errors.New("authentication scheme '" + scheme + "' has no registered handler")})
		}
		return threading.FromResult(handlerResolution{handler: handler})
	})
}

func handlerResolutionError(operation string, err error) error {
	if err != nil {
		return fmt.Errorf("%s: %w", operation, err)
	}
	return fmt.Errorf("%s failed", operation)
}

func configurationFailure(ctx http.IHttpContext) threading.Task {
	if ctx != nil {
		ctx.Response().StatusCode().Set(500)
		return ctx.Response().CompleteAsync()
	}
	return threading.CompletedTask()
}

func normalizeTask(task threading.Task) threading.Task {
	if task == nil {
		return threading.CompletedTask()
	}
	return task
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
