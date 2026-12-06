// Copyright (c) 2025 18lii. All rights reserved. Use of this
// source code is governed by Apache-style license that can
// be found in the LICENSE file.

package jwt

import (
	"errors"
	"fmt"
	"strings"

	"github.com/go-netcore/abs/http"
	"github.com/go-netcore/abs/http/features"
	"github.com/go-netcore/abs/security"
	absauthentication "github.com/go-netcore/abs/security/authentication"
	"github.com/go-netcore/abs/security/claimTypes"
	"github.com/go-netcore/core/collection"
	"github.com/go-netcore/core/threading"
	"github.com/go-netcore/options"
	"github.com/go-netcore/security/authentication"
)

// BearerHandler is an implementation of JWT authentication.
type BearerHandler struct {
	authentication.Handler[*BearerOptions]
	_tokenHandler *SecurityTokenHandler
}

func (t *BearerHandler) Ctor() {}

func (t *BearerHandler) CtorDefault(options options.IOptionsMonitor[*BearerOptions], tokenHandler *SecurityTokenHandler) {
	t.CtorOptions(options)
	t._tokenHandler = tokenHandler
}

// AuthenticateAsync verifies the identity information of the current request.
func (t *BearerHandler) AuthenticateAsync(ctx http.IHttpContext) threading.TaskAny[authentication.IAuthenticateResult] {
	if t == nil || t._tokenHandler == nil || t.Scheme == nil || t.Options == nil {
		return failedAuthentication(ctx, t, "", errors.New("JWT authentication handler is not initialized"))
	}

	events := t.bearerEvents()
	message := &MessageReceivedContext{Token: tokenFromAuthorizationHeader(ctx)}
	message.Ctor_(ctx, t.Scheme, t.Options)
	messageTask := threading.CompletedTask()
	if events != nil {
		messageTask = events.MessageReceived(message)
	}
	return threading.ContinueWithTaskResult[authentication.IAuthenticateResult](messageTask, func(eventErr error) threading.TaskAny[authentication.IAuthenticateResult] {
		if eventErr != nil {
			return failedAuthentication(ctx, t, "", fmt.Errorf("message received event failed: %w", eventErr))
		}
		token := strings.TrimSpace(message.Token)
		if token == "" {
			return failedAuthentication(ctx, t, "", errors.New("Bearer token is not present"))
		}

		validatedToken, err := t._tokenHandler.ValidateWithOptions(token, t.Options)
		if err != nil {
			return failedAuthentication(ctx, t, token, err)
		}

		nameClaimType := ""
		roleClaimType := ""
		if t.Options.MapInboundClaims {
			nameClaimType = claimTypes.Name
			roleClaimType = claimTypes.Role
		}
		identity := &security.ClaimsIdentity{}
		identity.Ctor6(collection.AsEnumerable(mapInboundClaims(validatedToken.Claims(), t.Options)...), "JWT", nameClaimType, roleClaimType)
		principal := &security.ClaimsPrincipal{}
		principal.Ctor1(identity)

		validated := &TokenValidatedContext{Principal: principal, Token: validatedToken}
		validated.Ctor_(ctx, t.Scheme, t.Options)
		if events == nil {
			return successfulAuthentication(validated, t.Scheme.Name())
		}
		return threading.ContinueWithTaskResult[authentication.IAuthenticateResult](events.TokenValidated(validated), func(eventErr error) threading.TaskAny[authentication.IAuthenticateResult] {
			if eventErr != nil {
				return failedAuthentication(ctx, t, token, fmt.Errorf("token validated event failed: %w", eventErr))
			}
			if validated.Principal == nil || validated.Principal.Identity() == nil {
				return failedAuthentication(ctx, t, token, errors.New("JWT token validation event rejected the principal"))
			}
			return successfulAuthentication(validated, t.Scheme.Name())
		})
	})
}

func (t *BearerHandler) ChallengeAsync(ctx http.IHttpContext) threading.Task {
	failure := authenticationFailure(ctx)
	eventTask := threading.CompletedTask()
	if events := t.bearerEvents(); events != nil {
		context := &ChallengeContext{}
		context.Ctor_(ctx, t.Scheme, t.Options)
		context.Error = failure
		eventTask = events.Challenge(context)
	}
	return threading.ContinueWithTask(eventTask, func(eventErr error) threading.Task {
		if ctx == nil || ctx.Response() == nil {
			return threading.FromError(errors.Join(eventErr, errors.New("Bearer challenge response is not available")))
		}
		ctx.Response().Headers().Set("WWW-Authenticate", t.challengeHeader(failure))
		ctx.Response().StatusCode().Set(401)
		if t == nil {
			return threading.FromError(errors.Join(eventErr, errors.New("Bearer authentication handler is not initialized")))
		}
		return denyWithResponseTask(eventErr, "challenge", t.Handler.ChallengeAsync(ctx))
	})
}

func (t *BearerHandler) ForbidAsync(ctx http.IHttpContext) threading.Task {
	eventTask := threading.CompletedTask()
	if events := t.bearerEvents(); events != nil {
		context := &ForbiddenContext{}
		context.Ctor_(ctx, t.Scheme, t.Options)
		eventTask = events.Forbidden(context)
	}
	return threading.ContinueWithTask(eventTask, func(eventErr error) threading.Task {
		if ctx == nil || ctx.Response() == nil {
			return threading.FromError(errors.Join(eventErr, errors.New("Bearer forbidden response is not available")))
		}
		ctx.Response().StatusCode().Set(403)
		if t == nil {
			return threading.FromError(errors.Join(eventErr, errors.New("Bearer authentication handler is not initialized")))
		}
		return denyWithResponseTask(eventErr, "forbid", t.Handler.ForbidAsync(ctx))
	})
}

// denyWithResponseTask 保留拒绝响应，同时把事件或响应任务错误向上传递。
//
// Challenge/Forbid 的 HTTP 状态必须保持 401/403；事件失败只作为可观测错误返回，
// 不能因为事件回调失败而改为放行或改用成功状态。
func denyWithResponseTask(eventErr error, operation string, responseTask threading.Task) threading.Task {
	if responseTask == nil {
		return threading.FromError(errors.Join(eventErr, fmt.Errorf("Bearer %s handler returned a nil task", operation)))
	}
	return threading.ContinueWithTask(responseTask, func(responseErr error) threading.Task {
		if err := errors.Join(eventErr, responseErr); err != nil {
			return threading.FromError(err)
		}
		return threading.CompletedTask()
	})
}

func (t *BearerHandler) bearerEvents() *BearerEvents {
	if t == nil {
		return nil
	}
	switch events := t.Events.(type) {
	case *BearerEvents:
		return events
	case BearerEvents:
		return &events
	default:
		return nil
	}
}

func failedAuthentication(ctx http.IHttpContext, handler *BearerHandler, token string, err error) threading.TaskAny[authentication.IAuthenticateResult] {
	if err == nil {
		err = errors.New("JWT authentication failed")
	}
	if handler != nil && handler.Scheme != nil && handler.Options != nil {
		if events := handler.bearerEvents(); events != nil {
			context := &FailedContext{Error: err, Token: token}
			context.Ctor_(ctx, handler.Scheme, handler.Options)
			return threading.ContinueWithTaskResult[authentication.IAuthenticateResult](events.AuthenticationFailed(context), func(eventErr error) threading.TaskAny[authentication.IAuthenticateResult] {
				result := failedAuthenticationResult(err)
				if eventErr != nil {
					result.Failure().Set(errors.Join(err, fmt.Errorf("authentication failed event failed: %w", eventErr)))
				}
				return threading.FromResult[authentication.IAuthenticateResult](result)
			})
		}
	}
	return threading.FromResult[authentication.IAuthenticateResult](failedAuthenticationResult(err))
}

func failedAuthenticationResult(err error) *authentication.AuthenticateResult {
	result := &authentication.AuthenticateResult{}
	result.Ctor4Error(err)
	return result
}

func successfulAuthentication(context *TokenValidatedContext, scheme string) threading.TaskAny[authentication.IAuthenticateResult] {
	result := &authentication.AuthenticateResult{}
	result.Ctor4Ticket(context.Principal, scheme)
	return threading.FromResult[authentication.IAuthenticateResult](result)
}

func authenticationFailure(ctx http.IHttpContext) error {
	if ctx == nil || ctx.Features() == nil {
		return nil
	}
	feature := features.Get[absauthentication.IAuthenticateResultFeature](ctx.Features())
	if feature == nil {
		return nil
	}
	result := feature.AuthenticationResult().Get()
	if result == nil {
		return nil
	}
	return result.Failure().Get()
}

func (t *BearerHandler) challengeHeader(failure error) string {
	parts := []string{DefaultAuthenticationScheme}
	if t != nil && t.Options != nil {
		if realm := strings.TrimSpace(t.Options.ChallengeRealm); realm != "" {
			parts = append(parts, "realm="+quoteChallengeValue(realm))
		}
		if t.Options.IncludeErrorDetails && failure != nil {
			parts = append(parts, `error="invalid_token"`, `error_description="The access token is invalid or expired"`)
		}
	}
	return strings.Join(parts, ", ")
}

func quoteChallengeValue(value string) string {
	value = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == '\r' || r == '\n' {
			return -1
		}
		return r
	}, value)
	value = strings.ReplaceAll(value, `\`, `\\`)
	value = strings.ReplaceAll(value, `"`, `\"`)
	return `"` + value + `"`
}

func tokenFromAuthorizationHeader(ctx http.IHttpContext) string {
	if ctx == nil || ctx.Request() == nil {
		return ""
	}
	for _, value := range ctx.Request().Headers().Authorization().Get() {
		if token, ok := parseBearerAuthorization(value); ok {
			return token
		}
	}
	return ""
}

func parseBearerAuthorization(value string) (string, bool) {
	value = strings.TrimSpace(value)
	if strings.ContainsAny(value, "\r\n\t") {
		return "", false
	}
	index := strings.IndexByte(value, ' ')
	if index <= 0 {
		return "", false
	}
	if !strings.EqualFold(value[:index], DefaultAuthenticationScheme) {
		return "", false
	}
	token := value[index+1:]
	if token == "" || strings.ContainsRune(token, ' ') {
		return "", false
	}
	return token, true
}
