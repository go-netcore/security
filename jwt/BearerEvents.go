// Copyright (c) 2025 18lii. All rights reserved. Use of this
// source code is governed by Apache-style license that can
// be found in the LICENSE file.

package jwt

import (
	"github.com/go-netcore/core"
	"github.com/go-netcore/core/threading"
)

type BearerEvents struct {
	OnAuthenticationFailed core.F11[*FailedContext, threading.Task]
	OnForbidden            core.F11[*ForbiddenContext, threading.Task]
	OnMessageReceived      core.F11[*MessageReceivedContext, threading.Task]
	OnTokenValidated       core.F11[*TokenValidatedContext, threading.Task]
	OnChallenge            core.F11[*ChallengeContext, threading.Task]
}

func (t *BearerEvents) AuthenticationFailed(context *FailedContext) threading.Task {
	return t.OnAuthenticationFailed(context)
}

func (t *BearerEvents) Forbidden(context *ForbiddenContext) threading.Task {
	return t.OnForbidden(context)
}

func (t *BearerEvents) MessageReceived(context *MessageReceivedContext) threading.Task {
	return t.OnMessageReceived(context)
}

func (t *BearerEvents) TokenValidated(context *TokenValidatedContext) threading.Task {
	return t.OnTokenValidated(context)
}

func (t *BearerEvents) Challenge(context *ChallengeContext) threading.Task {
	return t.OnChallenge(context)
}
