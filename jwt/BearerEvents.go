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
	if t == nil || t.OnAuthenticationFailed == nil {
		return threading.CompletedTask()
	}
	return invokeBearerEvent(func() threading.Task { return t.OnAuthenticationFailed(context) })
}

func (t *BearerEvents) Forbidden(context *ForbiddenContext) threading.Task {
	if t == nil || t.OnForbidden == nil {
		return threading.CompletedTask()
	}
	return invokeBearerEvent(func() threading.Task { return t.OnForbidden(context) })
}

func (t *BearerEvents) MessageReceived(context *MessageReceivedContext) threading.Task {
	if t == nil || t.OnMessageReceived == nil {
		return threading.CompletedTask()
	}
	return invokeBearerEvent(func() threading.Task { return t.OnMessageReceived(context) })
}

func (t *BearerEvents) TokenValidated(context *TokenValidatedContext) threading.Task {
	if t == nil || t.OnTokenValidated == nil {
		return threading.CompletedTask()
	}
	return invokeBearerEvent(func() threading.Task { return t.OnTokenValidated(context) })
}

func (t *BearerEvents) Challenge(context *ChallengeContext) threading.Task {
	if t == nil || t.OnChallenge == nil {
		return threading.CompletedTask()
	}
	return invokeBearerEvent(func() threading.Task { return t.OnChallenge(context) })
}

// invokeBearerEvent 在独立任务中调用事件委托。
//
// 事件委托可能直接 panic；这里通过任务延续统一捕获，并把 panic 转换成失败任务，
// 使认证、质询和拒绝链路都能保持 fail-closed，而不是把 panic 抛回请求 worker。
func invokeBearerEvent(callback func() threading.Task) threading.Task {
	return threading.ContinueWithTask(threading.CompletedTask(), func(error) threading.Task {
		return completedIfNil(callback())
	})
}

func completedIfNil(task threading.Task) threading.Task {
	if task == nil {
		return threading.CompletedTask()
	}
	return task
}
