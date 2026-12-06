// Copyright (c) 2025 18lii. All rights reserved. Use of this
// source code is governed by Apache-style license that can
// be found in the LICENSE file.

package internal

import (
	"errors"
	"github.com/go-netcore/core/threading"
)

import (
	"github.com/go-netcore/abs/security/authorization"
	"github.com/go-netcore/core/guid"
)

type AuthenticatedRequirement struct {
	_id string
}

func (t *AuthenticatedRequirement) Ctor() {
	t._id = guid.NewGuid().ToMicrosoftString()
}

func (t *AuthenticatedRequirement) HandleAsync(context authorization.IAuthorizationHandleContext) threading.Task {
	if context != nil && context.User() != nil && context.User().Identity() != nil && context.User().Identity().IsAuthenticated() {
		context.Succeed()
	} else {
		context.Fail(errors.New("failed to verify identity or not authenticated"))
	}
	return threading.CompletedTask()
}
