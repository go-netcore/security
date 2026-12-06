// Copyright (c) 2025 18lii. All rights reserved. Use of this
// source code is governed by Apache-style license that can
// be found in the LICENSE file.

package internal

import (
	"errors"
	"fmt"
	"github.com/go-netcore/core/threading"
)

import (
	"github.com/go-netcore/abs/security/authorization"
	"github.com/go-netcore/core/guid"
)

type UserNameRequirement struct {
	_id   string
	_name string
}

func (t *UserNameRequirement) Ctor() {
	t._id = guid.NewGuid().ToMicrosoftString()
}

func (t *UserNameRequirement) Ctor_(name string) {
	t._id = guid.NewGuid().ToMicrosoftString()
	t._name = name
}

func (t *UserNameRequirement) HandleAsync(context authorization.IAuthorizationHandleContext) threading.Task {
	if context != nil && context.User() != nil && context.User().Identity() != nil && context.User().Identity().Name() == t._name {
		context.Succeed()
	} else {
		context.Fail(errors.New(fmt.Sprintf("the authenticated user does not match the required user name")))
	}
	return threading.CompletedTask()
}
