// Copyright (c) 2025 18lii. All rights reserved. Use of this
// source code is governed by Apache-style license that can
// be found in the LICENSE file.

package internal

import (
	"github.com/go-netcore/abs/security/authorization"
	"github.com/go-netcore/core/guid"
	"github.com/go-netcore/core/threading"
)

type AnonymousRequirement struct {
	_id string
}

func (t *AnonymousRequirement) Ctor() {
	t._id = guid.NewGuid().ToMicrosoftString()
}

func (t *AnonymousRequirement) HandleAsync(context authorization.IAuthorizationHandleContext) threading.Task {
	context.Succeed()
	return threading.CompletedTask()
}
