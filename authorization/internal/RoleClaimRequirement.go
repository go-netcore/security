// Copyright (c) 2025 18lii. All rights reserved. Use of this
// source code is governed by Apache-style license that can
// be found in the LICENSE file.

package internal

import (
	"errors"
	"fmt"
)

import (
	"github.com/go-netcore/abs/security"
	"github.com/go-netcore/abs/security/authorization"
	"github.com/go-netcore/core/collection"
	"github.com/go-netcore/core/collection/generic"
	"github.com/go-netcore/core/guid"
	"github.com/go-netcore/core/threading"
)

type RoleClaimRequirement struct {
	_id    string
	_roles collection.List[generic.StringValue]
}

func (t *RoleClaimRequirement) Ctor() {
	t._id = guid.NewGuid().ToMicrosoftString()
}

func (t *RoleClaimRequirement) Ctor_(values []generic.StringValue) {
	t._id = guid.NewGuid().ToMicrosoftString()
	t._roles = *collection.ToList(collection.AsEnumerable(values...))
}

func (t *RoleClaimRequirement) HandleAsync(context authorization.IAuthorizationHandleContext) threading.Task {
	result := collection.ToList(context.User().Claims()).Any(func(claim *security.Claim) bool {
		return t._roles.Any(func(value generic.StringValue) bool {
			return claim.Type() == string(value)
		})
	})
	if result {
		context.Succeed()
	} else {
		context.Fail(errors.New(fmt.Sprintf("necessary role claims not found or value illegal")))
	}
	return threading.CompletedTask()
}
