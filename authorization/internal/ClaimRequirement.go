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

type ClaimRequirement struct {
	_id     string
	_name   string
	_values collection.List[generic.StringValue]
}

func (t *ClaimRequirement) Ctor() {
	t._id = guid.NewGuid().ToMicrosoftString()
}

func (t *ClaimRequirement) Ctor_(name string, values []generic.StringValue) {
	t._id = guid.NewGuid().ToMicrosoftString()
	t._name = name
	t._values = *collection.ToList(collection.AsEnumerable(values...))
}

func (t *ClaimRequirement) HandleAsync(context authorization.IAuthorizationHandleContext) threading.Task {
	if context == nil {
		return threading.CompletedTask()
	}
	if context.User() == nil || context.User().Identity() == nil {
		context.Fail(errors.New("authenticated user is required for claim authorization"))
		return threading.CompletedTask()
	}
	result := collection.ToList(context.User().Claims()).Any(func(claim *security.Claim) bool {
		if claim == nil {
			return false
		}
		if t._values.Count() > 0 {
			return claim.Type() == t._name && t._values.Any(func(value generic.StringValue) bool {
				return claim.Value() == string(value)
			})
		} else {
			return claim.Type() == t._name
		}
	})
	if result {
		context.Succeed()
	} else {
		context.Fail(errors.New(fmt.Sprintf("no necessary claim [%s] found or claim value illegal", t._name)))
	}
	return threading.CompletedTask()
}
