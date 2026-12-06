// Copyright (c) 2025 18lii. All rights reserved. Use of this
// source code is governed by Apache-style license that can
// be found in the LICENSE file.

package authentication

import (
	"strings"

	"github.com/go-netcore/abs/security/authentication"
	"github.com/go-netcore/core"
)

type SchemeBuilder struct {
	_name        string
	_displayName string
	_handler     authentication.IAuthenticationHandler
}

func (t *SchemeBuilder) Ctor() {}

func (t *SchemeBuilder) CtorName(name string) {
	t._name = name
}

func (t *SchemeBuilder) DisplayName() core.Property[string] {
	return core.PropertyFactory(func() string {
		return t._displayName
	}, func(name string) {
		t._displayName = name
	})
}

func (t *SchemeBuilder) Handler() core.Property[authentication.IAuthenticationHandler] {
	return core.PropertyFactory(func() authentication.IAuthenticationHandler {
		return t._handler
	}, func(handler authentication.IAuthenticationHandler) {
		t._handler = handler
	})
}

func (t *SchemeBuilder) Build() *authentication.Scheme {
	if strings.TrimSpace(t._name) == "" {
		panic("authentication scheme name cannot be empty")
	}
	if t._handler == nil {
		panic("authentication handler cannot be nil")
	}
	r := core.New[*Scheme](t._name, t._displayName, core.GetType(t._handler))
	return r
}
