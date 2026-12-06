// Copyright (c) 2025 18lii. All rights reserved. Use of this
// source code is governed by Apache-style license that can
// be found in the LICENSE file.

package authorization

import (
	"strings"

	"github.com/go-netcore/abs/security/authorization"
	"github.com/go-netcore/core"
	"github.com/go-netcore/security/authorization/internal"
)

type AuthorizeType uint

const (
	__allow_anonymous = "__allow_anonymous"
	__default_policy  = "__default_authorization_policy"
)

type IAuthorizationPolicyBuilder = authorization.IAuthorizationPolicyBuilder
type IAuthorizationPolicy = authorization.IAuthorizationPolicy

type Options struct {
	_policies map[string]authorization.IAuthorizationPolicy
}

func (t *Options) Ctor() {
	t._policies = make(map[string]IAuthorizationPolicy)
	t._policies[__allow_anonymous] = core.New[*internal.AuthorizationPolicy](core.New[*internal.AnonymousRequirement]().HandleAsync)
	t._policies[__default_policy] = core.New[*internal.AuthorizationPolicy](core.New[*internal.AuthenticatedRequirement]().HandleAsync)
}

func (t *Options) AddPolicy(name string, configure func(policy IAuthorizationPolicyBuilder)) {
	if strings.TrimSpace(name) == "" {
		panic("policy name cannot be null")
	}
	if configure == nil {
		panic("policy configure function cannot be null")
	}
	if _, exists := t._policies[name]; exists {
		panic("authorization policy '" + name + "' already exists")
	}
	builder := core.New[*internal.AuthorizationPolicyBuilder]()
	configure(builder)
	t._policies[name] = builder.Build()
}

func (t *Options) Policy(name string) IAuthorizationPolicy {
	return t._policies[name]
}

func (t *Options) Policies() map[string]IAuthorizationPolicy {
	result := make(map[string]IAuthorizationPolicy, len(t._policies))
	for name, policy := range t._policies {
		result[name] = policy
	}
	return result
}

func (t *Options) AnonymousPolicy() IAuthorizationPolicy {
	return t._policies[__allow_anonymous]
}

func (t *Options) DefaultPolicy() IAuthorizationPolicy {
	return t._policies[__default_policy]
}
