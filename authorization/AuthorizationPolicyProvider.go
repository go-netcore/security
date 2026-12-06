// Copyright (c) 2025 18lii. All rights reserved. Use of this
// source code is governed by Apache-style license that can
// be found in the LICENSE file.

package authorization

import (
	"github.com/go-netcore/abs/security/authorization"
	"github.com/go-netcore/options"
)

type authorizationPolicyProvider struct {
	_options *Options
}

func (t *authorizationPolicyProvider) Ctor() {}

func (t *authorizationPolicyProvider) Ctor_(options options.IOptions[*Options]) {
	if options != nil {
		t._options = options.Value()
	}
}

func (t *authorizationPolicyProvider) GetPolicy(typ uint, policy string) authorization.IAuthorizationPolicy {
	if t == nil || t._options == nil {
		return nil
	}
	p := t._options.DefaultPolicy()
	switch typ {
	case 0:
		p = t._options.AnonymousPolicy()
		break
	case 1:
		p = t._options.DefaultPolicy()
		break
	case 2:
		p = t._options.Policy(policy)
		break
	case 3:
		p = t._options.Policy(policy)
		break
	}
	return p
}
