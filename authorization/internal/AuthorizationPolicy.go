// Copyright (c) 2025 18lii. All rights reserved. Use of this
// source code is governed by Apache-style license that can
// be found in the LICENSE file.

package internal

import "github.com/go-netcore/abs/security/authorization"

type AuthorizationPolicy struct {
	_handler authorization.AuthorizeHandler
}

func (t *AuthorizationPolicy) Ctor() {}

func (t *AuthorizationPolicy) Ctor_(handler authorization.AuthorizeHandler) {
	t._handler = handler
}

func (t *AuthorizationPolicy) Handler() authorization.AuthorizeHandler {
	return t._handler
}
