// Copyright (c) 2025 18lii. All rights reserved. Use of this
// source code is governed by Apache-style license that can
// be found in the LICENSE file.

package jwt

import (
	"github.com/go-netcore/abs/http"
	"github.com/go-netcore/abs/security"
	"github.com/go-netcore/security/authentication"
)

type FailedContext struct {
	authentication.ResultContext[*BearerOptions]
	Error     error
	Token     string
	Principal *security.ClaimsPrincipal
}

func (t *FailedContext) Ctor() {}

func (t *FailedContext) Ctor_(context http.IHttpContext, scheme *authentication.Scheme, options *BearerOptions) {
	t.ResultContext.Ctor_(context, scheme, options)
}
