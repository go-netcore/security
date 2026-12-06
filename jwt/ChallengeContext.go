// Copyright (c) 2025 18lii. All rights reserved. Use of this
// source code is governed by Apache-style license that can
// be found in the LICENSE file.

package jwt

import (
	"github.com/go-netcore/abs/http"
	"github.com/go-netcore/security/authentication"
)

type ChallengeContext struct {
	authentication.ResultContext[authentication.IAuthenticationSchemeOptions]
	Error error
}

func (t *ChallengeContext) Ctor() {}

func (t *ChallengeContext) Ctor_(context http.IHttpContext, scheme *authentication.Scheme, options *BearerOptions) {
	t.ResultContext.Ctor_(context, scheme, options)
}
