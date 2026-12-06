// Copyright (c) 2025 18lii. All rights reserved. Use of this
// source code is governed by Apache-style license that can
// be found in the LICENSE file.

package jwt

import (
	"github.com/go-netcore/abs/http"
	"github.com/go-netcore/security/authentication"
)

type MessageReceivedContext struct {
	authentication.ResultContext[*BearerOptions]
	Token string
}

func (t *MessageReceivedContext) Ctor() {}

func (t *MessageReceivedContext) Ctor_(context http.IHttpContext, scheme *authentication.Scheme, options *BearerOptions) {
	t.ResultContext.Ctor_(context, scheme, options)
}
