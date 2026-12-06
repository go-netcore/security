// Copyright (c) 2025 18lii. All rights reserved. Use of this
// source code is governed by Apache-style license that can
// be found in the LICENSE file.

package jwt

import (
	"errors"
	"github.com/go-netcore/abs/http"
)

import (
	"github.com/go-netcore/abs/security"
	"github.com/go-netcore/core/collection"
	"github.com/go-netcore/core/threading"
	"github.com/go-netcore/options"
	"github.com/go-netcore/security/authentication"
)

// BearerHandler is an implementation of JWT authentication.
type BearerHandler struct {
	authentication.Handler[*BearerOptions]
	_tokenHandler *SecurityTokenHandler
}

func (t *BearerHandler) Ctor() {}

func (t *BearerHandler) CtorDefault(options options.IOptionsMonitor[*BearerOptions], tokenHandler *SecurityTokenHandler) {
	t.CtorOptions(options)
	t._tokenHandler = tokenHandler
}
func (t *BearerHandler) CtorScheme(options options.IOptionsMonitor[*authentication.SchemeOptions]) {
	o1 := options.Get("test1")
	if o1 == nil {
		o1.Events().Get()
	}
	o2 := options.Get("test2")
	if o2 == nil {
		o2.Events().Get()
	}
}

// AuthenticateAsync verify the identity information of
// the current HTTP request.
func (t *BearerHandler) AuthenticateAsync(ctx http.IHttpContext) threading.TaskAny[authentication.IAuthenticateResult] {
	if header := ctx.Request().Headers().Authorization().Get(); len(header) > 0 {
		t._tokenHandler._options = t.Options
		token, err := t._tokenHandler.Validate(header[0])
		if err == nil {
			identity := &security.ClaimsIdentity{}
			identity.Ctor4(collection.AsEnumerable(token._claims...), "JWT")
			principal := &security.ClaimsPrincipal{}
			principal.Ctor1(identity)
			result := &authentication.AuthenticateResult{}
			result.Ctor4Ticket(principal, t.Scheme.Name())
			return threading.FromResult[authentication.IAuthenticateResult](result)
		} else {
			r := &authentication.AuthenticateResult{}
			r.Ctor4Error(err)
			return threading.FromResult[authentication.IAuthenticateResult](r)
		}
	}
	e := errors.New("no valid value found in headers for authentication")
	r := &authentication.AuthenticateResult{}
	r.Ctor4Error(e)
	return threading.FromResult[authentication.IAuthenticateResult](r)
}
