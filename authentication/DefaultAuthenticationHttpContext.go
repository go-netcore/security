// Copyright (c) 2025 18lii. All rights reserved. Use of this
// source code is governed by Apache-style license that can
// be found in the LICENSE file.

package authentication

import (
	"github.com/go-netcore/abs/http/features"
	"github.com/go-netcore/abs/security"
	"github.com/go-netcore/abs/security/authentication"
	"github.com/go-netcore/core/threading"
	"github.com/go-netcore/ginject"
	"github.com/go-netcore/http"
	"github.com/go-netcore/routing"
)

type DefaultAuthenticationHttpContext struct {
	http.DefaultHttpContext
	routing.DefaultEndpointHttpContext
}

func (t *DefaultAuthenticationHttpContext) Ctor() {}

func (t *DefaultAuthenticationHttpContext) Ctor_(feature features.IFeatureCollection) {
	t.DefaultHttpContext.Ctor_(feature)
	t.DefaultEndpointHttpContext.Ctor__(t.DefaultHttpContext)
}
func (t *DefaultAuthenticationHttpContext) Ctor__(context http.DefaultHttpContext) {
	t.DefaultHttpContext = context
	t.DefaultEndpointHttpContext.Ctor__(context)
}
func (t *DefaultAuthenticationHttpContext) AuthenticateAsync(scheme string) threading.TaskAny[authentication.IAuthenticateResult] {
	return ginject.GetRequiredService[authentication.IAuthenticationService](t.RequestServices().Get()).AuthenticateAsync(t, scheme)
}

func (t *DefaultAuthenticationHttpContext) SignInAsync(scheme string, principal *security.ClaimsPrincipal) threading.Task {
	return ginject.GetRequiredService[authentication.IAuthenticationService](t.RequestServices().Get()).SignInAsync(t, scheme, principal)
}

func (t *DefaultAuthenticationHttpContext) SignOutAsync(scheme string) threading.Task {
	return ginject.GetRequiredService[authentication.IAuthenticationService](t.RequestServices().Get()).SignOutAsync(t, scheme)
}

func (t *DefaultAuthenticationHttpContext) ChallengeAsync(scheme string) threading.Task {
	return ginject.GetRequiredService[authentication.IAuthenticationService](t.RequestServices().Get()).ChallengeAsync(t, scheme)
}
