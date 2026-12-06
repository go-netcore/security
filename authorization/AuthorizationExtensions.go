// Copyright (c) 2025 18lii. All rights reserved. Use of this
// source code is governed by Apache-style license that can
// be found in the LICENSE file.

package authorization

import (
	"github.com/go-netcore/abs/routing"
	_ "unsafe"
)
import (
	"github.com/go-netcore/abs/http"
	"github.com/go-netcore/abs/security/authorization"
	"github.com/go-netcore/ginject"
	"github.com/go-netcore/options"
	"github.com/go-netcore/security/authorization/internal"
)

//go:linkname addAuthorization
func addAuthorization(configure func(options *Options), services ginject.IServiceCollection) {
	options.Configure(configure, services)
	ginject.AddTransient[authorization.IAuthorizationPolicyProvider, *authorizationPolicyProvider](services)
	ginject.AddTransient[authorization.IAuthorizationService[routing.IHttpContext], *internal.AuthorizationService](services)
}

//go:linkname useAuthorization
func useAuthorization(app http.IApplicationBuilder) {
	app.UseMiddleware(&internal.AuthorizationMiddleware{})
}
