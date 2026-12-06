// Copyright (c) 2025 18lii. All rights reserved. Use of this
// source code is governed by Apache-style license that can
// be found in the LICENSE file.

package authentication

import _ "unsafe"
import (
	"github.com/go-netcore/abs/http"
	"github.com/go-netcore/abs/security/authentication"
	"github.com/go-netcore/core"
	"github.com/go-netcore/ginject"
	"github.com/go-netcore/options"
	"github.com/go-netcore/security/authentication/internal"
)

type IAuthenticateResult = authentication.IAuthenticateResult

type IAuthenticationSchemeOptions = authentication.IAuthenticationSchemeOptions

type SchemeOptions = authentication.SchemeOptions

//go:linkname addAuthenticationCore
func addAuthenticationCore(configure func(options *Options), services ginject.IServiceCollection) IAuthenticationBuilder {
	if configure == nil {
		panic("the configuration delegation of authentication options cannot be nil")
	}
	if services == nil {
		panic("the service collection cannot be nil")
	}
	ginject.AddTransient[authentication.ISchemeProvider, *SchemeProvider](services)
	ginject.AddTransient[authentication.IAuthenticationHandlerProvider, *internal.AuthenticationHandlerProvider](services)
	ginject.AddSingleton[authentication.IAuthenticationService, *authenticationService](services)
	services.Replace(core.TypeOf[http.IHttpContextFactory](), core.TypeOf[*DefaultHttpContextFactory](), 0)
	options.Configure(func(o *Options) {
		configure(o)
	}, services)
	return &Builder{services}
}

//go:linkname useAuthentication
func useAuthentication(app http.IApplicationBuilder) {
	if app == nil {
		panic("the application builder cannot be nil")
	}
	app.UseMiddleware(&internal.AuthenticationMiddleware{})
}
