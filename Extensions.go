// Copyright (c) 2025 18lii. All rights reserved. Use of this
// source code is governed by Apache-style license that can
// be found in the LICENSE file.

package security

import _ "unsafe"

import (
	"github.com/go-netcore/abs/http"
	"github.com/go-netcore/abs/security"
	"github.com/go-netcore/ginject"
	"github.com/go-netcore/security/authentication"
	"github.com/go-netcore/security/authorization"
	"github.com/go-netcore/security/jwt"
)

type Claim = security.Claim

type ClaimsIdentity = security.ClaimsIdentity

type ClaimsPrincipal = security.ClaimsPrincipal

type IIdentity = security.IIdentity

type IPrincipal = security.IPrincipal

type IAuthenticationBuilder = jwt.IAuthenticationBuilder

//go:linkname AddAuthentication github.com/go-netcore/security/jwt.addJwtAuthentication
func AddAuthentication(func(options *authentication.Options), ginject.IServiceCollection) IAuthenticationBuilder

//go:linkname UseAuthentication github.com/go-netcore/security/authentication.useAuthentication
func UseAuthentication(http.IApplicationBuilder)

//go:linkname AddAuthorization github.com/go-netcore/security/authorization.addAuthorization
func AddAuthorization(func(options *authorization.Options), ginject.IServiceCollection)

//go:linkname UseAuthorization github.com/go-netcore/security/authorization.useAuthorization
func UseAuthorization(http.IApplicationBuilder)
