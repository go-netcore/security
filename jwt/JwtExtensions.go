// Copyright (c) 2025 18lii. All rights reserved. Use of this
// source code is governed by Apache-style license that can
// be found in the LICENSE file.

package jwt

import _ "unsafe"
import (
	"github.com/go-netcore/ginject"
	"github.com/go-netcore/security/authentication"
)

//go:linkname addAuthentication github.com/go-netcore/security/authentication.addAuthenticationCore
func addAuthentication(func(options *authentication.Options), ginject.IServiceCollection) authentication.IAuthenticationBuilder

//go:linkname addJwtAuthentication
func addJwtAuthentication(configure func(options *authentication.Options), services ginject.IServiceCollection) IAuthenticationBuilder {
	if configure == nil {
		panic("the configuration delegation of authentication options cannot be nil")
	}
	return &Builder{ addAuthentication(func(options *authentication.Options) {
		configure(options)
		options.AddScheme(BearerDefault, func(builder *authentication.SchemeBuilder) {
			builder.DisplayName().Set(BearerDefault)
			builder.Handler().Set(&BearerHandler{})
		})
	}, services), services }
}
