// Copyright (c) 2025 18lii. All rights reserved. Use of this
// source code is governed by Apache-style license that can
// be found in the LICENSE file.

package jwt

import (
	"github.com/go-netcore/ginject"
	"github.com/go-netcore/logging"
	"github.com/go-netcore/options"
	"github.com/go-netcore/security/authentication"
)

const (
	BearerDefault string = "Bearer"
)

type Builder struct {
	authentication.IAuthenticationBuilder
	_services  ginject.IServiceCollection
}

func (t *Builder) Ctor() {}

func (t *Builder) CtorConfigure(services ginject.IServiceCollection) {
	t._services = services
}

func (t *Builder) AddJwtBearer(configure func(options *BearerOptions)) {
	if configure == nil {
		panic("the configuration delegation of JWT options cannot be nil")
	}
	ginject.AddTransient[*SecurityTokenHandler, *SecurityTokenHandler](t._services)
	ginject.AddSingleton[logging.ILogger[BearerHandler], *logging.GenericLogger[BearerHandler]](t._services)
	ginject.AddScope[*BearerHandler, *BearerHandler](t._services)
	//options.Configure(func(o *authentication.Options) {
	//	o.AddScheme(BearerDefault, func(builder *authentication.SchemeBuilder) {
	//		builder.DisplayName().Set(BearerDefault)
	//		builder.Handler().Set(&BearerHandler{})
	//	})
	//}, t._services)
	options.ConfigureNamed[*BearerOptions](BearerDefault, configure, t._services)
}
