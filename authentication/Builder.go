// Copyright (c) 2025 18lii. All rights reserved. Use of this
// source code is governed by Apache-style license that can
// be found in the LICENSE file.

package authentication

import (
	"github.com/go-netcore/abs/security/authentication"
	"github.com/go-netcore/ginject"
	"strings"
)
import (
	"github.com/go-netcore/options"
)

type Builder struct {
	_services ginject.IServiceCollection
}

func (t *Builder) Ctor() {}
func (t *Builder) CtorServices(services ginject.IServiceCollection) {
	t._services = services
}

func (t *Builder) AddScheme(authName string, configure func(options *authentication.SchemeOptions)) IAuthenticationBuilder {
	if strings.TrimSpace(authName) == "" {
		panic("the parameter 'authName' cannot be empty")
	}
	if configure == nil {
		panic("the configuration delegation of scheme options cannot be nil")
	}

	options.ConfigureNamed(authName, configure, t._services)
	return t
}

