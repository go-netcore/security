// Copyright (c) 2025 18lii. All rights reserved. Use of this
// source code is governed by Apache-style license that can
// be found in the LICENSE file.

package authentication

import (
	"github.com/go-netcore/core"
	"strings"
)

type Options struct {
	DefaultScheme             string
	DefaultAuthenticateScheme string
	DefaultSignInScheme       string
	DefaultSignOutScheme      string
	DefaultChallengeScheme    string
	DefaultForbidScheme       string
	_schemes                  []*SchemeBuilder
	_schemesMap               map[string]*SchemeBuilder
}

func (t *Options) Ctor() {
	t._schemes = make([]*SchemeBuilder, 0)
	t._schemesMap = make(map[string]*SchemeBuilder)
}

func (t *Options) Schemes() []*SchemeBuilder {
	return t._schemes
}

func (t *Options) SchemesMap() map[string]*SchemeBuilder {
	return t._schemesMap
}

func (t *Options) AddScheme(name string, configure func(builder *SchemeBuilder)) {
	if strings.TrimSpace(name) == "" {
		panic("authentication scheme name cannot be null or empty")
	}
	if _, ok := t._schemesMap[name]; ok {
		panic("Scheme '" + name + "' already exists")
	}
	builder := core.New[*SchemeBuilder](name)
	configure(builder)
	t._schemes = append(t._schemes, builder)
	t._schemesMap[name] = builder
}
