// Copyright (c) 2025 18lii. All rights reserved. Use of this
// source code is governed by Apache-style license that can
// be found in the LICENSE file.

package authentication

import (
	"github.com/go-netcore/abs/security/authentication"
	"github.com/go-netcore/core/collection"
	"github.com/go-netcore/core/threading"
	"github.com/go-netcore/options"
)

type Scheme = authentication.Scheme

type SchemeProvider struct {
	_options    *Options
	_schemes    map[string]*authentication.Scheme
	_handlers   collection.IList[*Scheme]
	_nullScheme func(scheme *authentication.Scheme) threading.TaskAny[*authentication.Scheme]
}

func (t *SchemeProvider) Ctor() {
	t._nullScheme = threading.FromResult[*authentication.Scheme]
	t._schemes = make(map[string]*authentication.Scheme)
	t._handlers = &collection.List[*Scheme]{}
}

func (t *SchemeProvider) Ctor_(options options.IOptions[*Options]) {
	t._options = options.Value()
	for _, scheme := range t._options._schemes {
		s := scheme.Build()
		t.AddScheme(s)
		t._handlers.Add(s)
	}
}

func (t *SchemeProvider) GetAllSchemesAsync() threading.TaskAny[collection.IList[*Scheme]] {
	return threading.FromResult(t._handlers)
}
func (t *SchemeProvider) GetSchemeAsync(name string) threading.TaskAny[*authentication.Scheme] {
	return threading.FromResult(t._schemes[name])
}

func (t *SchemeProvider) GetDefaultSchemeAsync() threading.TaskAny[*authentication.Scheme] {
	if t._options.DefaultScheme != "" {
		return t.GetSchemeAsync(t._options.DefaultScheme)
	}
	return t._nullScheme(nil)
}

func (t *SchemeProvider) GetDefaultAuthenticateSchemeAsync() threading.TaskAny[*authentication.Scheme] {
	if t._options.DefaultAuthenticateScheme != "" {
		return t.GetSchemeAsync(t._options.DefaultAuthenticateScheme)
	}
	return t._nullScheme(nil)
}
func (t *SchemeProvider) GetDefaultChallengeSchemeAsync() threading.TaskAny[*authentication.Scheme] {
	if t._options.DefaultChallengeScheme != "" {
		return t.GetSchemeAsync(t._options.DefaultChallengeScheme)
	}
	return t._nullScheme(nil)
}
func (t *SchemeProvider) GetDefaultForbidSchemeAsync() threading.TaskAny[*authentication.Scheme] {
	if t._options.DefaultForbidScheme != "" {
		return t.GetSchemeAsync(t._options.DefaultForbidScheme)
	}
	return t._nullScheme(nil)
}
func (t *SchemeProvider) GetDefaultSignInSchemeAsync() threading.TaskAny[*authentication.Scheme] {
	if t._options.DefaultSignInScheme != "" {
		return t.GetSchemeAsync(t._options.DefaultSignInScheme)
	}
	return t._nullScheme(nil)
}
func (t *SchemeProvider) GetDefaultSignOutSchemeAsync() threading.TaskAny[*authentication.Scheme] {
	if t._options.DefaultSignOutScheme != "" {
		return t.GetSchemeAsync(t._options.DefaultSignOutScheme)
	}
	return t._nullScheme(nil)
}
func (t *SchemeProvider) AddScheme(scheme *authentication.Scheme) {
	if _, ok := t._schemes[scheme.Name()]; ok {
		panic("Scheme" + scheme.Name() + " already exists")
	}
	t._schemes[scheme.Name()] = scheme
}
func (t *SchemeProvider) RemoveScheme(name string) {
	if _, ok := t._schemes[name]; ok {
		delete(t._schemes, name)
	}

}
func (t *SchemeProvider) GetRequestHandlerSchemesAsync() threading.TaskAny[[]*authentication.Scheme] {
	return threading.FromResult(t._handlers.ToArray())
}
