// Copyright (c) 2025 18lii. All rights reserved. Use of this
// source code is governed by Apache-style license that can
// be found in the LICENSE file.

package authentication

import (
	"strings"
	"sync"

	"github.com/go-netcore/abs/security/authentication"
	"github.com/go-netcore/core/collection"
	"github.com/go-netcore/core/threading"
	"github.com/go-netcore/options"
)

type Scheme = authentication.Scheme

type SchemeProvider struct {
	_mu       sync.RWMutex
	_options  *Options
	_schemes  map[string]*authentication.Scheme
	_handlers collection.IList[*Scheme]
}

func (t *SchemeProvider) Ctor() {
	t._mu.Lock()
	defer t._mu.Unlock()
	t.initialize()
}

func (t *SchemeProvider) initialize() {
	if t._schemes == nil {
		t._schemes = make(map[string]*authentication.Scheme)
	}
	if t._handlers == nil {
		t._handlers = &collection.List[*Scheme]{}
	}
}

func (t *SchemeProvider) Ctor_(options options.IOptions[*Options]) {
	if options == nil {
		panic("authentication options cannot be nil")
	}
	t._mu.Lock()
	defer t._mu.Unlock()
	t.initialize()
	t._options = options.Value()
	if t._options == nil {
		panic("authentication options cannot be nil")
	}
	for _, schemeBuilder := range t._options._schemes {
		if schemeBuilder == nil {
			continue
		}
		scheme := schemeBuilder.Build()
		if _, exists := t._schemes[scheme.Name()]; exists {
			panic("Scheme '" + scheme.Name() + "' already exists")
		}
		t._schemes[scheme.Name()] = scheme
		t._handlers.Add(scheme)
	}
}

func (t *SchemeProvider) GetAllSchemesAsync() threading.TaskAny[collection.IList[*Scheme]] {
	t._mu.RLock()
	defer t._mu.RUnlock()
	snapshot := &collection.List[*Scheme]{}
	if t._handlers != nil {
		snapshot.CtorSlice(t._handlers.ToArray()...)
	} else {
		snapshot.CtorSlice()
	}
	return threading.FromResult[collection.IList[*Scheme]](snapshot)
}

func (t *SchemeProvider) GetSchemeAsync(name string) threading.TaskAny[*authentication.Scheme] {
	t._mu.RLock()
	defer t._mu.RUnlock()
	return threading.FromResult(t._schemes[name])
}

func (t *SchemeProvider) GetDefaultSchemeAsync() threading.TaskAny[*authentication.Scheme] {
	return t.defaultScheme("")
}

func (t *SchemeProvider) GetDefaultAuthenticateSchemeAsync() threading.TaskAny[*authentication.Scheme] {
	return t.defaultScheme(t.configuredDefault(func(options *Options) string { return options.DefaultAuthenticateScheme }))
}

func (t *SchemeProvider) GetDefaultChallengeSchemeAsync() threading.TaskAny[*authentication.Scheme] {
	return t.defaultScheme(t.configuredDefault(func(options *Options) string { return options.DefaultChallengeScheme }))
}

func (t *SchemeProvider) GetDefaultForbidSchemeAsync() threading.TaskAny[*authentication.Scheme] {
	return t.defaultScheme(t.configuredDefault(func(options *Options) string { return options.DefaultForbidScheme }))
}

func (t *SchemeProvider) GetDefaultSignInSchemeAsync() threading.TaskAny[*authentication.Scheme] {
	return t.defaultScheme(t.configuredDefault(func(options *Options) string { return options.DefaultSignInScheme }))
}

func (t *SchemeProvider) GetDefaultSignOutSchemeAsync() threading.TaskAny[*authentication.Scheme] {
	return t.defaultScheme(t.configuredDefault(func(options *Options) string { return options.DefaultSignOutScheme }))
}

func (t *SchemeProvider) defaultScheme(configured string) threading.TaskAny[*authentication.Scheme] {
	t._mu.RLock()
	defer t._mu.RUnlock()
	name := strings.TrimSpace(configured)
	if name == "" && t._options != nil {
		name = strings.TrimSpace(t._options.DefaultScheme)
	}
	if name == "" {
		return threading.FromResult[*authentication.Scheme](nil)
	}
	return threading.FromResult(t._schemes[name])
}

func (t *SchemeProvider) configuredDefault(selector func(*Options) string) string {
	t._mu.RLock()
	defer t._mu.RUnlock()
	if t._options == nil {
		return ""
	}
	return selector(t._options)
}

func (t *SchemeProvider) AddScheme(scheme *authentication.Scheme) {
	if scheme == nil {
		panic("authentication scheme cannot be nil")
	}
	if strings.TrimSpace(scheme.Name()) == "" {
		panic("authentication scheme name cannot be empty")
	}
	t._mu.Lock()
	defer t._mu.Unlock()
	t.initialize()
	if _, exists := t._schemes[scheme.Name()]; exists {
		panic("Scheme '" + scheme.Name() + "' already exists")
	}
	t._schemes[scheme.Name()] = scheme
	t._handlers.Add(scheme)
}

func (t *SchemeProvider) RemoveScheme(name string) {
	t._mu.Lock()
	defer t._mu.Unlock()
	t.initialize()
	delete(t._schemes, name)
	values := t._handlers.ToArray()
	for index, scheme := range values {
		if scheme != nil && scheme.Name() == name {
			values = append(values[:index], values[index+1:]...)
			break
		}
	}
	handlers := &collection.List[*Scheme]{}
	handlers.CtorSlice(values...)
	t._handlers = handlers
}

func (t *SchemeProvider) GetRequestHandlerSchemesAsync() threading.TaskAny[[]*authentication.Scheme] {
	t._mu.RLock()
	defer t._mu.RUnlock()
	if t._handlers == nil {
		return threading.FromResult([]*authentication.Scheme(nil))
	}
	return threading.FromResult(append([]*authentication.Scheme(nil), t._handlers.ToArray()...))
}
