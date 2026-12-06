// Copyright (c) 2025 18lii. All rights reserved. Use of this
// source code is governed by Apache-style license that can
// be found in the LICENSE file.

package internal

import (
	"github.com/go-netcore/core"
)

type AuthenticationFeature struct {
	Path string
	Base string
}

func (t *AuthenticationFeature) Ctor() {}
func (t *AuthenticationFeature) Ctor_(path string, pathBase string) {
	t.Path = path
	t.Base = pathBase
}

func (t *AuthenticationFeature) OriginalPathBase() core.Property[string] {
	return core.PropertyFactory(func() string {
		return t.Base
	}, func(r string) {
		t.Base = r
	})
}

func (t *AuthenticationFeature) OriginalPath() core.Property[string] {
	return core.PropertyFactory(func() string {
		return t.Path
	}, func(r string) {
		t.Path = r
	})
}
