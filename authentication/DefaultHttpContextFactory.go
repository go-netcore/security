// Copyright (c) 2025 18lii. All rights reserved. Use of this
// source code is governed by Apache-style license that can
// be found in the LICENSE file.

package authentication

import (
	"github.com/go-netcore/abs/http"
	"github.com/go-netcore/abs/http/features"
)

type DefaultHttpContextFactory struct {}

func (t *DefaultHttpContextFactory) Ctor() {}

func (t *DefaultHttpContextFactory) Create(f features.IFeatureCollection) http.IHttpContext {
	context := &DefaultAuthenticationHttpContext{}
	context.Ctor_(f)
	return context
}

