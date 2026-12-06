// Copyright (c) 2025 18lii. All rights reserved. Use of this
// source code is governed by Apache-style license that can
// be found in the LICENSE file.

package jwt

import "github.com/go-netcore/security/authentication"

type IAuthenticationBuilder interface {
	authentication.IAuthenticationBuilder
	AddJwtBearer(configure func(options *BearerOptions))
}
