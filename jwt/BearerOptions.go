// Copyright (c) 2025 18lii. All rights reserved. Use of this
// source code is governed by Apache-style license that can
// be found in the LICENSE file.

package jwt

import "github.com/go-netcore/abs/security/authentication"

type BearerOptions struct {
	authentication.SchemeOptions
	DefaultName               string
	TokenValidationParameters *TokenValidationParameters
}

func (t *BearerOptions) Ctor() {}
