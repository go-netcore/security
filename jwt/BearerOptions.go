// Copyright (c) 2025 18lii. All rights reserved. Use of this
// source code is governed by Apache-style license that can
// be found in the LICENSE file.

package jwt

import (
	"time"

	"github.com/go-netcore/abs/security/authentication"
)

type BearerOptions struct {
	authentication.SchemeOptions
	DefaultName               string
	TokenValidationParameters *TokenValidationParameters
	ChallengeRealm            string
	IncludeErrorDetails       bool
	// MapInboundClaims maps common JWT and OIDC claim names to canonical security claim types.
	MapInboundClaims bool
	// PreserveRawClaims keeps the original JWT claims alongside mapped claims. It only applies when mapping is enabled.
	PreserveRawClaims bool
}

func (t *BearerOptions) Ctor() {
	t.DefaultName = BearerDefault
	t.ChallengeRealm = "go-netcore"
	t.IncludeErrorDetails = true
	t.MapInboundClaims = true
	t.PreserveRawClaims = true
	t.TokenValidationParameters = &TokenValidationParameters{
		ValidateIssuerSigningKey: true,
		ValidateLifetime:         true,
		ClockSkew:                5 * time.Minute,
	}
}
