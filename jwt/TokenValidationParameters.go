// Copyright (c) 2025 18lii. All rights reserved. Use of this
// source code is governed by Apache-style license that can
// be found in the LICENSE file.

package jwt

import "time"

type TokenValidationParameters struct {
	ValidateIssuer           string
	ValidIssuer              bool
	ValidateAudience         string
	ValidAudience            bool
	ValidateIssuerSigningKey bool
	IssuerSigningKey         string
	ValidateLifetime         bool
	ClockSkew                time.Duration
}
