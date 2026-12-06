// Copyright (c) 2025 18lii. All rights reserved. Use of this
// source code is governed by Apache-style license that can
// be found in the LICENSE file.

package jwt

import (
	"encoding/base64"
	"encoding/json"
	"time"
)
import "github.com/go-netcore/abs/security"

type Algorithms string

const (
	HmacSha256  Algorithms = "HS256"
	EcdsaSha256 Algorithms = "ES256"
)

type SecurityToken struct {
	_issuer             string
	_audience           string
	_claims             []*security.Claim
	_expires            time.Duration
	_signingCredentials *SigningCredentials
	_header             string
	_payload            string
}

func (t *SecurityToken) Ctor() {
	t._claims = make([]*security.Claim, 0)
}

func (t *SecurityToken) Ctor_(issuer string, audience string, claims []*security.Claim, expires time.Duration, signingCredentials *SigningCredentials) {
	t._issuer = issuer
	t._audience = audience
	t._claims = claims
	t._expires = expires
	t._signingCredentials = signingCredentials
}
func (t *SecurityToken) Ctor__(params TokenValidationParameters, claims []*security.Claim, algorithms Algorithms) {
	t._issuer = params.ValidateIssuer
	t._audience = params.ValidateAudience
	t._claims = claims
	t._expires = params.ClockSkew
	t._signingCredentials = &SigningCredentials{params.IssuerSigningKey, algorithms}
}

func (t *SecurityToken) Payload() map[string]any {
	var r any
	if err := json.Unmarshal([]byte(t._payload), r); err == nil {
		return r.(map[string]any)
	} else {
		return nil
	}
}

func (t *SecurityToken) Claims() []*security.Claim {
	return t._claims
}

func (t *SecurityToken) claims() {
	var claims map[string]string
	if err := json.Unmarshal([]byte(t._header), claims); err == nil {
		for k, v := range claims {
			claim := &security.Claim{}
			claim.Ctor1(k, v)
			t._claims = append(t._claims, claim)
		}
	}
}

func (t *SecurityToken) Signature(data string) string {
	if s, err := t._signingCredentials.signature(data); err == nil {
		return s
	}
	panic("JWT signature failed")
}

func (t *SecurityToken) encodeBase64(data string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(data))
}
