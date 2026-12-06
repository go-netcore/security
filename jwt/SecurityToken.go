// Copyright (c) 2025 18lii. All rights reserved. Use of this
// source code is governed by Apache-style license that can
// be found in the LICENSE file.

package jwt

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/go-netcore/abs/security"
)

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

// Ctor__ 保留旧构造入口，但不再把验证参数误当作签发参数。
//
// 验证参数的 ClockSkew 不是令牌寿命；该入口没有显式 expires，因此寿命保持 0，
// 启用 ValidateLifetime 时会由 GenerateWithError 拒绝，调用方应改用 Ctor_。
func (t *SecurityToken) Ctor__(params TokenValidationParameters, claims []*security.Claim, algorithms Algorithms) {
	t._issuer = ""
	if params.ValidIssuer {
		t._issuer = params.ValidateIssuer
	}
	t._audience = ""
	if params.ValidAudience {
		t._audience = params.ValidateAudience
	}
	t._claims = claims
	t._expires = 0
	t._signingCredentials = &SigningCredentials{params.IssuerSigningKey, algorithms}
}

func (t *SecurityToken) Payload() map[string]any {
	if t == nil || t._payload == "" {
		return nil
	}
	decoded, err := base64.RawURLEncoding.DecodeString(t._payload)
	if err != nil {
		return nil
	}
	var payload map[string]any
	if err := json.Unmarshal(decoded, &payload); err != nil {
		return nil
	}
	return payload
}

func (t *SecurityToken) Claims() []*security.Claim {
	if t == nil {
		return nil
	}
	return append([]*security.Claim(nil), t._claims...)
}

func (t *SecurityToken) claims() {
	if t == nil || t._payload == "" {
		return
	}
	decoded, err := base64.RawURLEncoding.DecodeString(t._payload)
	if err != nil {
		return
	}
	var claims map[string]any
	if err := json.Unmarshal(decoded, &claims); err == nil {
		for k, v := range claims {
			claim := &security.Claim{}
			claim.Ctor1(k, fmt.Sprint(v))
			t._claims = append(t._claims, claim)
		}
	}
}

func (t *SecurityToken) Signature(data string) string {
	if s, err := t.SignatureWithError(data); err == nil {
		return s
	}
	panic("JWT signature failed")
}

// SignatureWithError signs the supplied data without panicking on invalid
// credentials. Signature is retained for source compatibility.
func (t *SecurityToken) SignatureWithError(data string) (string, error) {
	if t == nil || t._signingCredentials == nil {
		return "", errors.New("JWT signing credentials are required")
	}
	return t._signingCredentials.signature(data)
}

func (t *SecurityToken) encodeBase64(data string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(data))
}
