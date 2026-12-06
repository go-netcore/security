// Copyright (c) 2025 18lii. All rights reserved. Use of this
// source code is governed by Apache-style license that can
// be found in the LICENSE file.

package jwt

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"github.com/go-netcore/options"
	"strconv"
	"strings"
	"time"
)
import (
	"github.com/go-netcore/abs/security"
	"github.com/go-netcore/core"
	"github.com/go-netcore/core/collection"
	"github.com/go-netcore/security/jwt/jwtClaimNames"
)

type SecurityTokenHandler struct {
	_headers map[string]any
	_payload map[string]any
	_options *BearerOptions
}

func (t *SecurityTokenHandler) Ctor() {
	t._headers = make(map[string]any)
	t._payload = make(map[string]any)
}

func (t *SecurityTokenHandler) CtorOptions(options options.IOptions[*BearerOptions]) {
	t.Ctor()
	t._options = options.Value()
}

func (t *SecurityTokenHandler) Options() core.Property[BearerOptions] {
	return core.PropertyFactory(func() BearerOptions {
		return *t._options
	}, func(options BearerOptions) {
		t._options = &options
	})
}

// Generate the token string of JWT
func (t *SecurityTokenHandler) Generate(token SecurityToken, options *BearerOptions) string {
claims := &collection.List[*Claim]{}
	claims.CtorRange(collection.AsEnumerable(token._claims...))
	claims.ForEach(func(i int, claim *security.Claim) {
		t._payload[claim.Type()] = claim.Value()
	})
	t._headers["alg"] = token._signingCredentials._algorithm
	t._headers[jwtClaimNames.Typ] = "JWT"
	args := options.TokenValidationParameters
	if args.ValidIssuer {
		t._payload[jwtClaimNames.Iss] = token._issuer
	}
	if args.ValidAudience {
		t._payload[jwtClaimNames.Aud] = token._audience
	}
	if args.ValidateLifetime {
		t._payload[jwtClaimNames.Exp] = strconv.FormatInt(time.Now().Add(token._expires).Unix(), 10)
	}
	header := t.encode(t._headers)
	data := t.encode(t._payload)
	return header + "." + data + "." + token.Signature(header + "." + data)
}
// Validate the token string of JWT
func (t *SecurityTokenHandler) Validate(token string) (*SecurityToken, error) {
	if strings.HasPrefix(token, DefaultAuthenticationScheme) {
		tParts := strings.Split(token, " ")
		if len(tParts) == 2 {
			parts := strings.Split(tParts[1], ".")
			if len(parts) != 3 {
				return nil, errors.New("illegal token")
			}
			header := parts[0]
			h, _ := base64.RawURLEncoding.DecodeString(header)
			var headerMap map[string]string
			if err := json.Unmarshal(h, &headerMap); err == nil {
				paylaod := parts[1]
				var m map[string]string
				var claims = make([]*security.Claim, 0)
				p, _ := base64.RawURLEncoding.DecodeString(paylaod)
				if err := json.Unmarshal(p, &m); err == nil {
					if t._options.TokenValidationParameters.ValidateLifetime {
						if exp, err := strconv.ParseInt(m[jwtClaimNames.Exp], 10, 64); err == nil {
							if exp + int64(time.Minute * 5) < time.Now().Unix() {
								return nil, errors.New("")
							}
						}
					}
					if t._options.TokenValidationParameters.ValidIssuer {
						if iss, ok := m[jwtClaimNames.Iss]; ok {
							if iss != t._options.TokenValidationParameters.ValidateIssuer {
								return nil, errors.New("")
							}
						}
					}
					if t._options.TokenValidationParameters.ValidAudience {
						if aud, ok := m[jwtClaimNames.Aud]; ok {
							if aud != t._options.TokenValidationParameters.ValidateAudience {
								return nil, errors.New("")
							}
						}
					}
					for k, v := range m {
						if k != jwtClaimNames.Exp {
							claim := &security.Claim{}
							claim.Ctor2(k, v, t._options.TokenValidationParameters.ValidateIssuer)
							claims = append(claims, claim)
						}
					}
					securityToken := &SecurityToken{}
					securityToken.Ctor__(*t._options.TokenValidationParameters, claims, Algorithms(headerMap["alg"]))
					if securityToken.Signature(header + "." + paylaod) == parts[2] {
						return securityToken, nil
					}
				} else {
					return nil, err
				}
			}
		}
	}
	return nil, errors.New("invalid token")
}

func (t *SecurityTokenHandler) encode(obj any) string {
	j, _ := json.Marshal(obj)
	return base64.RawURLEncoding.EncodeToString(j)
}

type handler func(*TokenValidationParameters) (*SecurityToken, error)

type tokenVerifier struct {

}