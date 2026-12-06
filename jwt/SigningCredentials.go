// Copyright (c) 2025 18lii. All rights reserved. Use of this
// source code is governed by Apache-style license that can
// be found in the LICENSE file.

package jwt

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
)

type SigningCredentials struct {
	_key       string
	_algorithm Algorithms
}

func (t *SigningCredentials) Ctor() {}

func (t *SigningCredentials) Ctor_(key string, algorithm Algorithms) {
	t._key = key
	t._algorithm = algorithm
}

func (t *SigningCredentials) signature(data string) (string, error) {
	switch t._algorithm {
	case HmacSha256:
		if err := validateHmacSigningKey(t._key); err != nil {
			return "", err
		}
		hash := hmac.New(sha256.New, []byte(t._key))
		_, err := hash.Write([]byte(data))
		if err != nil {
			return "", err
		}
		return base64.RawURLEncoding.EncodeToString(hash.Sum(nil)), nil
	case EcdsaSha256:
		return "", errors.New("JWT algorithm ES256 is not implemented")
	}
	return "", errors.New("not allow algorithm")
}
