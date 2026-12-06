// Copyright (c) 2025 18lii. All rights reserved. Use of this
// source code is governed by Apache-style license that can
// be found in the LICENSE file.

package jwt

type defaultClaimNames struct {
	Actort     string `jwt:"actort"`
	Acr        string `jwt:"acr"`
	Amr        string `jwt:"amr"`
	Aud        string `jwt:"aud"`
	AuthTime   string `jwt:"auth_time"`
	Azp        string `jwt:"azp"`
	Birthdate  string `jwt:"birthdate"`
	CHash      string `jwt:"c_hash"`
	AtHash     string `jwt:"at_hash"`
	Email      string `jwt:"email"`
	Exp        string `jwt:"exp"`
	Gender     string `jwt:"gender"`
	FamilyName string `jwt:"family_name"`
	GivenName  string `jwt:"given_name"`
	Iat        string `jwt:"iat"`
	Iss        string `jwt:"iss"`
	Jti        string `jwt:"jti"`
	Name       string `jwt:"name"`
	NameId     string `jwt:"nameid"`
	Nonce      string `jwt:"nonce"`
	Nbf        string `jwt:"nbf"`
	Prn        string `jwt:"prn"`
	Sid        string `jwt:"sid"`
	Sub        string `jwt:"sub"`
	Typ        string `jwt:"typ"`
	UniqueName string `jwt:"unique_name"`
	Website    string `jwt:"website"`
}
