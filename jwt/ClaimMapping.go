// Copyright (c) 2025 18lii. All rights reserved. Use of this
// source code is governed by Apache-style license that can
// be found in the LICENSE file.

package jwt

import (
	"github.com/go-netcore/abs/security"
	"github.com/go-netcore/abs/security/claimTypes"
	"github.com/go-netcore/security/jwt/jwtClaimNames"
)

var inboundClaimTypeMap = map[string]string{
	jwtClaimNames.Sub:               claimTypes.Subject,
	jwtClaimNames.NameId:            claimTypes.Subject,
	jwtClaimNames.Name:              claimTypes.Name,
	jwtClaimNames.UniqueName:        claimTypes.PreferredUserName,
	jwtClaimNames.PreferredUserName: claimTypes.PreferredUserName,
	jwtClaimNames.Email:             claimTypes.Email,
	jwtClaimNames.GivenName:         claimTypes.GivenName,
	jwtClaimNames.FamilyName:        claimTypes.FamilyName,
	jwtClaimNames.Role:              claimTypes.Role,
	jwtClaimNames.Roles:             claimTypes.Role,
}

func mapInboundClaims(claims []*security.Claim, options *BearerOptions) []*security.Claim {
	if len(claims) == 0 || options == nil || !options.MapInboundClaims {
		return claims
	}
	result := make([]*security.Claim, 0, len(claims)*2)
	for _, claim := range claims {
		if claim == nil {
			continue
		}
		mappedType, ok := inboundClaimTypeMap[claim.Type()]
		if !ok || mappedType == claim.Type() {
			result = append(result, claim)
			continue
		}
		if options.PreserveRawClaims {
			result = append(result, claim)
		}
		mapped := &security.Claim{}
		mapped.Ctor5(mappedType, claim.Value(), claim.Issuer(), claim.ValueType(), claim.OriginalIssuer(), claim.Subject())
		result = append(result, mapped)
	}
	return result
}
