package internal

import "github.com/go-netcore/abs/security"

type AuthenticationTicket struct {
	_authenticationScheme string
	_principal            *security.ClaimsPrincipal
}

func (t *AuthenticationTicket) Ctor() {}

func (t *AuthenticationTicket) Ctor_(principal *security.ClaimsPrincipal, authenticationScheme string) {
	t._authenticationScheme = authenticationScheme
	t._principal = principal
}

func (t *AuthenticationTicket) AuthenticationScheme() string {
	return t._authenticationScheme
}

func (t *AuthenticationTicket) Principal() *security.ClaimsPrincipal {
	return t._principal
}
