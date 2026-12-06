package internal

import (
	"github.com/go-netcore/abs/security/authentication"
	"github.com/go-netcore/core"
)

var NoResult = core.New[*AuthenticateResult](true)

type AuthenticationResultFeature struct {
	_result  authentication.IAuthenticateResult
}

func (t *AuthenticationResultFeature) Ctor() {}

func (t *AuthenticationResultFeature) Ctor_(result authentication.IAuthenticateResult) {
	t._result = result
}

func (t *AuthenticationResultFeature) AuthenticationResult() core.Property[authentication.IAuthenticateResult] {
	return core.PropertyFactory(func() authentication.IAuthenticateResult {
		return t._result
	}, func(r authentication.IAuthenticateResult) {
		t._result = r
	})
}
