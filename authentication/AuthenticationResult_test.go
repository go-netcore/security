package authentication

import (
	"errors"
	"testing"

	"github.com/go-netcore/core"

	"github.com/go-netcore/abs/security"
)

func TestAuthenticateResultStates(t *testing.T) {
	user := testPrincipal()
	success := core.New[*AuthenticateResult](user, "Bearer")
	if !success.Succeeded() || success.Ticket().Get() == nil || success.Principal().Get() != user {
		t.Fatal("ticket result was not successful")
	}
	success.None().Set(true)
	if !success.None().Get() {
		t.Fatal("None property was not set")
	}

	failure := core.New[*AuthenticateResult](errors.New("failed"))
	if failure.Succeeded() || failure.Failure().Get() == nil {
		t.Fatal("error result was not failed")
	}
	if failure.None().Get() {
		t.Fatal("error result is marked as none")
	}

	incomplete := core.New[*AuthenticateResult]((*security.ClaimsPrincipal)(nil), "Bearer")
	if incomplete.Succeeded() {
		t.Fatal("ticket without a principal was successful")
	}
}

func TestAuthenticateResultProperties(t *testing.T) {
	result := &AuthenticateResult{}
	user := &security.ClaimsPrincipal{}
	result.Principal().Set(user)
	if result.Principal().Get() != user {
		t.Fatal("Principal property did not round-trip")
	}
	err := errors.New("failure")
	result.Failure().Set(err)
	if result.Failure().Get() != err {
		t.Fatal("Failure property did not round-trip")
	}
}
