package internal

import (
	"testing"

	abshttp "github.com/go-netcore/abs/http"
	"github.com/go-netcore/abs/security"
	"github.com/go-netcore/abs/security/authentication"
	"github.com/go-netcore/core"
	"github.com/go-netcore/core/collection"
	"github.com/go-netcore/core/threading"
)

func TestHttpAuthenticationFeaturePublishesPrincipal(t *testing.T) {
	principal := internalTestPrincipal()
	result := &internalTestResult{
		succeeded: true,
		principal: principal,
		ticket:    &internalTestTicket{principal: principal, scheme: "Bearer"},
	}
	feature := core.New[*HttpAuthenticationFeature](result)
	if feature.User().Get() != principal {
		t.Fatal("HttpAuthenticationFeature did not publish the authenticated principal")
	}
	if feature.AuthenticationResult().Get() != result {
		t.Fatal("HttpAuthenticationFeature did not publish the authentication result")
	}
}

func TestHttpAuthenticationFeatureIgnoresFailedResult(t *testing.T) {
	feature := core.New[*HttpAuthenticationFeature](&internalTestResult{})
	if feature.User().Get() != nil {
		t.Fatal("failed authentication published a principal")
	}
}

func TestAuthenticationHandlerProviderMissingInputs(t *testing.T) {
	provider := core.New[*AuthenticationHandlerProvider]()
	if task := provider.GetHandlerAsync(nil, "Bearer"); task == nil {
		t.Fatal("GetHandlerAsync returned nil task")
	}
	provider.CtorSchemes(&internalTestSchemeProvider{})
	result := provider.GetHandlerAsync(&internalTestContext{}, "missing")
	if result == nil || result.Result() != nil {
		t.Fatal("missing scheme did not return a nil handler task")
	}
}

type internalTestResult struct {
	succeeded bool
	principal *security.ClaimsPrincipal
	ticket    authentication.IAuthenticationTicket
}

func (t *internalTestResult) Ticket() core.Property[authentication.IAuthenticationTicket] {
	return internalTestProperty[authentication.IAuthenticationTicket](t.ticket)
}
func (t *internalTestResult) Principal() core.Property[*security.ClaimsPrincipal] {
	return internalTestProperty[*security.ClaimsPrincipal](t.principal)
}
func (t *internalTestResult) None() core.Property[bool] { return internalTestProperty[bool](false) }
func (t *internalTestResult) Succeeded() bool           { return t.succeeded }
func (t *internalTestResult) Failure() core.Property[error] {
	return internalTestProperty[error](nil)
}

type internalTestTicket struct {
	principal *security.ClaimsPrincipal
	scheme    string
}

func (t *internalTestTicket) Principal() *security.ClaimsPrincipal { return t.principal }
func (t *internalTestTicket) AuthenticationScheme() string         { return t.scheme }

type internalTestContext struct{ abshttp.IHttpContext }

type internalTestSchemeProvider struct{}

func (t *internalTestSchemeProvider) GetAllSchemesAsync() threading.TaskAny[collection.IList[*authentication.Scheme]] {
	return threading.FromResult[collection.IList[*authentication.Scheme]](&collection.List[*authentication.Scheme]{})
}
func (t *internalTestSchemeProvider) GetSchemeAsync(string) threading.TaskAny[*authentication.Scheme] {
	return threading.FromResult[*authentication.Scheme](nil)
}
func (t *internalTestSchemeProvider) GetDefaultAuthenticateSchemeAsync() threading.TaskAny[*authentication.Scheme] {
	return threading.FromResult[*authentication.Scheme](nil)
}
func (t *internalTestSchemeProvider) GetDefaultChallengeSchemeAsync() threading.TaskAny[*authentication.Scheme] {
	return threading.FromResult[*authentication.Scheme](nil)
}
func (t *internalTestSchemeProvider) GetDefaultForbidSchemeAsync() threading.TaskAny[*authentication.Scheme] {
	return threading.FromResult[*authentication.Scheme](nil)
}
func (t *internalTestSchemeProvider) GetDefaultSignInSchemeAsync() threading.TaskAny[*authentication.Scheme] {
	return threading.FromResult[*authentication.Scheme](nil)
}
func (t *internalTestSchemeProvider) GetDefaultSignOutSchemeAsync() threading.TaskAny[*authentication.Scheme] {
	return threading.FromResult[*authentication.Scheme](nil)
}
func (t *internalTestSchemeProvider) AddScheme(*authentication.Scheme) {}
func (t *internalTestSchemeProvider) RemoveScheme(string)              {}
func (t *internalTestSchemeProvider) GetRequestHandlerSchemesAsync() threading.TaskAny[[]*authentication.Scheme] {
	return threading.FromResult([]*authentication.Scheme{})
}

func internalTestPrincipal() *security.ClaimsPrincipal {
	identity := core.New[*security.ClaimsIdentity](collection.AsEnumerable(core.New[*security.Claim]("name", "alice")), "JWT")
	principal := core.New[*security.ClaimsPrincipal](identity)
	return principal
}

func internalTestProperty[T any](value T) core.Property[T] {
	return core.PropertyFactory(func() T { return value }, func(T) {})
}
