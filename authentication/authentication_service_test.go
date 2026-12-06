package authentication

import (
	"errors"
	"testing"

	abshttp "github.com/go-netcore/abs/http"
	"github.com/go-netcore/abs/security"
	"github.com/go-netcore/abs/security/authentication"
	"github.com/go-netcore/core"
	"github.com/go-netcore/core/collection"
	"github.com/go-netcore/core/threading"
)

func TestAuthenticateWithoutSchemeFailsClosed(t *testing.T) {
	service := &authenticationService{
		_schemes:  &fakeSchemeProvider{},
		_provider: &fakeHandlerProvider{},
	}
	result := service.AuthenticateAsync(nil, "").Result()
	if result == nil || result.Succeeded() || result.Failure().Get() == nil {
		t.Fatalf("authenticate result = %#v", result)
	}
}

func TestForbidUsesDefaultForbidScheme(t *testing.T) {
	handler := &fakeAuthenticationHandler{}
	provider := &fakeHandlerProvider{handler: handler}
	service := &authenticationService{
		_schemes: &fakeSchemeProvider{
			challenge: testScheme("challenge"),
			forbid:    testScheme("forbid"),
		},
		_provider: provider,
	}
	service.ForbidAsync(&fakeHTTPContext{}, "").Wait()
	if provider.scheme != "forbid" {
		t.Fatalf("resolved scheme = %q, want forbid", provider.scheme)
	}
	if !handler.forbidCalled || handler.challengeCalled {
		t.Fatalf("forbid called=%v challenge called=%v", handler.forbidCalled, handler.challengeCalled)
	}
}

func TestAuthenticateRejectsIncompleteTicket(t *testing.T) {
	service := &authenticationService{
		_schemes: &fakeSchemeProvider{authenticate: testScheme("bearer")},
		_provider: &fakeHandlerProvider{handler: &fakeAuthenticationHandler{
			result: &fakeAuthenticateResult{succeeded: true},
		}},
	}
	result := service.AuthenticateAsync(&fakeHTTPContext{}, "").Result()
	if result == nil || result.Succeeded() || result.Failure().Get() == nil {
		t.Fatalf("authenticate result = %#v", result)
	}
}

func TestAuthenticateNormalizesSuccessfulTicket(t *testing.T) {
	user := testPrincipal()
	service := &authenticationService{
		_schemes: &fakeSchemeProvider{authenticate: testScheme("bearer")},
		_provider: &fakeHandlerProvider{handler: &fakeAuthenticationHandler{
			result: &fakeAuthenticateResult{
				succeeded: true,
				principal: user,
				ticket:    &fakeTicket{principal: user, scheme: "bearer"},
			},
		}},
	}
	result := service.AuthenticateAsync(&fakeHTTPContext{}, "").Result()
	if result == nil || !result.Succeeded() || result.Principal().Get() != user {
		t.Fatalf("authenticate result = %#v", result)
	}
	if result.Ticket().Get().AuthenticationScheme() != "bearer" {
		t.Fatalf("ticket scheme = %q", result.Ticket().Get().AuthenticationScheme())
	}
}

func TestSuccessAndFailValidateInputs(t *testing.T) {
	if result := Success(&fakeTicket{principal: testPrincipal(), scheme: "test"}); !result.Succeeded() {
		t.Fatal("Success() did not create a successful result")
	}
	if result := Fail(errors.New("failed")); result.Succeeded() || result.Failure().Get() == nil {
		t.Fatal("Fail() did not create a failed result")
	}
	defer func() {
		if recover() == nil {
			t.Fatal("Success(nil) did not panic")
		}
	}()
	Success(nil)
}

type fakeSchemeProvider struct {
	authenticate *authentication.Scheme
	challenge    *authentication.Scheme
	forbid       *authentication.Scheme
	signIn       *authentication.Scheme
	signOut      *authentication.Scheme
}

func (t *fakeSchemeProvider) GetAllSchemesAsync() threading.TaskAny[collection.IList[*authentication.Scheme]] {
	return threading.FromResult[collection.IList[*authentication.Scheme]](&collection.List[*authentication.Scheme]{})
}
func (t *fakeSchemeProvider) GetSchemeAsync(name string) threading.TaskAny[*authentication.Scheme] {
	for _, scheme := range []*authentication.Scheme{t.authenticate, t.challenge, t.forbid, t.signIn, t.signOut} {
		if scheme != nil && scheme.Name() == name {
			return threading.FromResult(scheme)
		}
	}
	return threading.FromResult[*authentication.Scheme](nil)
}
func (t *fakeSchemeProvider) GetDefaultAuthenticateSchemeAsync() threading.TaskAny[*authentication.Scheme] {
	return threading.FromResult(t.authenticate)
}
func (t *fakeSchemeProvider) GetDefaultChallengeSchemeAsync() threading.TaskAny[*authentication.Scheme] {
	return threading.FromResult(t.challenge)
}
func (t *fakeSchemeProvider) GetDefaultForbidSchemeAsync() threading.TaskAny[*authentication.Scheme] {
	return threading.FromResult(t.forbid)
}
func (t *fakeSchemeProvider) GetDefaultSignInSchemeAsync() threading.TaskAny[*authentication.Scheme] {
	return threading.FromResult(t.signIn)
}
func (t *fakeSchemeProvider) GetDefaultSignOutSchemeAsync() threading.TaskAny[*authentication.Scheme] {
	return threading.FromResult(t.signOut)
}
func (t *fakeSchemeProvider) AddScheme(*authentication.Scheme) {}
func (t *fakeSchemeProvider) RemoveScheme(string)              {}
func (t *fakeSchemeProvider) GetRequestHandlerSchemesAsync() threading.TaskAny[[]*authentication.Scheme] {
	return threading.FromResult([]*authentication.Scheme{})
}

type fakeHandlerProvider struct {
	handler authentication.IAuthenticationHandler
	scheme  string
}

func (t *fakeHandlerProvider) GetHandlerAsync(_ abshttp.IHttpContext, scheme string) threading.TaskAny[authentication.IAuthenticationHandler] {
	t.scheme = scheme
	return threading.FromResult(t.handler)
}

type fakeAuthenticationHandler struct {
	result          authentication.IAuthenticateResult
	challengeCalled bool
	forbidCalled    bool
}

func (t *fakeAuthenticationHandler) Initialize(*authentication.Scheme) {}
func (t *fakeAuthenticationHandler) AuthenticateAsync(abshttp.IHttpContext) threading.TaskAny[authentication.IAuthenticateResult] {
	if t.result == nil {
		return threading.FromResult[authentication.IAuthenticateResult](nil)
	}
	return threading.FromResult(t.result)
}
func (t *fakeAuthenticationHandler) ChallengeAsync(abshttp.IHttpContext) threading.Task {
	t.challengeCalled = true
	return threading.CompletedTask()
}
func (t *fakeAuthenticationHandler) ForbidAsync(abshttp.IHttpContext) threading.Task {
	t.forbidCalled = true
	return threading.CompletedTask()
}

type fakeAuthenticateResult struct {
	succeeded bool
	principal *security.ClaimsPrincipal
	ticket    authentication.IAuthenticationTicket
}

func (t *fakeAuthenticateResult) Ticket() core.Property[authentication.IAuthenticationTicket] {
	return testProperty[authentication.IAuthenticationTicket](t.ticket)
}
func (t *fakeAuthenticateResult) Principal() core.Property[*security.ClaimsPrincipal] {
	return testProperty[*security.ClaimsPrincipal](t.principal)
}
func (t *fakeAuthenticateResult) None() core.Property[bool] { return testProperty[bool](false) }
func (t *fakeAuthenticateResult) Succeeded() bool           { return t.succeeded }
func (t *fakeAuthenticateResult) Failure() core.Property[error] {
	return testProperty[error](nil)
}

type fakeTicket struct {
	principal *security.ClaimsPrincipal
	scheme    string
}

func (t *fakeTicket) Principal() *security.ClaimsPrincipal { return t.principal }
func (t *fakeTicket) AuthenticationScheme() string         { return t.scheme }

type fakeHTTPContext struct{ abshttp.IHttpContext }

func testScheme(name string) *authentication.Scheme {
	return core.New[*authentication.Scheme](name, name, core.TypeOf[*fakeAuthenticationHandler]())
}

func testPrincipal() *security.ClaimsPrincipal {
	identity := core.New[*security.ClaimsIdentity](collection.AsEnumerable(core.New[*security.Claim]("name", "alice")), "JWT")
	principal := core.New[*security.ClaimsPrincipal](identity)
	return principal
}

func testProperty[T any](value T) core.Property[T] {
	return core.PropertyFactory(func() T { return value }, func(T) {})
}
