package authentication

import (
	"errors"
	"testing"

	abshttp "github.com/go-netcore/abs/http"
	"github.com/go-netcore/abs/security"
	"github.com/go-netcore/abs/security/authentication"
	"github.com/go-netcore/core"
	"github.com/go-netcore/core/threading"
)

func TestAuthenticationServiceChallengeAndSignLifecycle(t *testing.T) {
	signHandler := &serviceSignHandler{
		serviceHandler: serviceHandler{},
	}
	provider := &fakeHandlerProvider{handler: signHandler}
	service := &authenticationService{
		_schemes: &fakeSchemeProvider{
			challenge: testScheme("challenge"),
			signIn:    testScheme("sign-in"),
			signOut:   testScheme("sign-out"),
		},
		_provider: provider,
	}
	ctx := &serviceHTTPContext{response: &serviceHTTPResponse{}}

	service.ChallengeAsync(ctx, "").Wait()
	if provider.scheme != "challenge" || !signHandler.challengeCalled {
		t.Fatalf("challenge scheme=%q called=%v", provider.scheme, signHandler.challengeCalled)
	}

	service.SignInAsync(ctx, "", testPrincipal()).Wait()
	if provider.scheme != "sign-in" || signHandler.signedPrincipal == nil {
		t.Fatalf("sign-in scheme=%q principal=%#v", provider.scheme, signHandler.signedPrincipal)
	}

	service.SignOutAsync(ctx, "").Wait()
	if provider.scheme != "sign-out" || !signHandler.signedOut {
		t.Fatalf("sign-out scheme=%q called=%v", provider.scheme, signHandler.signedOut)
	}
}

func TestAuthenticationServiceRejectsInvalidSignRequests(t *testing.T) {
	tests := []struct {
		name    string
		service *authenticationService
		signIn  bool
		user    *security.ClaimsPrincipal
	}{
		{
			name: "nil principal",
			service: &authenticationService{
				_schemes:  &fakeSchemeProvider{signIn: testScheme("sign-in")},
				_provider: &fakeHandlerProvider{handler: &serviceSignHandler{}},
			},
			signIn: true,
			user:   nil,
		},
		{
			name: "handler cannot sign in",
			service: &authenticationService{
				_schemes:  &fakeSchemeProvider{signIn: testScheme("sign-in")},
				_provider: &fakeHandlerProvider{handler: &serviceHandler{}},
			},
			signIn: true,
			user:   testPrincipal(),
		},
		{
			name: "missing sign-in scheme",
			service: &authenticationService{
				_schemes:  &fakeSchemeProvider{},
				_provider: &fakeHandlerProvider{handler: &serviceSignHandler{}},
			},
			signIn: true,
			user:   testPrincipal(),
		},
		{
			name: "handler cannot sign out",
			service: &authenticationService{
				_schemes:  &fakeSchemeProvider{signOut: testScheme("sign-out")},
				_provider: &fakeHandlerProvider{handler: &serviceHandler{}},
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ctx := &serviceHTTPContext{response: &serviceHTTPResponse{}}
			if test.signIn {
				test.service.SignInAsync(ctx, "", test.user).Wait()
			} else {
				test.service.SignOutAsync(ctx, "").Wait()
			}
			if ctx.response.statusCode != 500 {
				t.Fatalf("status code = %d, want 500", ctx.response.statusCode)
			}
		})
	}
}

func TestAuthenticationServiceNormalizesNilHandlerTasks(t *testing.T) {
	handler := &serviceHandler{nilAuthenticate: true, nilChallenge: true, nilForbid: true}
	service := &authenticationService{
		_schemes: &fakeSchemeProvider{
			authenticate: testScheme("bearer"),
			challenge:    testScheme("bearer"),
			forbid:       testScheme("bearer"),
		},
		_provider: &fakeHandlerProvider{handler: handler},
	}
	ctx := &serviceHTTPContext{response: &serviceHTTPResponse{}}

	result := service.AuthenticateAsync(ctx, "").Result()
	if result == nil || result.Succeeded() || !result.None().Get() {
		t.Fatalf("nil authentication task result = %#v", result)
	}
	service.ChallengeAsync(ctx, "").Wait()
	service.ForbidAsync(ctx, "").Wait()
}

func TestAuthenticationServiceReplacesFailureWithoutDetail(t *testing.T) {
	service := &authenticationService{
		_schemes: &fakeSchemeProvider{authenticate: testScheme("bearer")},
		_provider: &fakeHandlerProvider{handler: &serviceHandler{result: &serviceResult{
			failure:   nil,
			succeeded: false,
		}}},
	}
	result := service.AuthenticateAsync(&serviceHTTPContext{}, "").Result()
	if result == nil || result.Succeeded() || result.Failure().Get() == nil {
		t.Fatalf("failure without detail was not normalized: %#v", result)
	}
}

func TestAuthenticationServiceMapsCanceledHandlerToFailure(t *testing.T) {
	task := threading.NewTaskAny(func(...any) authentication.IAuthenticateResult {
		panic("handler failed")
	})
	task.Catch(func(error) {})
	task.Start(nil)
	handler := &serviceHandler{authenticateTask: task}
	service := &authenticationService{
		_schemes:  &fakeSchemeProvider{authenticate: testScheme("bearer")},
		_provider: &fakeHandlerProvider{handler: handler},
	}

	result := service.AuthenticateAsync(&serviceHTTPContext{}, "").Result()
	if result == nil || result.Succeeded() || result.Failure().Get() == nil {
		t.Fatalf("canceled handler result = %#v", result)
	}
}

func TestAuthenticationServiceConfigurationFailures(t *testing.T) {
	if result := (&authenticationService{}).AuthenticateAsync(nil, "").Result(); result == nil || result.Failure().Get() == nil {
		t.Fatal("unconfigured service did not fail closed")
	}
	if task := (&authenticationService{}).ChallengeAsync(nil, ""); task == nil {
		t.Fatal("challenge returned a nil task")
	}
}

type serviceHandler struct {
	result           authentication.IAuthenticateResult
	authenticateTask threading.TaskAny[authentication.IAuthenticateResult]
	challengeCalled  bool
	forbidCalled     bool
	nilAuthenticate  bool
	nilChallenge     bool
	nilForbid        bool
}

func (t *serviceHandler) Initialize(*authentication.Scheme) {}
func (t *serviceHandler) AuthenticateAsync(abshttp.IHttpContext) threading.TaskAny[authentication.IAuthenticateResult] {
	if t.nilAuthenticate {
		return nil
	}
	if t.authenticateTask != nil {
		return t.authenticateTask
	}
	return threading.FromResult(t.result)
}
func (t *serviceHandler) ChallengeAsync(abshttp.IHttpContext) threading.Task {
	t.challengeCalled = true
	if t.nilChallenge {
		return nil
	}
	return threading.CompletedTask()
}
func (t *serviceHandler) ForbidAsync(abshttp.IHttpContext) threading.Task {
	t.forbidCalled = true
	if t.nilForbid {
		return nil
	}
	return threading.CompletedTask()
}

type serviceSignHandler struct {
	serviceHandler
	signedPrincipal *security.ClaimsPrincipal
	signedOut       bool
}

func (t *serviceSignHandler) SignInAsync(principal *security.ClaimsPrincipal) threading.Task {
	t.signedPrincipal = principal
	return nil
}
func (t *serviceSignHandler) SignOutAsync() threading.Task {
	t.signedOut = true
	return nil
}

type serviceResult struct {
	succeeded bool
	principal *security.ClaimsPrincipal
	ticket    authentication.IAuthenticationTicket
	failure   error
}

func (t *serviceResult) Ticket() core.Property[authentication.IAuthenticationTicket] {
	return testProperty[authentication.IAuthenticationTicket](t.ticket)
}
func (t *serviceResult) Principal() core.Property[*security.ClaimsPrincipal] {
	return testProperty[*security.ClaimsPrincipal](t.principal)
}
func (t *serviceResult) None() core.Property[bool] { return testProperty[bool](false) }
func (t *serviceResult) Succeeded() bool           { return t.succeeded }
func (t *serviceResult) Failure() core.Property[error] {
	return testProperty[error](t.failure)
}

type serviceHTTPContext struct {
	abshttp.IHttpContext
	response *serviceHTTPResponse
}

func (t *serviceHTTPContext) Response() abshttp.IHttpResponse { return t.response }

type serviceHTTPResponse struct {
	abshttp.IHttpResponse
	statusCode int
}

func (t *serviceHTTPResponse) StatusCode() core.Property[int] {
	return core.PropertyFactory(func() int { return t.statusCode }, func(value int) { t.statusCode = value })
}
func (t *serviceHTTPResponse) CompleteAsync() threading.Task { return threading.CompletedTask() }

func TestAuthenticationServiceRejectsSuccessfulResultWithoutPrincipal(t *testing.T) {
	service := &authenticationService{
		_schemes: &fakeSchemeProvider{authenticate: testScheme("bearer")},
		_provider: &fakeHandlerProvider{handler: &serviceHandler{result: &serviceResult{
			succeeded: true,
			ticket:    &fakeTicket{scheme: "bearer"},
		}}},
	}
	result := service.AuthenticateAsync(&serviceHTTPContext{}, "").Result()
	if result == nil || result.Succeeded() || !errors.Is(result.Failure().Get(), result.Failure().Get()) {
		t.Fatalf("incomplete result = %#v", result)
	}
}
