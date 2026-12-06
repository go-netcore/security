package internal

import (
	"testing"

	abshttp "github.com/go-netcore/abs/http"
	absrouting "github.com/go-netcore/abs/routing"
	"github.com/go-netcore/abs/security/authentication"
	"github.com/go-netcore/abs/security/authorization"
	"github.com/go-netcore/core"
	"github.com/go-netcore/core/threading"
)

func TestAuthorizationServiceRejectsMissingInputs(t *testing.T) {
	service := &AuthorizationService{}
	if task := service.AuthorizeAsync(nil, nil); task == nil {
		t.Fatal("AuthorizeAsync returned a nil task")
	}

	context := authorizationContext(principal())
	service.AuthorizeAsync(context, nil).Wait()
	if !context.Failed() {
		t.Fatal("missing authenticate result did not fail")
	}

	context = authorizationContext(principal())
	result := successResult(principal())
	service.AuthorizeAsync(context, result).Wait()
	if !context.Failed() {
		t.Fatal("missing policy provider did not fail closed")
	}
}

func TestAuthorizationServiceUsesResolvedPolicy(t *testing.T) {
	called := false
	policy := core.New[*AuthorizationPolicy](func(context authorization.IAuthorizationHandleContext) threading.Task {
		called = true
		context.Succeed()
		return threading.CompletedTask()
	})
	service := &AuthorizationService{_policies: &authorizationFixedPolicyProvider{policy: policy}}
	context := authorizationContext(principal())
	service.AuthorizeAsync(context, successResult(principal())).Wait()
	if !called || !context.Succeeded() {
		t.Fatalf("policy called=%v succeeded=%v", called, context.Succeeded())
	}
}

func TestAuthorizationServiceFailAsync(t *testing.T) {
	response := &authorizationResponse{}
	context := &authorizationRequestContext{response: response}
	(&AuthorizationService{}).FailAsync(context).Wait()
	if response.statusCode != 403 {
		t.Fatalf("status code = %d, want 403", response.statusCode)
	}
	if task := (&AuthorizationService{}).FailAsync(nil); task == nil {
		t.Fatal("FailAsync(nil) returned a nil task")
	}
}

func TestAuthorizationMiddlewareMissingConfiguration(t *testing.T) {
	t.Run("routing context", func(t *testing.T) {
		response := &authorizationResponse{}
		context := &authorizationBasicContext{response: response}
		nextCalled := false
		(&AuthorizationMiddleware{}).InvokeAsync(context, func(abshttp.IHttpContext) threading.Task {
			nextCalled = true
			return threading.CompletedTask()
		}).Wait()
		if nextCalled || response.statusCode != 500 {
			t.Fatalf("next=%v status=%d", nextCalled, response.statusCode)
		}
	})
	t.Run("authentication feature", func(t *testing.T) {
		context := newAuthorizationTestContext(1, "")
		nextCalled := false
		(&AuthorizationMiddleware{}).InvokeAsync(context, func(abshttp.IHttpContext) threading.Task {
			nextCalled = true
			return threading.CompletedTask()
		}).Wait()
		if nextCalled || context.response.statusCode != 500 {
			t.Fatalf("next=%v status=%d", nextCalled, context.response.statusCode)
		}
	})
	t.Run("authorization service", func(t *testing.T) {
		context := newAuthorizationTestContext(1, "")
		setAuthenticationResult(context.features, true)
		nextCalled := false
		(&AuthorizationMiddleware{}).InvokeAsync(context, func(abshttp.IHttpContext) threading.Task {
			nextCalled = true
			return threading.CompletedTask()
		}).Wait()
		if nextCalled || context.response.statusCode != 500 {
			t.Fatalf("next=%v status=%d", nextCalled, context.response.statusCode)
		}
	})
	t.Run("nil authorization task", func(t *testing.T) {
		context := newAuthorizationTestContext(1, "")
		setAuthenticationResult(context.features, true)
		nextCalled := false
		(&AuthorizationMiddleware{_service: &authorizationNilTaskService{}}).InvokeAsync(context, func(abshttp.IHttpContext) threading.Task {
			nextCalled = true
			return threading.CompletedTask()
		}).Wait()
		if nextCalled || context.response.statusCode != 500 {
			t.Fatalf("next=%v status=%d", nextCalled, context.response.statusCode)
		}
	})
}

func TestEndpointAuthorizationValidation(t *testing.T) {
	tests := []struct {
		name     string
		metadata []any
		wantErr  bool
	}{
		{name: "empty", metadata: nil},
		{name: "invalid type", metadata: []any{"default", ""}, wantErr: true},
		{name: "unknown type", metadata: []any{uint(99), ""}, wantErr: true},
		{name: "empty policy", metadata: []any{uint(2), " "}, wantErr: true},
		{name: "empty role", metadata: []any{uint(3), ""}, wantErr: true},
		{name: "valid", metadata: []any{uint(2), "policy"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			endpoint := &authorizationTestEndpoint{name: "endpoint", metadata: &authorizationTestMetadata{values: test.metadata}}
			_, _, err := endpointAuthorization(endpoint)
			if test.wantErr && err == nil {
				t.Fatal("malformed metadata was accepted")
			}
			if !test.wantErr && err != nil {
				t.Fatalf("valid metadata error = %v", err)
			}
		})
	}
}

type authorizationFixedPolicyProvider struct {
	policy authorization.IAuthorizationPolicy
}

func (t *authorizationFixedPolicyProvider) GetPolicy(uint, string) authorization.IAuthorizationPolicy {
	return t.policy
}

type authorizationNilTaskService struct{}

func (t *authorizationNilTaskService) AuthorizeAsync(authorization.IAuthorizationHandleContext, authentication.IAuthenticateResult) threading.Task {
	return nil
}
func (t *authorizationNilTaskService) FailAsync(context absrouting.IHttpContext) threading.Task {
	return context.Response().CompleteAsync()
}

type authorizationBasicContext struct {
	abshttp.IHttpContext
	response *authorizationResponse
}

func (t *authorizationBasicContext) Response() abshttp.IHttpResponse { return t.response }

type authorizationRequestContext struct {
	absrouting.IHttpContext
	response *authorizationResponse
}

func (t *authorizationRequestContext) Response() abshttp.IHttpResponse { return t.response }

type authorizationResponse struct {
	abshttp.IHttpResponse
	statusCode int
}

func (t *authorizationResponse) StatusCode() core.Property[int] {
	return core.PropertyFactory(func() int { return t.statusCode }, func(value int) { t.statusCode = value })
}
func (t *authorizationResponse) CompleteAsync() threading.Task { return threading.CompletedTask() }
