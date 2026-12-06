package internal

import (
	"testing"
	"time"

	abshttp "github.com/go-netcore/abs/http"
	"github.com/go-netcore/abs/http/features"
	absrouting "github.com/go-netcore/abs/routing"
	"github.com/go-netcore/abs/security"
	"github.com/go-netcore/abs/security/authentication"
	authz "github.com/go-netcore/abs/security/authorization"
	"github.com/go-netcore/core"
	"github.com/go-netcore/core/threading"
)

func TestAuthorizationMiddlewareUnauthenticatedReturns401(t *testing.T) {
	context := newAuthorizationTestContext(1, "")
	setAuthenticationResult(context.features, false)
	nextCalled := false
	(&AuthorizationMiddleware{}).InvokeAsync(context, func(abshttp.IHttpContext) threading.Task {
		nextCalled = true
		return threading.CompletedTask()
	}).Wait()
	if nextCalled {
		t.Fatal("unauthenticated request continued through the pipeline")
	}
	if context.response.statusCode != 401 {
		t.Fatalf("status code = %d, want 401", context.response.statusCode)
	}
}

func TestAuthorizationMiddlewarePolicyFailureReturns403(t *testing.T) {
	context := newAuthorizationTestContext(1, "")
	setAuthenticationResult(context.features, true)
	service := &fakeAuthorizationService{fail: true}
	nextCalled := false
	middleware := &AuthorizationMiddleware{_service: service}
	middleware.InvokeAsync(context, func(abshttp.IHttpContext) threading.Task {
		nextCalled = true
		return threading.CompletedTask()
	}).Wait()
	if nextCalled || !service.failCalled || context.response.statusCode != 403 {
		t.Fatalf("next=%v failCalled=%v status=%d", nextCalled, service.failCalled, context.response.statusCode)
	}
}

func TestAuthorizationMiddlewareSuccessContinues(t *testing.T) {
	context := newAuthorizationTestContext(1, "")
	setAuthenticationResult(context.features, true)
	service := &fakeAuthorizationService{}
	nextCalled := false
	middleware := &AuthorizationMiddleware{_service: service}
	middleware.InvokeAsync(context, func(abshttp.IHttpContext) threading.Task {
		nextCalled = true
		return threading.CompletedTask()
	}).Wait()
	if !nextCalled || service.failCalled {
		t.Fatalf("next=%v failCalled=%v", nextCalled, service.failCalled)
	}
}

func TestAuthorizationMiddlewareCanceledPolicyFailsClosed(t *testing.T) {
	context := newAuthorizationTestContext(1, "")
	setAuthenticationResult(context.features, true)
	service := &fakeAuthorizationService{task: failedAuthorizationTask()}
	nextCalled := false
	(&AuthorizationMiddleware{_service: service}).InvokeAsync(context, func(abshttp.IHttpContext) threading.Task {
		nextCalled = true
		return threading.CompletedTask()
	}).Wait()
	if nextCalled || !service.failCalled || context.response.statusCode != 403 {
		t.Fatalf("next=%v failCalled=%v status=%d", nextCalled, service.failCalled, context.response.statusCode)
	}
}

func TestAuthorizationMiddlewareAllowAnonymousAndMalformedMetadata(t *testing.T) {
	t.Run("anonymous", func(t *testing.T) {
		context := newAuthorizationTestContext(0, "")
		nextCalled := false
		(&AuthorizationMiddleware{}).InvokeAsync(context, func(abshttp.IHttpContext) threading.Task {
			nextCalled = true
			return threading.CompletedTask()
		}).Wait()
		if !nextCalled {
			t.Fatal("anonymous endpoint did not continue")
		}
	})
	t.Run("malformed", func(t *testing.T) {
		context := newAuthorizationTestContext(1, "")
		context.endpoint.(*authorizationTestEndpoint).metadata.values = []any{uint(1)}
		nextCalled := false
		(&AuthorizationMiddleware{}).InvokeAsync(context, func(abshttp.IHttpContext) threading.Task {
			nextCalled = true
			return threading.CompletedTask()
		}).Wait()
		if nextCalled || context.response.statusCode != 500 {
			t.Fatalf("next=%v status=%d", nextCalled, context.response.statusCode)
		}
	})
}

func TestAuthorizationMiddlewareRequirementFailureReturns403(t *testing.T) {
	builder := core.New[*AuthorizationPolicyBuilder]()
	builder.AddRequirement(&authorizationTestRequirement{})
	service := &AuthorizationService{_policies: &authorizationFixedPolicyProvider{policy: builder.Build()}}
	context := newAuthorizationTestContext(2, "policy")
	setAuthenticationResult(context.features, true)
	nextCalled := false
	waitForAuthorizationTask(t, (&AuthorizationMiddleware{_service: service}).InvokeAsync(context, func(abshttp.IHttpContext) threading.Task {
		nextCalled = true
		return threading.CompletedTask()
	}))

	if nextCalled || context.response.statusCode != 403 {
		t.Fatalf("next=%v status=%d, want fail-closed 403", nextCalled, context.response.statusCode)
	}
}

type fakeAuthorizationService struct {
	fail       bool
	failCalled bool
	task       threading.Task
}

func (t *fakeAuthorizationService) AuthorizeAsync(context authz.IAuthorizationHandleContext, _ authentication.IAuthenticateResult) threading.Task {
	if t.fail {
		context.Fail(nil)
	} else {
		context.Succeed()
	}
	if t.task != nil {
		return t.task
	}
	return threading.CompletedTask()
}

func (t *fakeAuthorizationService) FailAsync(context absrouting.IHttpContext) threading.Task {
	t.failCalled = true
	context.Response().StatusCode().Set(403)
	return context.Response().CompleteAsync()
}

func failedAuthorizationTask() threading.Task {
	task := threading.NewTask(func(...any) {
		panic("authorization task failed")
	})
	task.Catch(func(error) {})
	task.Start(nil)
	return task
}

func waitForAuthorizationTask(t *testing.T, task threading.Task) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		task.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("authorization middleware required an available work pool worker")
	}
}

type authorizationTestContext struct {
	abshttp.IHttpContext
	endpoint absrouting.IEndpoint
	features features.IFeatureCollection
	items    map[any]any
	response *authorizationTestResponse
}

func (t *authorizationTestContext) GetEndPoint() absrouting.IEndpoint { return t.endpoint }
func (t *authorizationTestContext) SetEndPoint(endpoint absrouting.IEndpoint) {
	t.endpoint = endpoint
}
func (t *authorizationTestContext) Features() features.IFeatureCollection { return t.features }
func (t *authorizationTestContext) Items() map[any]any                    { return t.items }
func (t *authorizationTestContext) GetItem(key any) (any, bool) {
	value, ok := t.items[key]
	return value, ok
}
func (t *authorizationTestContext) SetItem(key any, value any)      { t.items[key] = value }
func (t *authorizationTestContext) RemoveItem(key any)              { delete(t.items, key) }
func (t *authorizationTestContext) Response() abshttp.IHttpResponse { return t.response }

type authorizationTestEndpoint struct {
	name     string
	metadata *authorizationTestMetadata
}

func (t *authorizationTestEndpoint) DisplayName() string                    { return t.name }
func (t *authorizationTestEndpoint) RequestHandler() abshttp.RequestHandler { return nil }
func (t *authorizationTestEndpoint) Metadata() absrouting.IEndpointMetadata { return t.metadata }

type authorizationTestMetadata struct{ values []any }

func (t *authorizationTestMetadata) Get(string) []any        { return append([]any(nil), t.values...) }
func (t *authorizationTestMetadata) Set(_ string, value any) { t.values = append(t.values, value) }

type authorizationTestResponse struct {
	abshttp.IHttpResponse
	statusCode int
}

func (t *authorizationTestResponse) StatusCode() core.Property[int] {
	return core.PropertyFactory(func() int { return t.statusCode }, func(value int) { t.statusCode = value })
}

func (t *authorizationTestResponse) CompleteAsync() threading.Task { return threading.CompletedTask() }

func newAuthorizationTestContext(typ uint, policy string) *authorizationTestContext {
	metadata := &authorizationTestMetadata{values: []any{typ, policy}}
	collection := core.New[*features.FeatureCollection]()
	return &authorizationTestContext{
		endpoint: &authorizationTestEndpoint{name: "test", metadata: metadata},
		features: collection,
		items:    make(map[any]any),
		response: &authorizationTestResponse{},
	}
}

func setAuthenticationResult(collection features.IFeatureCollection, succeeded bool) {
	user := principal()
	result := &middlewareTestResult{succeeded: succeeded, principal: user, ticket: &middlewareTestTicket{principal: user, scheme: "Bearer"}}
	feature := &middlewareTestResultFeature{result: result}
	features.Set[authentication.IAuthenticateResultFeature](feature, collection)
}

type middlewareTestResultFeature struct {
	result authentication.IAuthenticateResult
}

func (t *middlewareTestResultFeature) AuthenticationResult() core.Property[authentication.IAuthenticateResult] {
	return middlewareTestProperty[authentication.IAuthenticateResult](t.result)
}

type middlewareTestResult struct {
	succeeded bool
	principal *security.ClaimsPrincipal
	ticket    authentication.IAuthenticationTicket
}

func (t *middlewareTestResult) Ticket() core.Property[authentication.IAuthenticationTicket] {
	return middlewareTestProperty[authentication.IAuthenticationTicket](t.ticket)
}
func (t *middlewareTestResult) Principal() core.Property[*security.ClaimsPrincipal] {
	return middlewareTestProperty[*security.ClaimsPrincipal](t.principal)
}
func (t *middlewareTestResult) None() core.Property[bool] { return middlewareTestProperty[bool](false) }
func (t *middlewareTestResult) Succeeded() bool           { return t.succeeded }
func (t *middlewareTestResult) Failure() core.Property[error] {
	return middlewareTestProperty[error](nil)
}

type middlewareTestTicket struct {
	principal *security.ClaimsPrincipal
	scheme    string
}

func (t *middlewareTestTicket) Principal() *security.ClaimsPrincipal { return t.principal }
func (t *middlewareTestTicket) AuthenticationScheme() string         { return t.scheme }

func middlewareTestProperty[T any](value T) core.Property[T] {
	return core.PropertyFactory(func() T { return value }, func(T) {})
}
