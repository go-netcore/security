package internal

import (
	"testing"
	"time"

	abshttp "github.com/go-netcore/abs/http"
	"github.com/go-netcore/abs/http/features"
	"github.com/go-netcore/abs/security"
	"github.com/go-netcore/abs/security/authentication"
	"github.com/go-netcore/core"
	"github.com/go-netcore/core/collection"
	"github.com/go-netcore/core/threading"
)

func TestAuthenticationMiddlewareUsesDefaultSchemeOnly(t *testing.T) {
	principal := internalTestPrincipal()
	result := &internalTestResult{
		succeeded: true,
		principal: principal,
		ticket:    &internalTestTicket{principal: principal, scheme: "Bearer"},
	}
	trusted := &middlewareHandler{result: result}
	legacy := &middlewareHandler{result: result}
	provider := &middlewareHandlerProvider{handlers: map[string]authentication.IAuthenticationHandler{
		"Trusted": trusted,
		"Legacy":  legacy,
	}}
	ctx := newMiddlewareContext(provider)
	ctx.defaultResult = result
	middleware := &AuthenticationMiddleware{_schemes: &middlewareSchemeProvider{
		requestHandlers: []*authentication.Scheme{middlewareScheme("Legacy"), middlewareScheme("Trusted")},
	}}
	nextCalled := false
	middleware.InvokeAsync(ctx, func(abshttp.IHttpContext) threading.Task {
		nextCalled = true
		return threading.CompletedTask()
	}).Wait()

	if !nextCalled {
		t.Fatal("pipeline did not continue")
	}
	if ctx.authenticateCalls != 1 || ctx.lastScheme != "" {
		t.Fatalf("default calls=%d scheme=%q", ctx.authenticateCalls, ctx.lastScheme)
	}
	if trusted.authenticateCalls != 0 || legacy.authenticateCalls != 0 {
		t.Fatal("middleware authenticated non-request-handler schemes directly")
	}
	if features.Get[features.IHttpAuthenticationFeature](ctx.features).User().Get() != principal {
		t.Fatal("authenticated principal was not published to the HTTP feature")
	}
	if features.Get[authentication.IAuthenticateResultFeature](ctx.features).AuthenticationResult().Get() != result {
		t.Fatal("authentication result was not published")
	}
	if _, ok := ctx.items["__has__authentication_middleware"]; !ok {
		t.Fatal("authentication marker was not set")
	}
}

func TestAuthenticationMiddlewareRequestHandlerShortCircuits(t *testing.T) {
	principal := internalTestPrincipal()
	result := &internalTestResult{
		succeeded: true,
		principal: principal,
		ticket:    &internalTestTicket{principal: principal, scheme: "Remote"},
	}
	handler := &middlewareRequestHandler{middlewareHandler: middlewareHandler{result: result}, handled: true}
	provider := &middlewareHandlerProvider{handlers: map[string]authentication.IAuthenticationHandler{"Remote": handler}}
	ctx := newMiddlewareContext(provider)
	middleware := &AuthenticationMiddleware{_schemes: &middlewareSchemeProvider{
		requestHandlers: []*authentication.Scheme{middlewareScheme("Remote")},
	}}
	nextCalled := false
	middleware.InvokeAsync(ctx, func(abshttp.IHttpContext) threading.Task {
		nextCalled = true
		return threading.CompletedTask()
	}).Wait()

	if !handler.requestCalled || nextCalled {
		t.Fatalf("request handler called=%v next called=%v", handler.requestCalled, nextCalled)
	}
	if ctx.authenticateCalls != 0 {
		t.Fatal("request handler short-circuit still invoked default authentication")
	}
}

func TestAuthenticationMiddlewareFallsBackToDefault(t *testing.T) {
	principal := internalTestPrincipal()
	ctx := newMiddlewareContext(&middlewareHandlerProvider{})
	ctx.defaultResult = &internalTestResult{
		succeeded: true,
		principal: principal,
		ticket:    &internalTestTicket{principal: principal, scheme: "Bearer"},
	}
	middleware := &AuthenticationMiddleware{_schemes: &middlewareSchemeProvider{}}
	nextCalled := false
	middleware.InvokeAsync(ctx, func(abshttp.IHttpContext) threading.Task {
		nextCalled = true
		return threading.CompletedTask()
	}).Wait()

	if !nextCalled || ctx.authenticateCalls != 1 || ctx.lastScheme != "" {
		t.Fatalf("next=%v calls=%d scheme=%q", nextCalled, ctx.authenticateCalls, ctx.lastScheme)
	}
}

func TestAuthenticationMiddlewareFailureDoesNotPublishPrincipal(t *testing.T) {
	ctx := newMiddlewareContext(&middlewareHandlerProvider{})
	ctx.defaultResult = &internalTestResult{}
	middleware := &AuthenticationMiddleware{_schemes: &middlewareSchemeProvider{}}
	nextCalled := false
	middleware.InvokeAsync(ctx, func(abshttp.IHttpContext) threading.Task {
		nextCalled = true
		return threading.CompletedTask()
	}).Wait()

	if !nextCalled {
		t.Fatal("pipeline did not continue after failed authentication")
	}
	if features.Get[features.IHttpAuthenticationFeature](ctx.features).User().Get() != nil {
		t.Fatal("failed authentication published a principal")
	}
}

func TestAuthenticationMiddlewareConfigurationFailure(t *testing.T) {
	t.Run("missing schemes", func(t *testing.T) {
		ctx := newMiddlewareContext(&middlewareHandlerProvider{})
		nextCalled := false
		(&AuthenticationMiddleware{}).InvokeAsync(ctx, func(abshttp.IHttpContext) threading.Task {
			nextCalled = true
			return threading.CompletedTask()
		}).Wait()
		if nextCalled || ctx.response.statusCode != 500 {
			t.Fatalf("next=%v status=%d", nextCalled, ctx.response.statusCode)
		}
	})
	t.Run("context lacks authentication API", func(t *testing.T) {
		base := newMiddlewareBaseContext(&middlewareHandlerProvider{})
		nextCalled := false
		(&AuthenticationMiddleware{_schemes: &middlewareSchemeProvider{}}).InvokeAsync(base, func(abshttp.IHttpContext) threading.Task {
			nextCalled = true
			return threading.CompletedTask()
		}).Wait()
		if nextCalled || base.response.statusCode != 500 {
			t.Fatalf("next=%v status=%d", nextCalled, base.response.statusCode)
		}
	})
}

func TestAuthenticationMiddlewareSkipsMissingHandler(t *testing.T) {
	principal := internalTestPrincipal()
	ctx := newMiddlewareContext(&middlewareHandlerProvider{})
	ctx.defaultResult = &internalTestResult{
		succeeded: true,
		principal: principal,
		ticket:    &internalTestTicket{principal: principal, scheme: "Bearer"},
	}
	nextCalled := false
	(&AuthenticationMiddleware{_schemes: &middlewareSchemeProvider{
		requestHandlers: []*authentication.Scheme{middlewareScheme("missing")},
	}}).InvokeAsync(ctx, func(abshttp.IHttpContext) threading.Task {
		nextCalled = true
		return threading.CompletedTask()
	}).Wait()
	if !nextCalled || ctx.authenticateCalls != 1 {
		t.Fatalf("next=%v default calls=%d", nextCalled, ctx.authenticateCalls)
	}
}

func TestAuthenticationMiddlewareFailsClosedForNilHandlerTasks(t *testing.T) {
	ctx := newMiddlewareContext(&middlewareNilTaskHandlerProvider{})
	ctx.defaultResult = &internalTestResult{
		succeeded: true,
		principal: internalTestPrincipal(),
		ticket:    &internalTestTicket{principal: internalTestPrincipal(), scheme: "Bearer"},
	}
	middleware := &AuthenticationMiddleware{_schemes: &middlewareSchemeProvider{
		requestHandlers: []*authentication.Scheme{middlewareScheme("nil")},
	}}
	nextCalled := false
	middleware.InvokeAsync(ctx, func(abshttp.IHttpContext) threading.Task {
		nextCalled = true
		return threading.CompletedTask()
	}).Wait()
	if nextCalled || ctx.authenticateCalls != 0 || ctx.response.statusCode != 500 {
		t.Fatalf("next=%v default calls=%d status=%d", nextCalled, ctx.authenticateCalls, ctx.response.statusCode)
	}
}

func TestAuthenticationMiddlewareFailsClosedWhenRequestHandlerTaskFails(t *testing.T) {
	task := threading.NewTaskF11[bool, any](func(any) bool {
		panic("request handler failed")
	})
	task.Catch(func(error) {})
	task.Start(nil, nil)
	handler := &middlewareRequestHandler{handled: true, requestTask: task}
	provider := &middlewareHandlerProvider{handlers: map[string]authentication.IAuthenticationHandler{"Remote": handler}}
	ctx := newMiddlewareContext(provider)
	middleware := &AuthenticationMiddleware{_schemes: &middlewareSchemeProvider{
		requestHandlers: []*authentication.Scheme{middlewareScheme("Remote")},
	}}
	nextCalled := false
	middleware.InvokeAsync(ctx, func(abshttp.IHttpContext) threading.Task {
		nextCalled = true
		return threading.CompletedTask()
	}).Wait()

	if nextCalled || ctx.authenticateCalls != 0 || ctx.response.statusCode != 500 {
		t.Fatalf("next=%v default calls=%d status=%d", nextCalled, ctx.authenticateCalls, ctx.response.statusCode)
	}
}

func TestAuthenticationMiddlewareFailsClosedWhenRequestHandlerTaskCanceled(t *testing.T) {
	requestTask := threading.RunTaskAny(func(...any) bool {
		panic("request handler task failed")
	}, nil)
	requestTask.Wait()
	if !requestTask.IsCanceled() {
		t.Fatal("request handler task was not marked as failed")
	}
	handler := &middlewareRequestHandler{handled: true, requestTask: requestTask}
	provider := &middlewareHandlerProvider{handlers: map[string]authentication.IAuthenticationHandler{"Remote": handler}}
	ctx := newMiddlewareContext(provider)
	middleware := &AuthenticationMiddleware{_schemes: &middlewareSchemeProvider{
		requestHandlers: []*authentication.Scheme{middlewareScheme("Remote")},
	}}
	nextCalled := false
	waitForAuthenticationTask(t, middleware.InvokeAsync(ctx, func(abshttp.IHttpContext) threading.Task {
		nextCalled = true
		return threading.CompletedTask()
	}))

	if nextCalled || ctx.authenticateCalls != 0 || ctx.response.statusCode != 500 {
		t.Fatalf("next=%v default calls=%d status=%d", nextCalled, ctx.authenticateCalls, ctx.response.statusCode)
	}
}

func TestAuthenticationMiddlewareFailsClosedWhenDefaultAuthenticationTaskFails(t *testing.T) {
	task := threading.RunTaskAny(func(...any) authentication.IAuthenticateResult {
		panic("default authentication task failed")
	}, nil)
	task.Wait()
	if !task.IsCanceled() {
		t.Fatal("default authentication task was not marked as failed")
	}
	ctx := newMiddlewareContext(&middlewareHandlerProvider{})
	ctx.defaultTask = task
	middleware := &AuthenticationMiddleware{_schemes: &middlewareSchemeProvider{}}
	nextCalled := false
	waitForAuthenticationTask(t, middleware.InvokeAsync(ctx, func(abshttp.IHttpContext) threading.Task {
		nextCalled = true
		return threading.CompletedTask()
	}))

	if nextCalled || ctx.authenticateCalls != 1 || ctx.response.statusCode != 500 {
		t.Fatalf("next=%v default calls=%d status=%d", nextCalled, ctx.authenticateCalls, ctx.response.statusCode)
	}
}

type middlewareSchemeProvider struct {
	requestHandlers []*authentication.Scheme
}

func (t *middlewareSchemeProvider) GetAllSchemesAsync() threading.TaskAny[collection.IList[*authentication.Scheme]] {
	return threading.FromResult[collection.IList[*authentication.Scheme]](&collection.List[*authentication.Scheme]{})
}
func (t *middlewareSchemeProvider) GetSchemeAsync(string) threading.TaskAny[*authentication.Scheme] {
	return threading.FromResult[*authentication.Scheme](nil)
}
func (t *middlewareSchemeProvider) GetDefaultAuthenticateSchemeAsync() threading.TaskAny[*authentication.Scheme] {
	return threading.FromResult[*authentication.Scheme](nil)
}
func (t *middlewareSchemeProvider) GetDefaultChallengeSchemeAsync() threading.TaskAny[*authentication.Scheme] {
	return threading.FromResult[*authentication.Scheme](nil)
}
func (t *middlewareSchemeProvider) GetDefaultForbidSchemeAsync() threading.TaskAny[*authentication.Scheme] {
	return threading.FromResult[*authentication.Scheme](nil)
}
func (t *middlewareSchemeProvider) GetDefaultSignInSchemeAsync() threading.TaskAny[*authentication.Scheme] {
	return threading.FromResult[*authentication.Scheme](nil)
}
func (t *middlewareSchemeProvider) GetDefaultSignOutSchemeAsync() threading.TaskAny[*authentication.Scheme] {
	return threading.FromResult[*authentication.Scheme](nil)
}
func (t *middlewareSchemeProvider) AddScheme(*authentication.Scheme) {}
func (t *middlewareSchemeProvider) RemoveScheme(string)              {}
func (t *middlewareSchemeProvider) GetRequestHandlerSchemesAsync() threading.TaskAny[[]*authentication.Scheme] {
	return threading.FromResult(t.requestHandlers)
}

type middlewareHandlerProvider struct {
	handlers map[string]authentication.IAuthenticationHandler
}

type middlewareNilTaskHandlerProvider struct{}

func (t *middlewareNilTaskHandlerProvider) GetHandlerAsync(abshttp.IHttpContext, string) threading.TaskAny[authentication.IAuthenticationHandler] {
	return nil
}

func (t *middlewareHandlerProvider) GetHandlerAsync(_ abshttp.IHttpContext, scheme string) threading.TaskAny[authentication.IAuthenticationHandler] {
	if t.handlers == nil {
		return threading.FromResult[authentication.IAuthenticationHandler](nil)
	}
	return threading.FromResult(t.handlers[scheme])
}

type middlewareHandler struct {
	result            authentication.IAuthenticateResult
	challengeCalled   bool
	forbidCalled      bool
	authenticateCalls int
}

func (t *middlewareHandler) Initialize(*authentication.Scheme) {}
func (t *middlewareHandler) AuthenticateAsync(abshttp.IHttpContext) threading.TaskAny[authentication.IAuthenticateResult] {
	t.authenticateCalls++
	return threading.FromResult(t.result)
}
func (t *middlewareHandler) ChallengeAsync(abshttp.IHttpContext) threading.Task {
	t.challengeCalled = true
	return threading.CompletedTask()
}
func (t *middlewareHandler) ForbidAsync(abshttp.IHttpContext) threading.Task {
	t.forbidCalled = true
	return threading.CompletedTask()
}

type middlewareRequestHandler struct {
	middlewareHandler
	handled       bool
	requestCalled bool
	requestTask   threading.TaskAny[bool]
}

func (t *middlewareRequestHandler) HandleRequestAsync(abshttp.IHttpContext) threading.TaskAny[bool] {
	t.requestCalled = true
	if t.requestTask != nil {
		return t.requestTask
	}
	return threading.FromResult(t.handled)
}

type middlewareServiceProvider struct {
	handlers authentication.IAuthenticationHandlerProvider
}

func (t *middlewareServiceProvider) GetService(core.Type) any { return t.handlers }
func (t *middlewareServiceProvider) GetRequiredService(typ core.Type) any {
	return t.GetService(typ)
}
func (t *middlewareServiceProvider) CreateScope() core.IServiceScope { return nil }
func (t *middlewareServiceProvider) CreateInstance(core.Type, ...any) any {
	return nil
}

type middlewareContext struct {
	abshttp.IHttpContext
	features          *features.FeatureCollection
	items             map[any]any
	request           abshttp.IHttpRequest
	response          *middlewareResponse
	services          core.IServiceProvider
	defaultResult     authentication.IAuthenticateResult
	defaultTask       threading.TaskAny[authentication.IAuthenticateResult]
	authenticateCalls int
	lastScheme        string
}

func (t *middlewareContext) Request() abshttp.IHttpRequest   { return t.request }
func (t *middlewareContext) Response() abshttp.IHttpResponse { return t.response }
func (t *middlewareContext) RequestServices() core.Property[core.IServiceProvider] {
	return core.PropertyFactory(func() core.IServiceProvider { return t.services }, func(core.IServiceProvider) {})
}
func (t *middlewareContext) Features() features.IFeatureCollection { return t.features }
func (t *middlewareContext) Items() map[any]any                    { return t.items }
func (t *middlewareContext) GetItem(key any) (any, bool) {
	value, ok := t.items[key]
	return value, ok
}
func (t *middlewareContext) SetItem(key any, value any) { t.items[key] = value }
func (t *middlewareContext) RemoveItem(key any)         { delete(t.items, key) }
func (t *middlewareContext) AuthenticateAsync(scheme string) threading.TaskAny[authentication.IAuthenticateResult] {
	t.authenticateCalls++
	t.lastScheme = scheme
	if t.defaultTask != nil {
		return t.defaultTask
	}
	return threading.FromResult(t.defaultResult)
}
func (t *middlewareContext) SignInAsync(string, *security.ClaimsPrincipal) threading.Task {
	return threading.CompletedTask()
}
func (t *middlewareContext) SignOutAsync(string) threading.Task { return threading.CompletedTask() }
func (t *middlewareContext) ChallengeAsync(string) threading.Task {
	return threading.CompletedTask()
}

type middlewareBaseContext struct {
	abshttp.IHttpContext
	features *features.FeatureCollection
	items    map[any]any
	request  abshttp.IHttpRequest
	response *middlewareResponse
	services core.IServiceProvider
}

func (t *middlewareBaseContext) Request() abshttp.IHttpRequest   { return t.request }
func (t *middlewareBaseContext) Response() abshttp.IHttpResponse { return t.response }
func (t *middlewareBaseContext) RequestServices() core.Property[core.IServiceProvider] {
	return core.PropertyFactory(func() core.IServiceProvider { return t.services }, func(core.IServiceProvider) {})
}
func (t *middlewareBaseContext) Features() features.IFeatureCollection { return t.features }
func (t *middlewareBaseContext) Items() map[any]any                    { return t.items }
func (t *middlewareBaseContext) GetItem(key any) (any, bool) {
	value, ok := t.items[key]
	return value, ok
}
func (t *middlewareBaseContext) SetItem(key any, value any) { t.items[key] = value }
func (t *middlewareBaseContext) RemoveItem(key any)         { delete(t.items, key) }

type middlewareRequest struct {
	abshttp.IHttpRequest
	path     string
	pathBase string
}

func (t *middlewareRequest) Path() core.Property[string] {
	return core.PropertyFactory(func() string { return t.path }, func(value string) { t.path = value })
}
func (t *middlewareRequest) PathBase() core.Property[string] {
	return core.PropertyFactory(func() string { return t.pathBase }, func(value string) { t.pathBase = value })
}

type middlewareResponse struct {
	abshttp.IHttpResponse
	statusCode int
}

func (t *middlewareResponse) StatusCode() core.Property[int] {
	return core.PropertyFactory(func() int { return t.statusCode }, func(value int) { t.statusCode = value })
}
func (t *middlewareResponse) CompleteAsync() threading.Task { return threading.CompletedTask() }

func newMiddlewareContext(handlers authentication.IAuthenticationHandlerProvider) *middlewareContext {
	collection := core.New[*features.FeatureCollection]()
	return &middlewareContext{
		features: collection,
		items:    map[any]any{},
		request:  &middlewareRequest{path: "/secure", pathBase: "/app"},
		response: &middlewareResponse{},
		services: &middlewareServiceProvider{handlers: handlers},
	}
}

func newMiddlewareBaseContext(handlers authentication.IAuthenticationHandlerProvider) *middlewareBaseContext {
	collection := core.New[*features.FeatureCollection]()
	return &middlewareBaseContext{
		features: collection,
		items:    map[any]any{},
		request:  &middlewareRequest{path: "/secure", pathBase: "/app"},
		response: &middlewareResponse{},
		services: &middlewareServiceProvider{handlers: handlers},
	}
}

func middlewareScheme(name string) *authentication.Scheme {
	return core.New[*authentication.Scheme](name, name, core.TypeOf[*middlewareHandler]())
}

func waitForAuthenticationTask(t *testing.T, task threading.Task) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		task.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("authentication middleware required an available work pool worker")
	}
}
