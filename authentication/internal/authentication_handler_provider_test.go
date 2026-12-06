package internal

import (
	"testing"

	abshttp "github.com/go-netcore/abs/http"
	"github.com/go-netcore/abs/security/authentication"
	"github.com/go-netcore/core"
	"github.com/go-netcore/core/collection"
	"github.com/go-netcore/core/threading"
)

func TestAuthenticationHandlerProviderResolvesAndCaches(t *testing.T) {
	handler := &handlerProviderTestHandler{}
	services := &handlerProviderTestServices{handler: handler}
	provider := core.New[*AuthenticationHandlerProvider]()
	provider.CtorSchemes(&handlerProviderTestSchemeProvider{scheme: handlerProviderTestScheme()})
	ctx := &handlerProviderTestContext{services: services}

	first := provider.GetHandlerAsync(ctx, "Test").Result()
	second := provider.GetHandlerAsync(ctx, "Test").Result()
	if first != handler || second != handler {
		t.Fatalf("resolved handlers = %#v/%#v", first, second)
	}
	if services.getCalls != 1 || handler.initialized != 1 {
		t.Fatalf("service calls=%d initialize calls=%d", services.getCalls, handler.initialized)
	}
}

func TestAuthenticationHandlerProviderCreatesWhenServiceIsMissing(t *testing.T) {
	created := &handlerProviderTestHandler{}
	services := &handlerProviderTestServices{created: created}
	provider := core.New[*AuthenticationHandlerProvider]()
	provider.CtorSchemes(&handlerProviderTestSchemeProvider{scheme: handlerProviderTestScheme()})
	ctx := &handlerProviderTestContext{services: services}

	handler := provider.GetHandlerAsync(ctx, "Test").Result()
	if handler != created || services.createCalls != 1 || created.initialized != 1 {
		t.Fatalf("handler=%#v create=%d initialized=%d", handler, services.createCalls, created.initialized)
	}
}

func TestAuthenticationHandlerProviderRejectsInvalidResolution(t *testing.T) {
	provider := core.New[*AuthenticationHandlerProvider]()
	provider.CtorSchemes(&handlerProviderTestSchemeProvider{scheme: handlerProviderTestScheme()})
	ctx := &handlerProviderTestContext{services: &handlerProviderTestServices{serviceValue: "not-a-handler"}}
	if handler := provider.GetHandlerAsync(ctx, "Test").Result(); handler != nil {
		t.Fatalf("invalid service resolved handler %#v", handler)
	}
	if handler := provider.GetHandlerAsync(&handlerProviderTestContext{}, "Test").Result(); handler != nil {
		t.Fatalf("missing request services resolved handler %#v", handler)
	}
}

type handlerProviderTestHandler struct {
	initialized int
}

func (t *handlerProviderTestHandler) Initialize(*authentication.Scheme) { t.initialized++ }
func (t *handlerProviderTestHandler) AuthenticateAsync(abshttp.IHttpContext) threading.TaskAny[authentication.IAuthenticateResult] {
	return threading.FromResult[authentication.IAuthenticateResult](nil)
}
func (t *handlerProviderTestHandler) ChallengeAsync(abshttp.IHttpContext) threading.Task {
	return threading.CompletedTask()
}
func (t *handlerProviderTestHandler) ForbidAsync(abshttp.IHttpContext) threading.Task {
	return threading.CompletedTask()
}

type handlerProviderTestServices struct {
	handler      authentication.IAuthenticationHandler
	created      authentication.IAuthenticationHandler
	serviceValue any
	getCalls     int
	createCalls  int
}

func (t *handlerProviderTestServices) GetService(core.Type) any {
	t.getCalls++
	if t.serviceValue != nil {
		return t.serviceValue
	}
	return t.handler
}
func (t *handlerProviderTestServices) GetRequiredService(typ core.Type) any { return t.GetService(typ) }
func (t *handlerProviderTestServices) CreateScope() core.IServiceScope      { return nil }
func (t *handlerProviderTestServices) CreateInstance(core.Type, ...any) any {
	t.createCalls++
	return t.created
}

type handlerProviderTestContext struct {
	abshttp.IHttpContext
	services core.IServiceProvider
}

func (t *handlerProviderTestContext) RequestServices() core.Property[core.IServiceProvider] {
	return core.PropertyFactory(func() core.IServiceProvider { return t.services }, func(provider core.IServiceProvider) {
		t.services = provider
	})
}

type handlerProviderTestSchemeProvider struct {
	scheme *authentication.Scheme
}

func (t *handlerProviderTestSchemeProvider) GetAllSchemesAsync() threading.TaskAny[collection.IList[*authentication.Scheme]] {
	return threading.FromResult[collection.IList[*authentication.Scheme]](&collection.List[*authentication.Scheme]{})
}
func (t *handlerProviderTestSchemeProvider) GetSchemeAsync(name string) threading.TaskAny[*authentication.Scheme] {
	if t.scheme != nil && t.scheme.Name() == name {
		return threading.FromResult(t.scheme)
	}
	return threading.FromResult[*authentication.Scheme](nil)
}
func (t *handlerProviderTestSchemeProvider) GetDefaultAuthenticateSchemeAsync() threading.TaskAny[*authentication.Scheme] {
	return threading.FromResult[*authentication.Scheme](nil)
}
func (t *handlerProviderTestSchemeProvider) GetDefaultChallengeSchemeAsync() threading.TaskAny[*authentication.Scheme] {
	return threading.FromResult[*authentication.Scheme](nil)
}
func (t *handlerProviderTestSchemeProvider) GetDefaultForbidSchemeAsync() threading.TaskAny[*authentication.Scheme] {
	return threading.FromResult[*authentication.Scheme](nil)
}
func (t *handlerProviderTestSchemeProvider) GetDefaultSignInSchemeAsync() threading.TaskAny[*authentication.Scheme] {
	return threading.FromResult[*authentication.Scheme](nil)
}
func (t *handlerProviderTestSchemeProvider) GetDefaultSignOutSchemeAsync() threading.TaskAny[*authentication.Scheme] {
	return threading.FromResult[*authentication.Scheme](nil)
}
func (t *handlerProviderTestSchemeProvider) AddScheme(*authentication.Scheme) {}
func (t *handlerProviderTestSchemeProvider) RemoveScheme(string)              {}
func (t *handlerProviderTestSchemeProvider) GetRequestHandlerSchemesAsync() threading.TaskAny[[]*authentication.Scheme] {
	return threading.FromResult([]*authentication.Scheme{})
}

func handlerProviderTestScheme() *authentication.Scheme {
	return core.New[*authentication.Scheme]("Test", "Test", core.TypeOf[*handlerProviderTestHandler]())
}
