package authentication

import (
	"testing"

	abshttp "github.com/go-netcore/abs/http"
	"github.com/go-netcore/abs/http/features"
	"github.com/go-netcore/abs/security"
	"github.com/go-netcore/abs/security/authentication"
	"github.com/go-netcore/core"
	"github.com/go-netcore/core/threading"
	"github.com/go-netcore/ginject"
	httpimpl "github.com/go-netcore/http"
)

func TestDefaultAuthenticationHttpContextDelegatesToService(t *testing.T) {
	service := &defaultContextService{}
	provider := defaultContextProvider(t, service)
	collection := defaultContextFeatures(provider)

	context := core.New[*DefaultAuthenticationHttpContext](collection)
	if context.Features() != collection {
		t.Fatal("context did not use the supplied feature collection")
	}

	result := context.AuthenticateAsync("Bearer").Result()
	if result == nil || !result.Succeeded() || service.authenticateScheme != "Bearer" {
		t.Fatalf("authenticate scheme=%q result=%#v", service.authenticateScheme, result)
	}
	context.SignInAsync("sign-in", defaultContextPrincipal()).Wait()
	if service.signInScheme != "sign-in" || service.principal == nil {
		t.Fatalf("sign-in scheme=%q principal=%#v", service.signInScheme, service.principal)
	}
	context.SignOutAsync("sign-out").Wait()
	if service.signOutScheme != "sign-out" {
		t.Fatalf("sign-out scheme=%q", service.signOutScheme)
	}
	context.ChallengeAsync("challenge").Wait()
	if service.challengeScheme != "challenge" {
		t.Fatalf("challenge scheme=%q", service.challengeScheme)
	}
}

func TestDefaultAuthenticationHttpContextWrapsExistingContext(t *testing.T) {
	service := &defaultContextService{}
	provider := defaultContextProvider(t, service)
	collection := defaultContextFeatures(provider)

	inner := core.New[httpimpl.DefaultHttpContext](collection)
	context := core.New[*DefaultAuthenticationHttpContext](inner)
	if context.Request() != inner.Request() || context.Features() != inner.Features() {
		t.Fatal("wrapped context did not retain the inner HTTP state")
	}
	if !context.AuthenticateAsync("").Result().Succeeded() {
		t.Fatal("wrapped context did not delegate authentication")
	}
}

func TestDefaultHttpContextFactoryCreatesAuthenticationContext(t *testing.T) {
	collection := core.New[*features.FeatureCollection]()
	context := (&DefaultHttpContextFactory{}).Create(collection)
	if context == nil || context.Features() != collection {
		t.Fatal("factory did not create a context with the supplied features")
	}
	if _, ok := context.(*DefaultAuthenticationHttpContext); !ok {
		t.Fatalf("factory returned %T", context)
	}
}

func defaultContextProvider(t *testing.T, service authentication.IAuthenticationService) core.IServiceProvider {
	t.Helper()
	services := core.New[*ginject.ServiceCollection]()
	services.AddsSingletonByInstance(core.TypeOf[authentication.IAuthenticationService](), service)
	return services.BuildServiceProvider(nil)
}

func defaultContextFeatures(provider core.IServiceProvider) *features.FeatureCollection {
	collection := core.New[*features.FeatureCollection]()
	features.Set[features.IServiceProviderFeature](&defaultContextProviderFeature{provider: provider}, collection)
	return collection
}

type defaultContextProviderFeature struct {
	provider core.IServiceProvider
}

func (t *defaultContextProviderFeature) RequestServices() core.Property[core.IServiceProvider] {
	return core.PropertyFactory(func() core.IServiceProvider { return t.provider }, func(provider core.IServiceProvider) {
		t.provider = provider
	})
}

type defaultContextService struct {
	authenticateScheme string
	signInScheme       string
	signOutScheme      string
	challengeScheme    string
	principal          *security.ClaimsPrincipal
}

func (t *defaultContextService) AuthenticateAsync(_ abshttp.IHttpContext, scheme string) threading.TaskAny[authentication.IAuthenticateResult] {
	t.authenticateScheme = scheme
	user := defaultContextPrincipal()
	return threading.FromResult[authentication.IAuthenticateResult](Success(&fakeTicket{principal: user, scheme: scheme}))
}
func (t *defaultContextService) ChallengeAsync(_ abshttp.IHttpContext, scheme string) threading.Task {
	t.challengeScheme = scheme
	return threading.CompletedTask()
}
func (t *defaultContextService) ForbidAsync(abshttp.IHttpContext, string) threading.Task {
	return threading.CompletedTask()
}
func (t *defaultContextService) SignInAsync(_ abshttp.IHttpContext, scheme string, principal *security.ClaimsPrincipal) threading.Task {
	t.signInScheme = scheme
	t.principal = principal
	return threading.CompletedTask()
}
func (t *defaultContextService) SignOutAsync(_ abshttp.IHttpContext, scheme string) threading.Task {
	t.signOutScheme = scheme
	return threading.CompletedTask()
}

func defaultContextPrincipal() *security.ClaimsPrincipal {
	return testPrincipal()
}
