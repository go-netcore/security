package authorization

import (
	"testing"

	"github.com/go-netcore/abs/security"
	"github.com/go-netcore/core"
	"github.com/go-netcore/core/collection"
	"github.com/go-netcore/security/authorization/internal"
)

func TestDefaultAuthorizationPolicies(t *testing.T) {
	options := core.New[*Options]()
	if options.AnonymousPolicy() == nil || options.DefaultPolicy() == nil {
		t.Fatal("default policies were not initialized")
	}

	anonymous := contextForPolicy(0, "")
	options.AnonymousPolicy().Handler()(anonymous).Wait()
	if !anonymous.Succeeded() {
		t.Fatal("anonymous policy did not succeed")
	}

	unauthenticated := contextForPolicy(1, "")
	options.DefaultPolicy().Handler()(unauthenticated).Wait()
	if unauthenticated.Succeeded() {
		t.Fatal("default policy accepted an unauthenticated user")
	}

	authenticated := contextForPolicy(1, "")
	authenticatedUser := authorizationTestPrincipal()
	authenticated = core.New[*internal.HandlerContext](uint(1), "", authenticatedUser)
	options.DefaultPolicy().Handler()(authenticated).Wait()
	if !authenticated.Succeeded() {
		t.Fatal("default policy rejected an authenticated user")
	}
}

func TestAuthorizationOptionsRejectInvalidPolicies(t *testing.T) {
	options := core.New[*Options]()
	options.AddPolicy("custom", func(policy IAuthorizationPolicyBuilder) {
		policy.RequireAuthenticatedUser()
	})
	if options.Policy("custom") == nil {
		t.Fatal("custom policy was not registered")
	}
	assertAuthorizationPanic(t, func() {
		options.AddPolicy("custom", func(IAuthorizationPolicyBuilder) {})
	})
	assertAuthorizationPanic(t, func() { options.AddPolicy("", func(IAuthorizationPolicyBuilder) {}) })
	assertAuthorizationPanic(t, func() { options.AddPolicy("other", nil) })

	policies := options.Policies()
	delete(policies, "custom")
	if options.Policy("custom") == nil {
		t.Fatal("Policies() exposed the internal map")
	}
}

func TestPolicyProviderRejectsUnknownPolicy(t *testing.T) {
	options := core.New[*Options]()
	provider := &authorizationPolicyProvider{_options: options}
	if provider.GetPolicy(2, "missing") != nil {
		t.Fatal("unknown policy was resolved")
	}
	if provider.GetPolicy(0, "") != options.AnonymousPolicy() {
		t.Fatal("anonymous policy was not resolved")
	}
}

func contextForPolicy(typ uint, policy string) *internal.HandlerContext {
	context := core.New[*internal.HandlerContext](typ, policy, (*security.ClaimsPrincipal)(nil))
	return context
}

func authorizationTestPrincipal() *security.ClaimsPrincipal {
	identity := core.New[*security.ClaimsIdentity](collection.AsEnumerable(core.New[*security.Claim]("name", "alice")), "JWT")
	principal := core.New[*security.ClaimsPrincipal](identity)
	return principal
}

func assertAuthorizationPanic(t *testing.T, action func()) {
	t.Helper()
	defer func() {
		if recover() == nil {
			t.Fatal("expected panic")
		}
	}()
	action()
}

func TestAuthorizationPolicyProviderMissingConfiguration(t *testing.T) {
	provider := &authorizationPolicyProvider{}
	provider.Ctor_(nil)
	if provider.GetPolicy(2, "missing") != nil {
		t.Fatal("provider without options resolved a policy")
	}
	var nilProvider *authorizationPolicyProvider
	if nilProvider.GetPolicy(2, "missing") != nil {
		t.Fatal("nil provider resolved a policy")
	}
}
