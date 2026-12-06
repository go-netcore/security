package internal

import (
	"errors"
	"testing"

	"github.com/go-netcore/abs/security"
	"github.com/go-netcore/abs/security/authentication"
	"github.com/go-netcore/abs/security/authorization"
	"github.com/go-netcore/abs/security/claimTypes"
	"github.com/go-netcore/core"
	"github.com/go-netcore/core/collection"
	"github.com/go-netcore/core/threading"
)

func TestEmptyPolicySucceeds(t *testing.T) {
	policy := core.New[*AuthorizationPolicyBuilder]().Build()
	context := authorizationContext(principal())
	policy.Handler()(context).Wait()
	if !context.Succeeded() {
		t.Fatal("empty policy did not succeed")
	}
}

func TestAuthenticatedRequirement(t *testing.T) {
	tests := []struct {
		name        string
		user        *security.ClaimsPrincipal
		wantSuccess bool
	}{
		{name: "authenticated", user: principal(), wantSuccess: true},
		{name: "anonymous", user: &security.ClaimsPrincipal{}, wantSuccess: false},
		{name: "nil user", user: nil, wantSuccess: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			context := authorizationContext(test.user)
			core.New[*AuthenticatedRequirement]().HandleAsync(context).Wait()
			if context.Succeeded() != test.wantSuccess {
				t.Fatalf("Succeeded() = %v, want %v", context.Succeeded(), test.wantSuccess)
			}
		})
	}
}

func TestPolicyRequirements(t *testing.T) {
	user := principal(
		core.New[*security.Claim]("name", "admin"),
		core.New[*security.Claim](claimTypes.Role, "administrator"),
		core.New[*security.Claim]("department", "security"),
	)
	tests := []struct {
		name    string
		build   func(*AuthorizationPolicyBuilder)
		user    *security.ClaimsPrincipal
		success bool
	}{
		{name: "user name", build: func(builder *AuthorizationPolicyBuilder) { builder.RequireUserName("admin") }, user: user, success: true},
		{name: "wrong user name", build: func(builder *AuthorizationPolicyBuilder) { builder.RequireUserName("other") }, user: user},
		{name: "role", build: func(builder *AuthorizationPolicyBuilder) { builder.RequireRoleClaim("administrator") }, user: user, success: true},
		{name: "wrong role", build: func(builder *AuthorizationPolicyBuilder) { builder.RequireRoleClaim("viewer") }, user: user},
		{name: "claim", build: func(builder *AuthorizationPolicyBuilder) { builder.RequireClaim("department", "security") }, user: user, success: true},
		{name: "claim wrong value", build: func(builder *AuthorizationPolicyBuilder) { builder.RequireClaim("department", "finance") }, user: user},
		{name: "nil user", build: func(builder *AuthorizationPolicyBuilder) { builder.RequireClaim("department") }, user: nil},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			builder := core.New[*AuthorizationPolicyBuilder]()
			test.build(builder)
			context := authorizationContext(test.user)
			builder.Build().Handler()(context).Wait()
			if context.Succeeded() != test.success {
				t.Fatalf("Succeeded() = %v, want %v; reasons = %v", context.Succeeded(), test.success, context.Reasons())
			}
		})
	}
}

func TestPolicyBuilderRejectsInvalidRequirements(t *testing.T) {
	builder := core.New[*AuthorizationPolicyBuilder]()
	assertPanic(t, func() { builder.AddRequirement(nil) })
	assertPanic(t, func() { builder.RequireClaim("") })
	assertPanic(t, func() { builder.RequireRoleClaim() })
	assertPanic(t, func() { builder.RequireUserName("") })
}

func TestRoleRequirementUsesConfiguredRoleClaimType(t *testing.T) {
	identity := core.New[*security.ClaimsIdentity](collection.AsEnumerable(
		core.New[*security.Claim]("groups", "administrator"),
		core.New[*security.Claim]("role", "viewer"),
	), "JWT", claimTypes.Name, "groups")
	user := core.New[*security.ClaimsPrincipal](identity)

	builder := core.New[*AuthorizationPolicyBuilder]()
	builder.RequireRoleClaim("administrator")
	context := authorizationContext(user)
	builder.Build().Handler()(context).Wait()
	if !context.Succeeded() {
		t.Fatalf("configured role claim did not authorize: %v", context.Reasons())
	}

	builder = core.New[*AuthorizationPolicyBuilder]()
	builder.RequireRoleClaim("viewer")
	context = authorizationContext(user)
	builder.Build().Handler()(context).Wait()
	if context.Succeeded() {
		t.Fatal("role claim outside the configured role claim type was accepted")
	}
}

func TestPolicyRequirementFailureIsFailClosed(t *testing.T) {
	builder := core.New[*AuthorizationPolicyBuilder]()
	builder.AddRequirement(&authorizationTestRequirement{successBeforeFailure: true})
	context := authorizationContext(principal())
	nextCalled := false
	builder.Build().Handler()(context).Wait()

	if nextCalled || !context.Failed() || context.Succeeded() || context.Reasons() == nil {
		t.Fatalf("next=%v failed=%v succeeded=%v reasons=%v", nextCalled, context.Failed(), context.Succeeded(), context.Reasons())
	}
}

func TestPolicyRequirementSynchronousPanicIsFailClosed(t *testing.T) {
	builder := core.New[*AuthorizationPolicyBuilder]()
	builder.AddRequirement(&authorizationPanicRequirement{})
	context := authorizationContext(principal())
	builder.Build().Handler()(context).Wait()

	if !context.Failed() || context.Succeeded() || context.Reasons() == nil {
		t.Fatalf("failed=%v succeeded=%v reasons=%v", context.Failed(), context.Succeeded(), context.Reasons())
	}
}

func TestAuthorizationServiceFailsClosedForUnknownPolicy(t *testing.T) {
	service := &AuthorizationService{_policies: &testPolicyProvider{}}
	context := authorizationContext(principal())
	context._typ = 2
	context._name = "missing"
	result := successResult(principal())
	service.AuthorizeAsync(context, result).Wait()
	if !context.Failed() || context.Reasons() == nil {
		t.Fatal("unknown policy did not fail closed")
	}
}

func TestHandlerContextRecordsFailures(t *testing.T) {
	context := &HandlerContext{_fail: true}
	context.Fail(errors.New("first"))
	context.Fail(errors.New("second"))
	if context.Succeeded() || context.Reasons() == nil {
		t.Fatal("failure state was not recorded")
	}
	context.Succeed()
	if !context.Succeeded() || context.Failed() {
		t.Fatal("success state was not recorded")
	}
}

func authorizationContext(user *security.ClaimsPrincipal) *HandlerContext {
	return &HandlerContext{_user: user, _fail: true}
}

func principal(claims ...*security.Claim) *security.ClaimsPrincipal {
	identity := core.New[*security.ClaimsIdentity](collection.AsEnumerable(claims...), "JWT")
	result := core.New[*security.ClaimsPrincipal](identity)
	return result
}

func successResult(user *security.ClaimsPrincipal) *testAuthenticateResult {
	ticket := &testAuthenticationTicket{principal: user, scheme: "Bearer"}
	return &testAuthenticateResult{ticket: ticket, principal: user}
}

func assertPanic(t *testing.T, action func()) {
	t.Helper()
	defer func() {
		if recover() == nil {
			t.Fatal("expected panic")
		}
	}()
	action()
}

type testPolicyProvider struct{}

func (t *testPolicyProvider) GetPolicy(uint, string) authorization.IAuthorizationPolicy { return nil }

type authorizationTestRequirement struct {
	successBeforeFailure bool
}

type authorizationPanicRequirement struct{}

func (t *authorizationPanicRequirement) HandleAsync(authorization.IAuthorizationHandleContext) threading.Task {
	panic("synchronous requirement failure")
}

func (t *authorizationTestRequirement) HandleAsync(context authorization.IAuthorizationHandleContext) threading.Task {
	if t.successBeforeFailure {
		context.Succeed()
	}
	task := threading.NewTask(func(...any) {
		panic("requirement failed")
	})
	task.Catch(func(error) {})
	task.Start(nil)
	return task
}

type testAuthenticationTicket struct {
	principal *security.ClaimsPrincipal
	scheme    string
}

func (t *testAuthenticationTicket) Principal() *security.ClaimsPrincipal { return t.principal }
func (t *testAuthenticationTicket) AuthenticationScheme() string         { return t.scheme }

type testAuthenticateResult struct {
	ticket    *testAuthenticationTicket
	principal *security.ClaimsPrincipal
}

func (t *testAuthenticateResult) Ticket() core.Property[authentication.IAuthenticationTicket] {
	return identityProperty[authentication.IAuthenticationTicket](t.ticket)
}
func (t *testAuthenticateResult) Principal() core.Property[*security.ClaimsPrincipal] {
	return identityProperty[*security.ClaimsPrincipal](t.principal)
}
func (t *testAuthenticateResult) None() core.Property[bool] { return identityProperty[bool](false) }
func (t *testAuthenticateResult) Succeeded() bool           { return t.ticket != nil }
func (t *testAuthenticateResult) Failure() core.Property[error] {
	return identityProperty[error](nil)
}

func identityProperty[T any](value T) core.Property[T] {
	return core.PropertyFactory(func() T { return value }, func(T) {})
}
