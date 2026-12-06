package jwt

import (
	"testing"
	"time"

	"github.com/go-netcore/abs/security"
	"github.com/go-netcore/abs/security/claimTypes"
	"github.com/go-netcore/core"
	"github.com/go-netcore/core/collection"
	"github.com/go-netcore/security/jwt/jwtClaimNames"
)

func TestBearerHandlerMapsInboundClaims(t *testing.T) {
	options := testBearerOptions()
	tokenHandler := &SecurityTokenHandler{}
	encoded, err := tokenHandler.GenerateWithError(testSecurityToken([]*security.Claim{
		core.New[*security.Claim](jwtClaimNames.Name, "alice"),
		core.New[*security.Claim](jwtClaimNames.Sub, "42"),
		core.New[*security.Claim](jwtClaimNames.PreferredUserName, "alice2"),
		core.New[*security.Claim](jwtClaimNames.Role, "admin"),
		core.New[*security.Claim](jwtClaimNames.Roles, "editor"),
		core.New[*security.Claim](jwtClaimNames.Email, "alice@example.com"),
	}, time.Hour), options)
	if err != nil {
		t.Fatalf("GenerateWithError() error = %v", err)
	}

	handler := testBearerHandler(options, nil)
	ctx := &fakeHTTPContext{request: &fakeHTTPRequest{authorization: "Bearer " + encoded}}
	result := handler.AuthenticateAsync(ctx).Result()
	if result == nil || !result.Succeeded() {
		t.Fatalf("authenticate result = %#v", result)
	}
	principal := result.Principal().Get()
	claims := collection.ToList(principal.Claims()).ToArray()

	assertClaimValue(t, claims, claimTypes.Name, "alice")
	assertClaimValue(t, claims, claimTypes.Subject, "42")
	assertClaimValue(t, claims, claimTypes.PreferredUserName, "alice2")
	assertClaimValue(t, claims, claimTypes.Email, "alice@example.com")
	assertClaimValue(t, claims, claimTypes.Role, "admin")
	assertClaimValue(t, claims, claimTypes.Role, "editor")
	assertClaimValue(t, claims, jwtClaimNames.Name, "alice")
	if principal.Identity().Name() != "alice" {
		t.Fatalf("Name() = %q, want alice", principal.Identity().Name())
	}
	if !principal.IsInRole("admin") || !principal.IsInRole("editor") {
		t.Fatal("mapped role claims were not recognized")
	}
}

func TestBearerHandlerCanDisableInboundClaimMapping(t *testing.T) {
	options := testBearerOptions()
	options.MapInboundClaims = false
	tokenHandler := &SecurityTokenHandler{}
	encoded, err := tokenHandler.GenerateWithError(testSecurityToken([]*security.Claim{
		core.New[*security.Claim](jwtClaimNames.Name, "alice"),
		core.New[*security.Claim](jwtClaimNames.Role, "admin"),
	}, time.Hour), options)
	if err != nil {
		t.Fatalf("GenerateWithError() error = %v", err)
	}

	handler := testBearerHandler(options, nil)
	ctx := &fakeHTTPContext{request: &fakeHTTPRequest{authorization: "Bearer " + encoded}}
	result := handler.AuthenticateAsync(ctx).Result()
	if result == nil || !result.Succeeded() {
		t.Fatalf("authenticate result = %#v", result)
	}
	principal := result.Principal().Get()
	claims := collection.ToList(principal.Claims()).ToArray()
	assertClaimValue(t, claims, jwtClaimNames.Name, "alice")
	assertClaimValue(t, claims, jwtClaimNames.Role, "admin")
	if claimValueOf(claims, claimTypes.Name) != "" || claimValueOf(claims, claimTypes.Role) != "" {
		t.Fatal("inbound canonical claims were produced while mapping was disabled")
	}
	if principal.Identity().Name() != "alice" || !principal.IsInRole("admin") {
		t.Fatal("raw JWT compatibility resolution failed")
	}
}

func TestBearerHandlerCanDropRawClaimsAfterMapping(t *testing.T) {
	options := testBearerOptions()
	options.PreserveRawClaims = false
	tokenHandler := &SecurityTokenHandler{}
	encoded, err := tokenHandler.GenerateWithError(testSecurityToken([]*security.Claim{
		core.New[*security.Claim](jwtClaimNames.Name, "alice"),
		core.New[*security.Claim](jwtClaimNames.Sub, "42"),
	}, time.Hour), options)
	if err != nil {
		t.Fatalf("GenerateWithError() error = %v", err)
	}

	handler := testBearerHandler(options, nil)
	ctx := &fakeHTTPContext{request: &fakeHTTPRequest{authorization: "Bearer " + encoded}}
	result := handler.AuthenticateAsync(ctx).Result()
	if result == nil || !result.Succeeded() {
		t.Fatalf("authenticate result = %#v", result)
	}
	claims := collection.ToList(result.Principal().Get().Claims()).ToArray()
	assertClaimValue(t, claims, claimTypes.Name, "alice")
	assertClaimValue(t, claims, claimTypes.Subject, "42")
	if claimValueOf(claims, jwtClaimNames.Name) != "" || claimValueOf(claims, jwtClaimNames.Sub) != "" {
		t.Fatal("raw JWT claims were retained after mapping")
	}
}

func TestBearerHandlerMapsSubjectWithoutUsingItAsName(t *testing.T) {
	options := testBearerOptions()
	tokenHandler := &SecurityTokenHandler{}
	encoded, err := tokenHandler.GenerateWithError(testSecurityToken([]*security.Claim{
		core.New[*security.Claim](jwtClaimNames.Sub, "42"),
	}, time.Hour), options)
	if err != nil {
		t.Fatalf("GenerateWithError() error = %v", err)
	}

	handler := testBearerHandler(options, nil)
	ctx := &fakeHTTPContext{request: &fakeHTTPRequest{authorization: "Bearer " + encoded}}
	result := handler.AuthenticateAsync(ctx).Result()
	if result == nil || !result.Succeeded() {
		t.Fatalf("authenticate result = %#v", result)
	}
	principal := result.Principal().Get()
	claims := collection.ToList(principal.Claims()).ToArray()
	assertClaimValue(t, claims, claimTypes.Subject, "42")
	if principal.Identity().Name() != "" {
		t.Fatalf("Name() = %q, want empty", principal.Identity().Name())
	}
}

func TestGenerateMultipleClaimsOfSameType(t *testing.T) {
	options := testBearerOptions()
	handler := &SecurityTokenHandler{}
	encoded, err := handler.GenerateWithError(testSecurityToken([]*security.Claim{
		core.New[*security.Claim](jwtClaimNames.Role, "admin"),
		core.New[*security.Claim](jwtClaimNames.Role, "editor"),
	}, time.Hour), options)
	if err != nil {
		t.Fatalf("GenerateWithError() error = %v", err)
	}
	validated, err := handler.ValidateWithOptions(encoded, options)
	if err != nil {
		t.Fatalf("ValidateWithOptions() error = %v", err)
	}
	values, ok := validated.Payload()[jwtClaimNames.Role].([]any)
	if !ok || len(values) != 2 || values[0] != "admin" || values[1] != "editor" {
		t.Fatalf("role payload = %#v, want [admin editor]", validated.Payload()[jwtClaimNames.Role])
	}
}

func assertClaimValue(t *testing.T, claims []*security.Claim, claimType string, want string) {
	t.Helper()
	for _, claim := range claims {
		if claim != nil && claim.Type() == claimType && claim.Value() == want {
			return
		}
	}
	t.Fatalf("claim %q does not contain %q", claimType, want)
}
