package jwt

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/go-netcore/abs/security"
	"github.com/go-netcore/core"
	"github.com/go-netcore/core/threading"
	"github.com/go-netcore/security/jwt/jwtClaimNames"
)

func TestSigningCredentialsAlgorithms(t *testing.T) {
	credentials := &SigningCredentials{_key: testSigningKey, _algorithm: HmacSha256}
	signature, err := credentials.signature("header.payload")
	if err != nil {
		t.Fatalf("HS256 signature error = %v", err)
	}
	decoded, err := base64.RawURLEncoding.DecodeString(signature)
	if err != nil || len(decoded) != sha256.Size {
		t.Fatalf("HS256 signature length=%d error=%v", len(decoded), err)
	}
	mac := hmac.New(sha256.New, []byte(testSigningKey))
	_, _ = mac.Write([]byte("header.payload"))
	if signature != base64.RawURLEncoding.EncodeToString(mac.Sum(nil)) {
		t.Fatal("HS256 signature does not match the expected HMAC")
	}

	for _, algorithm := range []Algorithms{EcdsaSha256, Algorithms("unknown")} {
		invalid := &SigningCredentials{_key: testSigningKey, _algorithm: algorithm}
		if _, err := invalid.signature("header.payload"); err == nil {
			t.Fatalf("algorithm %q was accepted", algorithm)
		}
	}
}

func TestSecurityTokenSignatureWithError(t *testing.T) {
	if _, err := (&SecurityToken{}).SignatureWithError("data"); err == nil {
		t.Fatal("missing signing credentials did not fail")
	}
	token := testSecurityToken(nil, time.Hour)
	if _, err := token.SignatureWithError("data"); err != nil {
		t.Fatalf("valid signature returned error = %v", err)
	}
	token._signingCredentials._algorithm = EcdsaSha256
	if _, err := token.SignatureWithError("data"); err == nil {
		t.Fatal("unsupported algorithm did not fail")
	}
}

func TestSecurityTokenClaimsDecodesPayload(t *testing.T) {
	token := &SecurityToken{}
	token._payload = base64.RawURLEncoding.EncodeToString([]byte(`{"name":"alice"}`))
	token._header = base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256"}`))
	token.claims()
	if len(token._claims) != 1 || token._claims[0].Type() != "name" || token._claims[0].Value() != "alice" {
		t.Fatalf("decoded claims = %#v", token._claims)
	}
}

func TestBearerEventsNormalizeNilTasks(t *testing.T) {
	events := &BearerEvents{
		OnAuthenticationFailed: func(*FailedContext) threading.Task { return nil },
		OnForbidden:            func(*ForbiddenContext) threading.Task { return nil },
		OnMessageReceived:      func(*MessageReceivedContext) threading.Task { return nil },
		OnTokenValidated:       func(*TokenValidatedContext) threading.Task { return nil },
		OnChallenge:            func(*ChallengeContext) threading.Task { return nil },
	}
	if events.AuthenticationFailed(&FailedContext{}) == nil ||
		events.Forbidden(&ForbiddenContext{}) == nil ||
		events.MessageReceived(&MessageReceivedContext{}) == nil ||
		events.TokenValidated(&TokenValidatedContext{}) == nil ||
		events.Challenge(&ChallengeContext{}) == nil {
		t.Fatal("nil event task was not normalized")
	}
}

func TestSecurityTokenHandlerOptionsSnapshot(t *testing.T) {
	options := testBearerOptions()
	handler := core.New[*SecurityTokenHandler](jwtTestOptions{value: options})
	snapshot := handler.Options().Get()
	snapshot.TokenValidationParameters.IssuerSigningKey = "changed"
	if handler.Options().Get().TokenValidationParameters.IssuerSigningKey != testSigningKey {
		t.Fatal("Options() exposed the internal validation parameters")
	}

	handler.CtorOptions(nil)
	if handler.Options().Get().TokenValidationParameters == nil {
		t.Fatal("nil options unexpectedly cleared the existing configuration")
	}
}

func TestSecurityTokenHandlerLegacyGenerateAndValidate(t *testing.T) {
	options := testBearerOptions()
	handler := core.New[*SecurityTokenHandler](jwtTestOptions{value: options})
	token := testSecurityToken([]*security.Claim{core.New[*security.Claim](jwtClaimNames.Name, "alice")}, time.Hour)
	encoded := handler.Generate(token)
	validated, err := handler.Validate("Bearer " + encoded)
	if err != nil {
		t.Fatalf("Validate() error = %v", err)
	}
	if claimValueOf(validated.Claims(), jwtClaimNames.Name) != "alice" {
		t.Fatalf("validated claims = %#v", validated.Claims())
	}
}

func TestGenerateRejectsOversizedAndEmptyClaims(t *testing.T) {
	options := testBearerOptions()
	handler := &SecurityTokenHandler{}
	if _, err := handler.GenerateWithError(testSecurityToken([]*security.Claim{
		core.New[*security.Claim]("name", strings.Repeat("x", maxClaimValueSize+1)),
	}, time.Hour), options); err == nil {
		t.Fatal("oversized claim was accepted")
	}
	if _, err := handler.GenerateWithError(testSecurityToken([]*security.Claim{
		core.New[*security.Claim]("", "value"),
	}, time.Hour), options); err == nil {
		t.Fatal("empty claim type was accepted")
	}
	claims := make([]*security.Claim, 0, maxClaimCount+1)
	for index := 0; index <= maxClaimCount; index++ {
		claims = append(claims, core.New[*security.Claim]("claim-"+string(rune(index)), "value"))
	}
	if _, err := handler.GenerateWithError(testSecurityToken(claims, time.Hour), options); err == nil {
		t.Fatal("too many claims were accepted")
	}
}

func TestValidateRejectsClaimLimitsAndInvalidAudience(t *testing.T) {
	options := testBearerOptions()
	handler := &SecurityTokenHandler{}
	now := time.Now().Unix()
	claims := make(map[string]any, maxClaimCount+3)
	for index := 0; index < maxClaimCount+1; index++ {
		claims["claim-"+string(rune(index))] = "value"
	}
	claims[jwtClaimNames.Iss] = "issuer"
	claims[jwtClaimNames.Aud] = "audience"
	claims[jwtClaimNames.Exp] = now + 3600
	if _, err := handler.ValidateWithOptions(rawToken(map[string]any{"alg": "HS256", "typ": "JWT"}, claims, testSigningKey), options); err == nil {
		t.Fatal("token with too many claims was accepted")
	}

	invalidAudience := validPayload()
	invalidAudience[jwtClaimNames.Aud] = map[string]any{"value": "audience"}
	if _, err := handler.ValidateWithOptions(rawToken(map[string]any{"alg": "HS256", "typ": "JWT"}, invalidAudience, testSigningKey), options); err == nil {
		t.Fatal("invalid audience type was accepted")
	}
}

func TestBearerHandlerUninitializedFailsClosed(t *testing.T) {
	result := (&BearerHandler{}).AuthenticateAsync(&fakeHTTPContext{}).Result()
	if result == nil || result.Succeeded() || result.Failure().Get() == nil {
		t.Fatalf("uninitialized handler result = %#v", result)
	}
}

func TestBearerEventsValueTypeIsSupported(t *testing.T) {
	options := testBearerOptions()
	tokenHandler := &SecurityTokenHandler{}
	encoded, err := tokenHandler.GenerateWithError(testSecurityToken(nil, time.Hour), options)
	if err != nil {
		t.Fatalf("GenerateWithError() error = %v", err)
	}
	handler := testBearerHandler(options, nil)
	called := false
	handler.Events = BearerEvents{OnMessageReceived: func(context *MessageReceivedContext) threading.Task {
		called = true
		context.Token = encoded
		return threading.CompletedTask()
	}}
	ctx := &fakeHTTPContext{request: &fakeHTTPRequest{}}
	result := handler.AuthenticateAsync(ctx).Result()
	if !called || result == nil || !result.Succeeded() {
		t.Fatalf("value event called=%v result=%#v", called, result)
	}
}

func TestJWTConfigurationRejectsDisabledKeyValidation(t *testing.T) {
	options := testBearerOptions()
	options.TokenValidationParameters.ValidateIssuerSigningKey = false
	serialized := rawToken(map[string]any{"alg": "HS256", "typ": "JWT"}, validPayload(), testSigningKey)

	_, err := (&SecurityTokenHandler{}).ValidateWithOptions(serialized, options)
	if err == nil || !strings.Contains(err.Error(), "cannot be disabled") {
		t.Fatalf("error = %v", err)
	}
}

func TestJWTConfigurationRejectsWeakHMACKey(t *testing.T) {
	options := testBearerOptions()
	options.TokenValidationParameters.IssuerSigningKey = "too-short"
	serialized := rawToken(map[string]any{"alg": "HS256", "typ": "JWT"}, validPayload(), "too-short")
	_, err := (&SecurityTokenHandler{}).ValidateWithOptions(serialized, options)
	if err == nil || !strings.Contains(err.Error(), "at least 32 bytes") {
		t.Fatalf("validate error = %v", err)
	}

	token := testSecurityToken(nil, time.Hour)
	token._signingCredentials._key = "too-short"
	_, err = (&SecurityTokenHandler{}).GenerateWithError(token, options)
	if err == nil || !strings.Contains(err.Error(), "at least 32 bytes") {
		t.Fatalf("generate error = %v", err)
	}
}

func TestSecurityTokenValidationConstructorDoesNotUseClockSkewAsLifetime(t *testing.T) {
	params := *testBearerOptions().TokenValidationParameters
	params.ClockSkew = time.Hour
	token := core.New[*SecurityToken](params, ([]*security.Claim)(nil), HmacSha256)
	if token._expires != 0 {
		t.Fatalf("expires = %v, want 0", token._expires)
	}

	_, err := (&SecurityTokenHandler{}).GenerateWithError(*token, testBearerOptions())
	if err == nil || !strings.Contains(err.Error(), "lifetime must be positive") {
		t.Fatalf("generate error = %v", err)
	}
}

type jwtTestOptions struct {
	value *BearerOptions
}

func (t jwtTestOptions) Value() *BearerOptions { return t.value }
