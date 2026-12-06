package jwt

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-netcore/abs/security"
	"github.com/go-netcore/core"
	"github.com/go-netcore/security/jwt/jwtClaimNames"
)

const testSigningKey = "0123456789abcdef0123456789abcdef"

func TestGenerateAndValidateRoundTrip(t *testing.T) {
	options := testBearerOptions()
	handler := &SecurityTokenHandler{}
	token := testSecurityToken([]*security.Claim{
		core.New[*security.Claim](jwtClaimNames.Name, "alice"),
		core.New[*security.Claim](jwtClaimNames.Sub, "42"),
	}, time.Hour)

	encoded, err := handler.GenerateWithError(token, options)
	if err != nil {
		t.Fatalf("GenerateWithError() error = %v", err)
	}
	if strings.Count(encoded, ".") != 2 {
		t.Fatalf("generated token is not a three-segment JWT: %q", encoded)
	}

	validated, err := handler.ValidateWithOptions(encoded, options)
	if err != nil {
		t.Fatalf("ValidateWithOptions() error = %v", err)
	}
	if validated._issuer != "issuer" || validated._audience != "audience" {
		t.Fatalf("validated issuer/audience = %q/%q", validated._issuer, validated._audience)
	}
	if claimValue(validated.Claims(), jwtClaimNames.Name) != "alice" {
		t.Fatalf("validated name claim = %q", claimValue(validated.Claims(), jwtClaimNames.Name))
	}
	if claimValue(validated.Claims(), jwtClaimNames.Sub) != "42" {
		t.Fatalf("validated subject claim = %q", claimValue(validated.Claims(), jwtClaimNames.Sub))
	}
	if claimValue(validated.Claims(), jwtClaimNames.Iss) != "issuer" {
		t.Fatalf("validated issuer claim = %q", claimValue(validated.Claims(), jwtClaimNames.Iss))
	}
	if claimValue(validated.Claims(), jwtClaimNames.Aud) != "audience" {
		t.Fatalf("validated audience claim = %q", claimValue(validated.Claims(), jwtClaimNames.Aud))
	}
	if validated.Payload()[jwtClaimNames.Exp] == nil {
		t.Fatal("validated payload does not contain exp")
	}
}

func TestGenerateUsesNumericExpiration(t *testing.T) {
	options := testBearerOptions()
	handler := &SecurityTokenHandler{}
	encoded, err := handler.GenerateWithError(testSecurityToken(nil, time.Hour), options)
	if err != nil {
		t.Fatalf("GenerateWithError() error = %v", err)
	}
	parts := strings.Split(encoded, ".")
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	var payload map[string]any
	if err := json.Unmarshal(payloadBytes, &payload); err != nil {
		t.Fatalf("unmarshal payload: %v", err)
	}
	if _, ok := payload[jwtClaimNames.Exp].(float64); !ok {
		t.Fatalf("exp has type %T, want JSON number", payload[jwtClaimNames.Exp])
	}
}

func TestValidateRejectsMalformedAndUnsupportedTokens(t *testing.T) {
	options := testBearerOptions()
	handler := &SecurityTokenHandler{}
	valid, err := handler.GenerateWithError(testSecurityToken(nil, time.Hour), options)
	if err != nil {
		t.Fatalf("GenerateWithError() error = %v", err)
	}
	parts := strings.Split(valid, ".")
	parts[1] = base64.RawURLEncoding.EncodeToString([]byte(`{"name":"mallory","iss":"issuer","aud":"audience","exp":` + futureNumber() + `}`))
	tampered := strings.Join(parts, ".")

	tests := []struct {
		name  string
		token string
	}{
		{name: "empty", token: ""},
		{name: "missing segments", token: "a.b"},
		{name: "empty segment", token: "a..b"},
		{name: "tampered signature", token: tampered},
		{name: "invalid base64", token: "%%%%.e30.c2ln"},
		{name: "unsupported scheme", token: "Basic " + valid},
		{name: "alg none", token: rawToken(map[string]any{"alg": "none", "typ": "JWT"}, validPayload(), testSigningKey)},
		{name: "alg hs512", token: rawToken(map[string]any{"alg": "HS512", "typ": "JWT"}, validPayload(), testSigningKey)},
		{name: "invalid typ", token: rawToken(map[string]any{"alg": "HS256", "typ": "JWE"}, validPayload(), testSigningKey)},
		{name: "trailing json", token: rawTokenBytes(map[string]any{"alg": "HS256", "typ": "JWT"}, append(validPayloadBytes(), []byte(` {}`)...), testSigningKey)},
		{name: "oversized", token: strings.Repeat("a", maxTokenLength+1)},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := validateNoPanic(handler, test.token, options); err == nil {
				t.Fatal("ValidateWithOptions() accepted malformed token")
			}
		})
	}
}

func TestValidateLifetimeIssuerAndAudience(t *testing.T) {
	options := testBearerOptions()
	handler := &SecurityTokenHandler{}
	now := time.Now().Unix()

	tests := []struct {
		name    string
		payload map[string]any
		wantErr bool
	}{
		{
			name:    "valid",
			payload: map[string]any{"iss": "issuer", "aud": "audience", "exp": now + 3600},
		},
		{
			name:    "valid audience array",
			payload: map[string]any{"iss": "issuer", "aud": []any{"other", "audience"}, "exp": now + 3600},
		},
		{
			name:    "expired",
			payload: map[string]any{"iss": "issuer", "aud": "audience", "exp": now - 3600},
			wantErr: true,
		},
		{
			name:    "inside clock skew",
			payload: map[string]any{"iss": "issuer", "aud": "audience", "exp": now - 30},
		},
		{
			name:    "not yet valid",
			payload: map[string]any{"iss": "issuer", "aud": "audience", "exp": now + 3600, "nbf": now + 3600},
			wantErr: true,
		},
		{
			name:    "missing expiration",
			payload: map[string]any{"iss": "issuer", "aud": "audience"},
			wantErr: true,
		},
		{
			name:    "missing issuer",
			payload: map[string]any{"aud": "audience", "exp": now + 3600},
			wantErr: true,
		},
		{
			name:    "wrong issuer",
			payload: map[string]any{"iss": "other", "aud": "audience", "exp": now + 3600},
			wantErr: true,
		},
		{
			name:    "missing audience",
			payload: map[string]any{"iss": "issuer", "exp": now + 3600},
			wantErr: true,
		},
		{
			name:    "wrong audience",
			payload: map[string]any{"iss": "issuer", "aud": []any{"other"}, "exp": now + 3600},
			wantErr: true,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			token := rawToken(map[string]any{"alg": "HS256", "typ": "JWT"}, test.payload, testSigningKey)
			_, err := validateNoPanic(handler, token, options)
			if test.wantErr && err == nil {
				t.Fatal("ValidateWithOptions() accepted invalid claims")
			}
			if !test.wantErr && err != nil {
				t.Fatalf("ValidateWithOptions() error = %v", err)
			}
		})
	}
}

func TestValidateConfigurationFailuresDoNotPanic(t *testing.T) {
	handler := &SecurityTokenHandler{}
	tests := []struct {
		name    string
		options *BearerOptions
	}{
		{name: "nil options", options: nil},
		{name: "nil parameters", options: &BearerOptions{}},
		{name: "empty key", options: &BearerOptions{TokenValidationParameters: &TokenValidationParameters{}}},
		{name: "negative skew", options: &BearerOptions{TokenValidationParameters: &TokenValidationParameters{ValidateIssuerSigningKey: true, IssuerSigningKey: testSigningKey, ClockSkew: -time.Second}}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := validateNoPanic(handler, "a.b.c", test.options); err == nil {
				t.Fatal("ValidateWithOptions() did not report invalid configuration")
			}
		})
	}
}

func TestGenerateRejectsInvalidConfiguration(t *testing.T) {
	handler := &SecurityTokenHandler{}
	options := testBearerOptions()
	tests := []struct {
		name   string
		token  SecurityToken
		config *BearerOptions
	}{
		{name: "nil options", token: testSecurityToken(nil, time.Hour), config: nil},
		{name: "nil parameters", token: testSecurityToken(nil, time.Hour), config: &BearerOptions{}},
		{name: "empty key", token: SecurityToken{_expires: time.Hour, _signingCredentials: &SigningCredentials{_algorithm: HmacSha256}}, config: options},
		{name: "unsupported algorithm", token: SecurityToken{_expires: time.Hour, _signingCredentials: &SigningCredentials{_key: testSigningKey, _algorithm: EcdsaSha256}}, config: options},
		{name: "non-positive lifetime", token: testSecurityToken(nil, 0), config: options},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := handler.GenerateWithError(test.token, test.config); err == nil {
				t.Fatal("GenerateWithError() accepted invalid configuration")
			}
		})
	}
}

func TestBearerCredentialParsing(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		want    string
		wantErr bool
	}{
		{name: "raw", input: "a.b.c", want: "a.b.c"},
		{name: "bearer", input: "Bearer a.b.c", want: "a.b.c"},
		{name: "case insensitive", input: "bearer a.b.c", want: "a.b.c"},
		{name: "empty", input: " ", wantErr: true},
		{name: "basic", input: "Basic a.b.c", wantErr: true},
		{name: "extra space", input: "Bearer a.b.c d", wantErr: true},
		{name: "embedded newline", input: "Bearer a.b\n.c", wantErr: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := extractBearerCredential(test.input)
			if test.wantErr {
				if err == nil {
					t.Fatal("extractBearerCredential() did not fail")
				}
				return
			}
			if err != nil || got != test.want {
				t.Fatalf("extractBearerCredential() = %q, %v; want %q", got, err, test.want)
			}
		})
	}
}

func TestGenerateIsConcurrentAndDoesNotLeakClaims(t *testing.T) {
	options := testBearerOptions()
	handler := &SecurityTokenHandler{}
	const workers = 64
	var wait sync.WaitGroup
	errors := make(chan error, workers)
	for index := 0; index < workers; index++ {
		wait.Add(1)
		go func(index int) {
			defer wait.Done()
			claimValue := "user-" + string(rune('A'+index%26))
			token := testSecurityToken([]*security.Claim{
				core.New[*security.Claim](jwtClaimNames.Name, claimValue),
			}, time.Hour)
			encoded, err := handler.GenerateWithError(token, options)
			if err != nil {
				errors <- err
				return
			}
			validated, err := handler.ValidateWithOptions(encoded, options)
			if err != nil {
				errors <- err
				return
			}
			if got := claimValueOf(validated.Claims(), jwtClaimNames.Name); got != claimValue {
				errors <- &testError{message: "claim leaked: got " + got + ", want " + claimValue}
			}
		}(index)
	}
	wait.Wait()
	close(errors)
	for err := range errors {
		t.Error(err)
	}
}

func TestSecurityTokenSnapshots(t *testing.T) {
	token := testSecurityToken([]*security.Claim{core.New[*security.Claim]("name", "alice")}, time.Hour)
	token._payload = base64.RawURLEncoding.EncodeToString([]byte(`{"name":"alice"}`))
	claims := token.Claims()
	claims[0] = nil
	if token.Claims()[0] == nil {
		t.Fatal("Claims() exposed the internal slice")
	}
	if token.Payload()["name"] != "alice" {
		t.Fatalf("Payload() = %#v", token.Payload())
	}
}

type testError struct{ message string }

func (t *testError) Error() string { return t.message }

func testBearerOptions() *BearerOptions {
	options := core.New[*BearerOptions]()
	options.TokenValidationParameters = &TokenValidationParameters{
		ValidIssuer:              true,
		ValidateIssuer:           "issuer",
		ValidAudience:            true,
		ValidateAudience:         "audience",
		ValidateIssuerSigningKey: true,
		IssuerSigningKey:         testSigningKey,
		ValidateLifetime:         true,
		ClockSkew:                time.Minute,
	}
	return options
}

func testSecurityToken(claims []*security.Claim, expires time.Duration) SecurityToken {
	return SecurityToken{
		_issuer:             "issuer",
		_audience:           "audience",
		_claims:             claims,
		_expires:            expires,
		_signingCredentials: &SigningCredentials{_key: testSigningKey, _algorithm: HmacSha256},
	}
}

func rawToken(header map[string]any, payload map[string]any, key string) string {
	payloadBytes, _ := json.Marshal(payload)
	return rawTokenBytes(header, payloadBytes, key)
}

func rawTokenBytes(header map[string]any, payload []byte, key string) string {
	headerBytes, _ := json.Marshal(header)
	headerSegment := base64.RawURLEncoding.EncodeToString(headerBytes)
	payloadSegment := base64.RawURLEncoding.EncodeToString(payload)
	data := headerSegment + "." + payloadSegment
	mac := hmac.New(sha256.New, []byte(key))
	_, _ = mac.Write([]byte(data))
	return data + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func validPayload() map[string]any {
	return map[string]any{"iss": "issuer", "aud": "audience", "exp": time.Now().Add(time.Hour).Unix()}
}

func validPayloadBytes() []byte {
	payload, _ := json.Marshal(validPayload())
	return payload
}

func futureNumber() string {
	return "9999999999"
}

func validateNoPanic(handler *SecurityTokenHandler, token string, options *BearerOptions) (result *SecurityToken, err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			err = &testError{message: "validation panicked"}
		}
	}()
	return handler.ValidateWithOptions(token, options)
}

func claimValueOf(claims []*security.Claim, claimType string) string {
	for _, claim := range claims {
		if claim != nil && claim.Type() == claimType {
			return claim.Value()
		}
	}
	return ""
}

func claimValue(claims []*security.Claim, claimType string) string {
	return claimValueOf(claims, claimType)
}
