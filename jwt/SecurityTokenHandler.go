// Copyright (c) 2025 18lii. All rights reserved. Use of this
// source code is governed by Apache-style license that can
// be found in the LICENSE file.

package jwt

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/go-netcore/abs/security"
	"github.com/go-netcore/core"
	"github.com/go-netcore/options"
	"github.com/go-netcore/security/jwt/jwtClaimNames"
)

const (
	// MinHmacSha256KeyLength 是 HS256 允许的最小签名密钥长度，即 256 位。
	MinHmacSha256KeyLength = 32
	maxTokenLength         = 1 << 20
	maxPayloadLength       = 1 << 20
	maxClaimCount          = 1024
	maxClaimValueSize      = 64 << 10
)

type SecurityTokenHandler struct {
	_options *BearerOptions
}

func (t *SecurityTokenHandler) Ctor() {}

func (t *SecurityTokenHandler) CtorOptions(options options.IOptions[*BearerOptions]) {
	if options != nil {
		t._options = cloneBearerOptions(options.Value())
	}
}

func (t *SecurityTokenHandler) Options() core.Property[BearerOptions] {
	return core.PropertyFactory(func() BearerOptions {
		if t == nil || t._options == nil {
			return BearerOptions{}
		}
		return *cloneBearerOptions(t._options)
	}, func(options BearerOptions) {
		t._options = cloneBearerOptions(&options)
	})
}

// Generate creates a signed JWT. The optional options argument overrides the
// handler configuration; omitting it preserves the original one-argument API.
// Invalid configuration panics so mistakes fail at the call site instead of
// returning an unsigned token.
func (t *SecurityTokenHandler) Generate(token SecurityToken, options ...*BearerOptions) string {
	var explicit *BearerOptions
	if len(options) > 0 {
		explicit = options[0]
	}
	result, err := t.GenerateWithError(token, explicit)
	if err != nil {
		panic("JWT generation failed: " + err.Error())
	}
	return result
}

// GenerateWithError creates a signed JWT and reports all validation and
// encoding failures without panicking.
func (t *SecurityTokenHandler) GenerateWithError(token SecurityToken, options *BearerOptions) (string, error) {
	if t == nil {
		return "", errors.New("security token handler cannot be nil")
	}
	options = cloneBearerOptions(options)
	if options == nil {
		options = cloneBearerOptions(t._options)
	}
	if options == nil || options.TokenValidationParameters == nil {
		return "", errors.New("JWT token validation parameters are not configured")
	}
	if token._signingCredentials == nil {
		return "", errors.New("JWT signing credentials are required")
	}
	if token._signingCredentials._algorithm != HmacSha256 {
		return "", fmt.Errorf("JWT algorithm %q is not supported", token._signingCredentials._algorithm)
	}
	if err := validateHmacSigningKey(token._signingCredentials._key); err != nil {
		return "", err
	}

	params := options.TokenValidationParameters
	if err := validateIssuerSigningKey(params); err != nil {
		return "", err
	}
	payload := make(map[string]any)
	if len(token._claims) > maxClaimCount {
		return "", errors.New("JWT contains too many claims")
	}
	claimValues := make(map[string][]string, len(token._claims))
	claimOrder := make([]string, 0, len(token._claims))
	for _, claim := range token._claims {
		if claim == nil {
			continue
		}
		if claim.Type() == "" {
			return "", errors.New("JWT claim type cannot be empty")
		}
		if len(claim.Type()) > maxClaimValueSize || len(claim.Value()) > maxClaimValueSize {
			return "", errors.New("JWT claim exceeds the configured size limit")
		}
		if _, exists := claimValues[claim.Type()]; !exists {
			claimOrder = append(claimOrder, claim.Type())
		}
		claimValues[claim.Type()] = append(claimValues[claim.Type()], claim.Value())
	}
	for _, claimType := range claimOrder {
		values := claimValues[claimType]
		if len(values) == 1 {
			payload[claimType] = values[0]
			continue
		}
		payload[claimType] = values
	}
	if params.ValidIssuer {
		if strings.TrimSpace(token._issuer) == "" {
			return "", errors.New("JWT issuer is required when issuer validation is enabled")
		}
		payload[jwtClaimNames.Iss] = token._issuer
	}
	if params.ValidAudience {
		if strings.TrimSpace(token._audience) == "" {
			return "", errors.New("JWT audience is required when audience validation is enabled")
		}
		payload[jwtClaimNames.Aud] = token._audience
	}
	if params.ValidateLifetime {
		if token._expires <= 0 {
			return "", errors.New("JWT lifetime must be positive when lifetime validation is enabled")
		}
		payload[jwtClaimNames.Exp] = time.Now().Add(token._expires).Unix()
	}

	header := map[string]any{
		"alg":             string(HmacSha256),
		jwtClaimNames.Typ: "JWT",
	}
	headerSegment, err := encodeJSONSegment(header)
	if err != nil {
		return "", err
	}
	payloadSegment, err := encodeJSONSegment(payload)
	if err != nil {
		return "", err
	}
	signingInput := headerSegment + "." + payloadSegment
	signature, err := token._signingCredentials.signature(signingInput)
	if err != nil {
		return "", err
	}
	return signingInput + "." + signature, nil
}

// Validate validates a raw JWT or a value containing a Bearer scheme.
func (t *SecurityTokenHandler) Validate(token string) (*SecurityToken, error) {
	if t == nil {
		return nil, errors.New("security token handler cannot be nil")
	}
	return t.ValidateWithOptions(token, t._options)
}

// ValidateWithOptions validates a token with an explicit options snapshot. It
// never mutates the handler and never panics on malformed request input.
func (t *SecurityTokenHandler) ValidateWithOptions(token string, options *BearerOptions) (*SecurityToken, error) {
	if t == nil {
		return nil, errors.New("security token handler cannot be nil")
	}
	options = cloneBearerOptions(options)
	if options == nil || options.TokenValidationParameters == nil {
		return nil, errors.New("JWT token validation parameters are not configured")
	}
	params := options.TokenValidationParameters
	if params.ClockSkew < 0 {
		return nil, errors.New("JWT clock skew cannot be negative")
	}
	if err := validateIssuerSigningKey(params); err != nil {
		return nil, err
	}

	credential, err := extractBearerCredential(token)
	if err != nil {
		return nil, err
	}
	if len(credential) > maxTokenLength {
		return nil, errors.New("JWT exceeds the maximum token size")
	}

	parts := strings.Split(credential, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return nil, errors.New("JWT must contain exactly three non-empty segments")
	}
	headerBytes, err := decodeSegment(parts[0], "header")
	if err != nil {
		return nil, err
	}
	payloadBytes, err := decodeSegment(parts[1], "payload")
	if err != nil {
		return nil, err
	}
	if len(payloadBytes) > maxPayloadLength {
		return nil, errors.New("JWT payload exceeds the maximum size")
	}
	signature, err := decodeSegment(parts[2], "signature")
	if err != nil {
		return nil, err
	}
	if len(signature) != sha256.Size {
		return nil, errors.New("JWT HS256 signature has an invalid length")
	}

	var header struct {
		Algorithm string `json:"alg"`
		Type      string `json:"typ"`
	}
	if err := decodeJSON(headerBytes, &header); err != nil {
		return nil, fmt.Errorf("invalid JWT header: %w", err)
	}
	if header.Algorithm != string(HmacSha256) {
		return nil, fmt.Errorf("JWT algorithm %q is not allowed", header.Algorithm)
	}
	if header.Type != "" && !strings.EqualFold(header.Type, "JWT") {
		return nil, fmt.Errorf("JWT type %q is not allowed", header.Type)
	}

	mac := hmac.New(sha256.New, []byte(params.IssuerSigningKey))
	_, _ = mac.Write([]byte(parts[0] + "." + parts[1]))
	if !hmac.Equal(mac.Sum(nil), signature) {
		return nil, errors.New("JWT signature verification failed")
	}

	payload, err := decodePayload(payloadBytes)
	if err != nil {
		return nil, err
	}
	issuer, err := optionalStringClaim(payload, jwtClaimNames.Iss)
	if err != nil {
		return nil, err
	}
	audiences, _, err := stringClaimValues(payload[jwtClaimNames.Aud])
	if err != nil {
		return nil, fmt.Errorf("invalid JWT audience claim: %w", err)
	}

	if err := validateIssuer(params, payload, issuer); err != nil {
		return nil, err
	}
	if err := validateAudience(params, audiences, payload); err != nil {
		return nil, err
	}
	expiresAt, err := validateLifetime(params, payload)
	if err != nil {
		return nil, err
	}

	claims, err := payloadClaims(payload, issuer)
	if err != nil {
		return nil, err
	}
	securityToken := &SecurityToken{
		_issuer:             issuer,
		_audience:           strings.Join(audiences, ","),
		_claims:             claims,
		_signingCredentials: &SigningCredentials{_key: params.IssuerSigningKey, _algorithm: HmacSha256},
		_header:             parts[0],
		_payload:            parts[1],
	}
	if !expiresAt.IsZero() {
		securityToken._expires = time.Until(expiresAt)
	}
	return securityToken, nil
}

func cloneBearerOptions(options *BearerOptions) *BearerOptions {
	if options == nil {
		return nil
	}
	result := *options
	if options.TokenValidationParameters != nil {
		params := *options.TokenValidationParameters
		result.TokenValidationParameters = &params
	}
	return &result
}

func validateIssuerSigningKey(params *TokenValidationParameters) error {
	if params == nil {
		return errors.New("JWT token validation parameters are not configured")
	}
	if !params.ValidateIssuerSigningKey {
		return errors.New("JWT issuer signing key validation cannot be disabled for HS256")
	}
	return validateHmacSigningKey(params.IssuerSigningKey)
}

func validateHmacSigningKey(key string) error {
	if key == "" {
		return errors.New("JWT signing key cannot be empty")
	}
	if len(key) < MinHmacSha256KeyLength {
		return fmt.Errorf("JWT HS256 signing key must contain at least %d bytes", MinHmacSha256KeyLength)
	}
	return nil
}

func extractBearerCredential(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", errors.New("JWT is empty")
	}
	if strings.ContainsAny(value, "\r\n\t") {
		return "", errors.New("JWT contains invalid whitespace")
	}
	index := strings.IndexByte(value, ' ')
	if index < 0 {
		return value, nil
	}
	scheme := value[:index]
	credential := value[index+1:]
	if !strings.EqualFold(scheme, DefaultAuthenticationScheme) {
		return "", fmt.Errorf("unsupported authorization scheme %q", scheme)
	}
	if credential == "" || strings.ContainsRune(credential, ' ') {
		return "", errors.New("Bearer authorization header has an invalid token value")
	}
	return credential, nil
}

func decodeSegment(segment string, name string) ([]byte, error) {
	decoded, err := base64.RawURLEncoding.DecodeString(segment)
	if err != nil {
		return nil, fmt.Errorf("invalid JWT %s encoding: %w", name, err)
	}
	return decoded, nil
}

func encodeJSONSegment(value any) (string, error) {
	encoded, err := json.Marshal(value)
	if err != nil {
		return "", fmt.Errorf("encode JWT segment: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(encoded), nil
}

func decodeJSON(data []byte, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		if err == nil {
			return errors.New("trailing JSON value")
		}
		return err
	}
	return nil
}

func decodePayload(data []byte) (map[string]any, error) {
	var payload map[string]any
	if err := decodeJSON(data, &payload); err != nil {
		return nil, fmt.Errorf("invalid JWT payload: %w", err)
	}
	if payload == nil {
		return nil, errors.New("JWT payload must be a JSON object")
	}
	return payload, nil
}

func optionalStringClaim(payload map[string]any, name string) (string, error) {
	value, ok := payload[name]
	if !ok {
		return "", nil
	}
	text, ok := value.(string)
	if !ok {
		return "", fmt.Errorf("JWT claim %q must be a string", name)
	}
	return text, nil
}

func stringClaimValues(value any) ([]string, bool, error) {
	if value == nil {
		return nil, false, nil
	}
	switch typed := value.(type) {
	case string:
		return []string{typed}, true, nil
	case json.Number:
		return []string{typed.String()}, true, nil
	case bool:
		return []string{strconv.FormatBool(typed)}, true, nil
	case []any:
		values := make([]string, 0, len(typed))
		for _, item := range typed {
			items, _, err := stringClaimValues(item)
			if err != nil {
				return nil, true, err
			}
			values = append(values, items...)
		}
		return values, true, nil
	default:
		return nil, true, fmt.Errorf("unsupported claim value type %T", value)
	}
}

func validateIssuer(params *TokenValidationParameters, payload map[string]any, issuer string) error {
	if !params.ValidIssuer {
		return nil
	}
	expected := strings.TrimSpace(params.ValidateIssuer)
	if expected == "" {
		return errors.New("JWT issuer validation is enabled but no issuer is configured")
	}
	if _, ok := payload[jwtClaimNames.Iss]; !ok {
		return errors.New("JWT is missing the issuer claim")
	}
	if issuer != expected {
		return errors.New("JWT issuer is invalid")
	}
	return nil
}

func validateAudience(params *TokenValidationParameters, audiences []string, payload map[string]any) error {
	if !params.ValidAudience {
		return nil
	}
	expected := strings.TrimSpace(params.ValidateAudience)
	if expected == "" {
		return errors.New("JWT audience validation is enabled but no audience is configured")
	}
	if _, ok := payload[jwtClaimNames.Aud]; !ok {
		return errors.New("JWT is missing the audience claim")
	}
	for _, audience := range audiences {
		if audience == expected {
			return nil
		}
	}
	return errors.New("JWT audience is invalid")
}

func validateLifetime(params *TokenValidationParameters, payload map[string]any) (time.Time, error) {
	if !params.ValidateLifetime {
		return time.Time{}, nil
	}
	expirationValue, ok := payload[jwtClaimNames.Exp]
	if !ok {
		return time.Time{}, errors.New("JWT is missing the expiration claim")
	}
	expiresAt, err := numericDate(expirationValue, jwtClaimNames.Exp)
	if err != nil {
		return time.Time{}, err
	}
	now := time.Now()
	if now.After(expiresAt.Add(params.ClockSkew)) {
		return time.Time{}, errors.New("JWT has expired")
	}
	if notBeforeValue, exists := payload[jwtClaimNames.Nbf]; exists {
		notBefore, err := numericDate(notBeforeValue, jwtClaimNames.Nbf)
		if err != nil {
			return time.Time{}, err
		}
		if now.Add(params.ClockSkew).Before(notBefore) {
			return time.Time{}, errors.New("JWT is not yet valid")
		}
	}
	return expiresAt, nil
}

func numericDate(value any, name string) (time.Time, error) {
	var text string
	switch typed := value.(type) {
	case json.Number:
		text = typed.String()
	case string:
		text = typed
	default:
		return time.Time{}, fmt.Errorf("JWT claim %q must be a numeric date", name)
	}
	seconds, err := strconv.ParseInt(text, 10, 64)
	if err != nil {
		return time.Time{}, fmt.Errorf("JWT claim %q must be a numeric date", name)
	}
	return time.Unix(seconds, 0), nil
}

func payloadClaims(payload map[string]any, issuer string) ([]*security.Claim, error) {
	if len(payload) > maxClaimCount+1 {
		return nil, errors.New("JWT contains too many claims")
	}
	keys := make([]string, 0, len(payload))
	for key := range payload {
		if key != jwtClaimNames.Exp {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)

	claims := make([]*security.Claim, 0, len(keys))
	for _, key := range keys {
		values, present, err := stringClaimValues(payload[key])
		if err != nil {
			return nil, fmt.Errorf("invalid JWT claim %q: %w", key, err)
		}
		if !present {
			continue
		}
		for _, value := range values {
			if len(key) > maxClaimValueSize || len(value) > maxClaimValueSize {
				return nil, fmt.Errorf("JWT claim %q exceeds the configured size limit", key)
			}
			claim := &security.Claim{}
			claim.Ctor2(key, value, issuer)
			claims = append(claims, claim)
			if len(claims) > maxClaimCount {
				return nil, errors.New("JWT contains too many claims")
			}
		}
	}
	return claims, nil
}
