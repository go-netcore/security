// Copyright (c) 2025 18lii. All rights reserved. Use of this
// source code is governed by the Apache License 2.0, which can
// be found in the LICENSE file.

// Package security implements authentication, authorization and JWT bearer
// authentication for GO-NETCORE HTTP applications.
//
// The module is split into three public areas:
//
//   - authentication registers schemes and installs the authentication
//     middleware that publishes the current request principal.
//   - authorization evaluates endpoint policies after authentication.
//   - jwt implements HS256 JWT issuance and validation and provides the Bearer
//     authentication scheme.
//
// The root package is the integration facade used by applications. The
// authentication, authorization and jwt subpackages expose the supporting
// implementation types.
//
// # Requirements
//
// The module requires Go 1.21 or later and depends on github.com/go-netcore/abs
// v1.0.2, core v1.0.2, ginject v1.0.1, http v1.0.1, logging v1.0.1, options
// v1.0.1 and routing v1.0.1 or compatible releases. A host HTTP pipeline is
// still required; this package does not listen on a socket or create endpoints.
//
// # Authentication
//
// AddAuthentication registers the authentication service, scheme and handler
// providers, replaces the HTTP context factory, and configures authentication
// options. AddJwtBearer registers the Bearer scheme and its named options. Use
// Authentication appends the middleware that authenticates the configured
// default scheme and publishes the result to the request context.
//
//	services := core.New[*ginject.ServiceCollection]()
//	security.AddAuthentication(func(options *authentication.Options) {
//		options.DefaultScheme = jwt.DefaultAuthenticationScheme
//		options.DefaultAuthenticateScheme = jwt.DefaultAuthenticationScheme
//		options.DefaultChallengeScheme = jwt.DefaultAuthenticationScheme
//	}, services).AddJwtBearer(func(options *jwt.BearerOptions) {
//		options.TokenValidationParameters = &jwt.TokenValidationParameters{
//			ValidateIssuer:           "https://issuer.example",
//			ValidIssuer:              true,
//			ValidateAudience:         "go-netcore-app",
//			ValidAudience:            true,
//			ValidateIssuerSigningKey: true,
//			IssuerSigningKey:         signingKey,
//			ValidateLifetime:         true,
//		}
//	})
//
// The default authenticate and challenge schemes must be configured for the
// middleware to authenticate an unqualified request. A request without a valid
// token remains unauthenticated; it is not rejected by the authentication
// middleware itself.
//
// # Authorization
//
// AddAuthorization registers the policy provider and authorization service.
// UseAuthorization must be added after UseAuthentication. The middleware reads
// authorization metadata from the routing endpoint and evaluates anonymous,
// default, named-policy or role-based access before invoking the endpoint.
//
// Endpoints without authorization metadata are treated as anonymous. MVC and
// routing integrations are responsible for attaching metadata to protected
// endpoints. Authentication failures produce a challenge (normally 401), while a
// failed policy or role check produces a forbid result (normally 403).
//
// # JWT
//
// The JWT implementation accepts only HS256 tokens. The HMAC key must contain at
// least 32 bytes, signing-key validation cannot be disabled, and the default
// Bearer configuration requires an expiration claim and applies a five-minute
// clock skew. Tokens are limited to 1 MiB, payloads to 1 MiB, claims to 1024
// entries, and claim names or values to 64 KiB each.
//
// ValidateIssuer and ValidateAudience hold expected values, while ValidIssuer and
// ValidAudience enable the corresponding checks. Inbound JWT and OIDC claim
// names are mapped to canonical claim types by default; raw claims can be kept
// alongside the mapped values. SecurityTokenHandler.GenerateWithError can issue
// HS256 tokens, but this module is not an OIDC provider and does not manage keys
// or users.
//
// # Lifecycle and concurrency
//
// Configure services and options before building the service provider and before
// the pipeline starts receiving requests. Treat resolved options as read-only.
// Authentication and authorization tasks are request-scoped; principals,
// handlers and feature collections must not be shared across requests. Event
// callbacks and custom handlers must honor cancellation and must not mutate
// shared configuration concurrently.
//
// # Security
//
// Use HTTPS, load signing keys from a secret source, enable issuer, audience,
// signing-key and lifetime validation, and use short token lifetimes. Rotate
// keys through an external key-management process. Never enable verbose error
// details in responses that may expose token or key information. The module is
// fail-closed for authentication and authorization task failures.
//
// # Current limitations
//
// Only HS256 is implemented; ES256 and asymmetric algorithms, JWKS, key
// identifiers, multi-key rotation, token revocation, replay detection and
// session binding are not provided. Issuer and audience checks each accept one
// expected value. Time validation uses time.Now and has no injectable clock.
// Authorization policies are held in memory and have no external policy source
// or distributed cache. The root integration functions use go:linkname bridges,
// which may be sensitive to future Go toolchain or linker changes.
//
// # Core Objects
//
// AddAuthentication, UseAuthentication, AddAuthorization, UseAuthorization,
// Options, IAuthenticationBuilder, IAuthorizationPolicyBuilder, BearerOptions,
// TokenValidationParameters, SecurityTokenHandler, ClaimsPrincipal and
// ClaimsIdentity.
package security
