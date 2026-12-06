# GO-NETCORE Authentication and Authorization

[![Go Reference](https://pkg.go.dev/badge/github.com/go-netcore/security.svg)](https://pkg.go.dev/github.com/go-netcore/security)
[![Go 1.21+](https://img.shields.io/badge/Go-1.21%2B-00ADD8?logo=go&style=flat-square)](https://go.dev/dl/)
[![Apache-2.0 License](https://img.shields.io/badge/license-Apache--2.0-blue.svg?style=flat-square)](LICENSE)
[![Latest Tag](https://img.shields.io/github/v/tag/go-netcore/security.svg?style=flat-square)](https://github.com/go-netcore/security/tags)

<div align="left">

[中文](README.md) | English

</div>

`security` provides authentication, authorization and JWT Bearer authentication for GO-NETCORE HTTP applications. It registers authentication schemes, parses and validates JWTs, publishes the resulting principal to the request context, and evaluates anonymous, default, named-policy or role-based endpoint authorization.

This module does not listen on a socket, create endpoints, provide a user database, login UI or OIDC service, or handle TLS. Applications remain responsible for token issuance, key management and validating users against their identity systems. The JWT implementation currently supports HS256 only.

## Requirements

- Go 1.21 or later.
- `github.com/go-netcore/abs v1.0.2` or a compatible version.
- `github.com/go-netcore/core v1.0.2` or a compatible version.
- `github.com/go-netcore/ginject v1.0.1` or a compatible version.
- `github.com/go-netcore/http v1.0.1` or a compatible version.
- `github.com/go-netcore/logging v1.0.1` or a compatible version.
- `github.com/go-netcore/options v1.0.1` or a compatible version.
- `github.com/go-netcore/routing v1.0.1` or a compatible version.
- The host must provide the HTTP pipeline and routing endpoints. JWT keys must contain at least 32 bytes and come from a secure configuration source.

## Installation

```bash
go get github.com/go-netcore/security@latest
```

## Quick Start

The following program registers JWT Bearer authentication and an `admin` authorization policy, then builds a pipeline containing both middlewares. It does not start a server:

```go
package main

import (
	"fmt"
	"os"
	"time"

	abshttp "github.com/go-netcore/abs/http"
	"github.com/go-netcore/core"
	"github.com/go-netcore/core/logging"
	"github.com/go-netcore/ginject"
	netcorehttp "github.com/go-netcore/http"
	"github.com/go-netcore/security"
	"github.com/go-netcore/security/authentication"
	"github.com/go-netcore/security/authorization"
	"github.com/go-netcore/security/jwt"
)

func main() {
	signingKey := os.Getenv("JWT_SIGNING_KEY")
	if len(signingKey) < jwt.MinHmacSha256KeyLength {
		panic("JWT_SIGNING_KEY must contain at least 32 bytes")
	}

	services := core.New[*ginject.ServiceCollection]()
	ginject.AddSingleton[abshttp.IMiddlewareFactory, *abshttp.MiddlewareFactory](services)
	ginject.AddSingleton[logging.ILogger, *logging.Logger](services)

	security.AddAuthentication(func(options *authentication.Options) {
		options.DefaultScheme = jwt.DefaultAuthenticationScheme
		options.DefaultAuthenticateScheme = jwt.DefaultAuthenticationScheme
		options.DefaultChallengeScheme = jwt.DefaultAuthenticationScheme
		options.DefaultForbidScheme = jwt.DefaultAuthenticationScheme
	}, services).AddJwtBearer(func(options *jwt.BearerOptions) {
		options.TokenValidationParameters = &jwt.TokenValidationParameters{
			ValidateIssuer:           "https://issuer.example",
			ValidIssuer:              true,
			ValidateAudience:         "go-netcore-app",
			ValidAudience:            true,
			ValidateIssuerSigningKey: true,
			IssuerSigningKey:         signingKey,
			ValidateLifetime:         true,
			ClockSkew:                30 * time.Second,
		}
	})

	security.AddAuthorization(func(options *authorization.Options) {
		options.AddPolicy("admin", func(policy authorization.IAuthorizationPolicyBuilder) {
			policy.RequireAuthenticatedUser()
			policy.RequireRoleClaim("admin")
		})
	}, services)

	provider := services.BuildServiceProvider(nil)
	app := core.New[*netcorehttp.ApplicationBuilder](provider)
	security.UseAuthentication(app)
	security.UseAuthorization(app)

	fmt.Printf("security pipeline ready: %t\n", app.Build() != nil)
}
```

Run:

```bash
JWT_SIGNING_KEY='replace-with-at-least-32-random-bytes' go run .
```

Output:

```text
security pipeline ready: true
```

The example validates service registration and pipeline construction only. A real application must attach authorization metadata to protected endpoints through the host routing or MVC integration.

## Authentication

`AddAuthentication` registers the authentication service, scheme provider and handler provider, replaces the HTTP context factory, and returns an `IAuthenticationBuilder`. `AddJwtBearer` registers the `Bearer` scheme, its handler and named options.

- Set `DefaultScheme`, `DefaultAuthenticateScheme` and `DefaultChallengeScheme`; otherwise an unqualified request cannot use the default scheme.
- Set `DefaultForbidScheme` so authorization failures use the Bearer forbid response.
- `UseAuthentication` authenticates the default scheme and publishes the result and principal to the request context.
- A missing, malformed or rejected token leaves the request unauthenticated; the authorization middleware decides whether the endpoint returns 401.
- `BearerEvents` exposes `OnMessageReceived`, `OnTokenValidated`, `OnAuthenticationFailed`, `OnChallenge` and `OnForbidden`.
- `OnMessageReceived` can extract a token from a query parameter and other sources for WebSocket scenarios, but must not bypass token validation.

## Authorization

`AddAuthorization` registers the policy provider and authorization service. `UseAuthorization` must be added after `UseAuthentication`.

- Endpoint authorization modes include `AllowAnonymous`, `Default`, `Policy` and `Roles`.
- `AuthorizationPolicyBuilder` supports `RequireAuthenticatedUser`, `RequireClaim`, `RequireRoleClaim`, `RequireUserName` and custom `AddRequirement` handlers.
- The default policy requires an authenticated user; the anonymous policy allows unauthenticated access.
- Endpoints without authorization metadata are treated as anonymous, so routing or MVC must attach metadata to every protected endpoint.
- An unauthenticated request produces a challenge, normally 401. An authenticated request that fails a policy or role check produces a forbid result, normally 403.
- Task failures, panics or nil task results in authentication or authorization fail closed and do not release the endpoint.

## JWT Validation

The Bearer handler reads `Authorization: Bearer <token>` by default. In the validation parameters:

- `ValidateIssuer` and `ValidateAudience` hold expected values.
- `ValidIssuer` and `ValidAudience` enable the corresponding checks; setting only the expected value does not enable validation.
- `ValidateIssuerSigningKey` cannot be disabled for HS256.
- `IssuerSigningKey` must contain at least 32 bytes.
- `ValidateLifetime` requires `exp`; `ClockSkew` cannot be negative and defaults to five minutes.
- `MapInboundClaims` maps common JWT and OIDC claims to canonical claim types by default; `PreserveRawClaims` keeps the original claims.

The total token and payload size are each limited to 1 MiB, claims to 1024 entries, and claim names or values to 64 KiB each. `SecurityTokenHandler.GenerateWithError` can issue HS256 tokens, but this module is not an OIDC authorization server.

## Security

- Always transmit Bearer tokens over HTTPS and keep them out of access logs, error logs and responses.
- Load signing keys from a secret manager, Kubernetes Secret or another controlled source; never hard-code them in the repository.
- Enable issuer, audience, signing-key and lifetime validation, use short token lifetimes and keep clock skew bounded.
- Evaluate whether `IncludeErrorDetails` should be `false` in production to avoid exposing validation details in challenges.
- Issue a new token after successful login through the identity system. This module does not provide token revocation, replay detection or session binding.
- Multi-instance deployments need external key management and consistent JWT validation configuration; authorization policies are process-local.

## Concurrency and Lifecycle

Configure services and options before `BuildServiceProvider` and before the pipeline starts receiving requests, then treat them as read-only. Principals, handlers, features and event contexts belong to one request and must not be shared across requests. Event callbacks and custom handlers must honor cancellation tokens and must not mutate shared policy or configuration concurrently.

Authorization policies are held in memory. There is currently no external policy source, distributed cache or hot-reload mechanism; complete policy registration during startup.

## Current Limitations

- Only HS256 is implemented. The ES256 constant and interface placeholder exist, but signing and validation are not implemented.
- RSA/ECDSA, JWKS, `kid`, multi-key rotation, token revocation, replay detection and session binding are not supported.
- Issuer and audience validation each accept one expected value. Audience arrays are parsed, but only the single expected value is matched.
- Lifetime validation uses `time.Now()` and has no injectable clock.
- Authorization policies are memory-only and have no external policy source or distributed cache.
- Protected endpoints depend on routing or MVC authorization metadata; endpoints without metadata are treated as anonymous.
- Root integration functions use `go:linkname` bridges, which may be sensitive to future Go toolchain or linker changes.
- There is no user store, login flow, OIDC discovery, token endpoint or key-management service.

## Documentation

- [API reference](https://pkg.go.dev/github.com/go-netcore/security)
- [Guide](https://doc.go-netcore.net/en/security)
- [Source repository](https://github.com/go-netcore/security)

## License

This project is licensed under the [Apache License 2.0](LICENSE).
