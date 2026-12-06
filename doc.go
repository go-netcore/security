// Copyright (c) 2025 18lii. All rights reserved. Use of this
// source code is governed by Apache-style license that can
// be found in the LICENSE file.

// Package security implements authentication and authorization components.
//
// # Security extension for HTTP consists of three modules
//
//  security/
//    ├── authentication        /# The module of authentication
//    ├── authorization         /# The module of authorization
//    └── jwt                   /# Implements the JWT defined in RFC 7519.
//          └── jwtClaimNames   /# The constant of the authentication declaration defined for JWT.
//
// # Authentication
//
// Use AddAuthentication to configure authentication options
// and register authentication services with the DI container.
// By registering middleware through UseAuthentication, this
// middleware will set up an instance for 'User' property of
// http.IHttpContext at runtime, making the authentication
// status of HTTP requests queryable.
//
// # Authorization
//
// Applied to endpoint mode, it controls the access permissions
// of endpoints  through the configuration of schemes and policies.
//
// Use AddAuthorization to configure authorization options and
// register authorization services with the DI container.
// By registering middleware through UseAuthorization, the
// middleware will verify at runtime whether the authentication
// information of HTTP requests has been authorized to the
// target endpoint.
//
// UseAuthorization must be registered after UseAuthentication.
//
// # JWT
//
// Implements the JWT authentication scheme defined in RFC 7519,
// where IAuthenticationBuilder includes the JWT scheme by default
// and is configured using IAuthenticationBuilder.AddJwtBearer.
//
// # How to generate a token
//
//
// # Core Object
//
// Claim,
// IPrincipal,
// IIdentity,
// ClaimsPrincipal,
// ClaimsIdentity,
//
package security
// @ Create by 18lii 2025-4-16