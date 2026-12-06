// Copyright (c) 2025 18lii. All rights reserved. Use of this
// source code is governed by Apache-style license that can
// be found in the LICENSE file.

package authentication

// IAuthenticationBuilder represents the builder used to configure
// options of authentication.
type IAuthenticationBuilder interface {
	// AddScheme add the scheme by specified name and configure options
	// by specified delegation.
	AddScheme(name string, configure func(options *SchemeOptions)) IAuthenticationBuilder
}
