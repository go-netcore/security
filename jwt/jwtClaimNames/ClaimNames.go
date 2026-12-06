// Package jwtClaimNames defines JWT, JOSE, OIDC, role, and compatibility claim names.
package jwtClaimNames

const (
	// JWT registered claim names defined by RFC 7519.
	Aud string = "aud"
	Exp string = "exp"
	Iat string = "iat"
	Iss string = "iss"
	Jti string = "jti"
	Nbf string = "nbf"
	Sub string = "sub"

	// JOSE header parameter used by JWT serialization.
	Typ string = "typ"

	// OpenID Connect ID Token claims.
	Acr      string = "acr"
	Amr      string = "amr"
	AtHash   string = "at_hash"
	AuthTime string = "auth_time"
	Azp      string = "azp"
	CHash    string = "c_hash"
	Nonce    string = "nonce"
	Sid      string = "sid"

	// OpenID Connect user claims.
	Address             string = "address"
	Birthdate           string = "birthdate"
	Email               string = "email"
	EmailVerified       string = "email_verified"
	FamilyName          string = "family_name"
	Gender              string = "gender"
	GivenName           string = "given_name"
	Locale              string = "locale"
	MiddleName          string = "middle_name"
	Name                string = "name"
	Nickname            string = "nickname"
	PhoneNumber         string = "phone_number"
	PhoneNumberVerified string = "phone_number_verified"
	Picture             string = "picture"
	PreferredUserName   string = "preferred_username"
	Profile             string = "profile"
	UpdatedAt           string = "updated_at"
	Website             string = "website"
	ZoneInfo            string = "zoneinfo"

	// Widely used role claim names.
	Role  string = "role"
	Roles string = "roles"

	// Legacy identity claim names retained for compatibility.
	NameId     string = "nameid"
	Prn        string = "prn"
	UniqueName string = "unique_name"
)
