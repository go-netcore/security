package jwt

import (
	"testing"
	"time"

	"github.com/go-netcore/abs/security"
	"github.com/go-netcore/core"
	"github.com/go-netcore/core/collection"
	"github.com/go-netcore/security/jwt/jwtClaimNames"
)

var (
	benchmarkJWTStringSink string
	benchmarkJWTTokenSink  *SecurityToken
	benchmarkIdentitySink  *security.ClaimsIdentity
)

func benchmarkClaims() []*security.Claim {
	return []*security.Claim{
		core.New[*security.Claim](jwtClaimNames.Name, "alice"),
		core.New[*security.Claim](jwtClaimNames.Sub, "42"),
		core.New[*security.Claim](jwtClaimNames.Role, "admin"),
	}
}

func BenchmarkJWTGenerateHS256(b *testing.B) {
	options := testBearerOptions()
	handler := core.New[*SecurityTokenHandler]()
	token := testSecurityToken(benchmarkClaims(), time.Hour)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		encoded, err := handler.GenerateWithError(token, options)
		if err != nil {
			b.Fatal(err)
		}
		benchmarkJWTStringSink = encoded
		if benchmarkJWTStringSink == "" {
			b.Fatal("generated token is empty")
		}
	}
}

func BenchmarkJWTValidateHS256(b *testing.B) {
	options := testBearerOptions()
	handler := core.New[*SecurityTokenHandler]()
	encoded, err := handler.GenerateWithError(testSecurityToken(benchmarkClaims(), time.Hour), options)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		validated, err := handler.ValidateWithOptions(encoded, options)
		if err != nil {
			b.Fatal(err)
		}
		benchmarkJWTTokenSink = validated
		if benchmarkJWTTokenSink == nil {
			b.Fatal("validated token is nil")
		}
	}
}

func BenchmarkClaimsIdentityConstruction(b *testing.B) {
	claims := collection.AsEnumerable(benchmarkClaims()...)
	b.Run("reflection", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			benchmarkIdentitySink = core.New[*security.ClaimsIdentity](claims, "JWT", "", "")
			if benchmarkIdentitySink == nil {
				b.Fatal("claims identity constructor returned nil")
			}
		}
	})
	b.Run("direct", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			identity := &security.ClaimsIdentity{}
			identity.Ctor6(claims, "JWT", "", "")
			benchmarkIdentitySink = identity
			if benchmarkIdentitySink == nil {
				b.Fatal("claims identity constructor returned nil")
			}
		}
	})
}
