package security

import (
	"testing"
	"time"

	"github.com/go-netcore/core"

	"github.com/go-netcore/abs/http"
	"github.com/go-netcore/abs/http/features"
	absauth "github.com/go-netcore/abs/security/authentication"
	"github.com/go-netcore/ginject"
	"github.com/go-netcore/security/authentication"
	"github.com/go-netcore/security/jwt"
)

func TestAuthenticationRegistrationBuildsWorkingContainer(t *testing.T) {
	services := core.New[*ginject.ServiceCollection]()
	AddAuthentication(func(options *authentication.Options) {
		options.DefaultScheme = jwt.DefaultAuthenticationScheme
		options.DefaultAuthenticateScheme = jwt.DefaultAuthenticationScheme
		options.DefaultChallengeScheme = jwt.DefaultAuthenticationScheme
	}, services).AddJwtBearer(func(options *jwt.BearerOptions) {
		options.TokenValidationParameters = &jwt.TokenValidationParameters{
			ValidateIssuer:           "issuer",
			ValidIssuer:              true,
			ValidateAudience:         "audience",
			ValidAudience:            true,
			IssuerSigningKey:         "0123456789abcdef0123456789abcdef",
			ValidateIssuerSigningKey: true,
			ValidateLifetime:         true,
			ClockSkew:                time.Minute,
		}
	})

	provider := services.BuildServiceProvider(nil)
	service := ginject.GetRequiredService[absauth.IAuthenticationService](provider)
	if service == nil {
		t.Fatal("authentication service was not registered")
	}
	schemes := ginject.GetRequiredService[absauth.ISchemeProvider](provider)
	scheme := schemes.GetDefaultAuthenticateSchemeAsync().Result()
	if scheme == nil || scheme.Name() != jwt.DefaultAuthenticationScheme {
		t.Fatalf("default authentication scheme = %#v", scheme)
	}
	if handlers := schemes.GetRequestHandlerSchemesAsync().Result(); len(handlers) != 1 {
		t.Fatalf("handler scheme count = %d, want 1", len(handlers))
	}

	factory := ginject.GetRequiredService[http.IHttpContextFactory](provider)
	collection := core.New[*features.FeatureCollection]()
	context := factory.Create(collection)
	if context == nil || context.Features() == nil {
		t.Fatal("authentication HTTP context factory did not create a context")
	}
}
