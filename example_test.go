package security

import (
	"fmt"

	abshttp "github.com/go-netcore/abs/http"
	"github.com/go-netcore/core"
	"github.com/go-netcore/ginject"
	optionspkg "github.com/go-netcore/options"
	"github.com/go-netcore/security/authentication"
	"github.com/go-netcore/security/authorization"
	"github.com/go-netcore/security/jwt"
)

func ExampleAddAuthentication() {
	services := core.New[*ginject.ServiceCollection]()
	AddAuthentication(func(options *authentication.Options) {
		options.DefaultScheme = jwt.DefaultAuthenticationScheme
		options.DefaultChallengeScheme = jwt.DefaultAuthenticationScheme
		options.DefaultAuthenticateScheme = jwt.DefaultAuthenticationScheme
	}, services).AddJwtBearer(func(options *jwt.BearerOptions) {
		options.TokenValidationParameters = &jwt.TokenValidationParameters{
			ValidateIssuer:           "https://issuer.example",
			ValidIssuer:              true,
			ValidateAudience:         "go-netcore-app",
			ValidAudience:            true,
			IssuerSigningKey:         "0123456789abcdef0123456789abcdef",
			ValidateIssuerSigningKey: true,
			ValidateLifetime:         true,
		}
	})

	provider := services.BuildServiceProvider(nil)
	configured := ginject.GetRequiredService[optionspkg.IOptions[*authentication.Options]](provider).Value()
	bearer := ginject.GetRequiredService[optionspkg.IOptionsMonitor[*jwt.BearerOptions]](provider).Get(jwt.BearerDefault)
	fmt.Printf("%s %t %t %t\n",
		configured.DefaultScheme,
		bearer.TokenValidationParameters.ValidIssuer,
		bearer.TokenValidationParameters.ValidAudience,
		bearer.TokenValidationParameters.ValidateIssuerSigningKey)
	// Output: Bearer true true true
}

func ExampleAddAuthorization() {
	services := core.New[*ginject.ServiceCollection]()
	AddAuthorization(func(options *authorization.Options) {
		options.AddPolicy("admin", func(policy authorization.IAuthorizationPolicyBuilder) {
			policy.RequireAuthenticatedUser()
			policy.RequireRoleClaim("admin")
		})
	}, services)

	provider := services.BuildServiceProvider(nil)
	configured := ginject.GetRequiredService[optionspkg.IOptions[*authorization.Options]](provider).Value()
	fmt.Println(configured.Policy("admin") != nil)
	// Output: true
}

type exampleApplicationBuilder struct {
	abshttp.IApplicationBuilder
	registered int
}

func (t *exampleApplicationBuilder) UseMiddleware(abshttp.IMiddleware, ...any) {
	t.registered++
}

func ExampleUseAuthentication() {
	app := &exampleApplicationBuilder{}
	UseAuthentication(app)
	fmt.Println(app.registered)
	// Output: 1
}

func ExampleUseAuthorization() {
	app := &exampleApplicationBuilder{}
	// must be register authentication middleware first
	UseAuthentication(app)
	UseAuthorization(app)
	fmt.Println(app.registered)
	// Output: 2
}
