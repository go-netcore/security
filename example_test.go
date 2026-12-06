package security

import (
	"github.com/go-netcore/abs/http"
	"github.com/go-netcore/abs/security/claimTypes"
	"github.com/go-netcore/core/threading"
	"github.com/go-netcore/ginject"
	"github.com/go-netcore/security/authentication"
	"github.com/go-netcore/security/authorization"
	"github.com/go-netcore/security/jwt"
	"github.com/go-netcore/security/jwt/jwtClaimNames"
)

var services ginject.IServiceCollection

func ExampleAddAuthentication() {
	AddAuthentication(func(options *authentication.Options) {
		options.DefaultScheme = jwt.DefaultAuthenticationScheme
		options.DefaultChallengeScheme = jwt.DefaultAuthenticationScheme
		options.DefaultAuthenticateScheme = jwt.DefaultAuthenticationScheme
	}, services).AddJwtBearer(func(options *jwt.BearerOptions) {
		options.TokenValidationParameters = &jwt.TokenValidationParameters{
			ValidateIssuer:   "your_issuer",
			ValidateAudience: "your_audience",
			IssuerSigningKey: "your_key",
			//ClockSkew: time.Hour * 1440,
		}
		// example for websocket authentication, token in query
		options.Events().Set(&jwt.BearerEvents{
			OnMessageReceived: func(context *jwt.MessageReceivedContext) threading.Task {
				token := context.Request().Query().Get()["access_token"]
				if len(token) > 0 {
					context.Token = token[0]
				}
				return threading.CompletedTask()
			},
		})
	})
}

func ExampleAddAuthorization() {
	AddAuthorization(func(options *authorization.Options) {
		options.AddPolicy(claimTypes.Role, func(policy authorization.IAuthorizationPolicyBuilder) {
			policy.RequireClaim(jwtClaimNames.Sub)
			policy.RequireUserName("admin1")
		})
	}, services)
}

var app http.IApplicationBuilder

func ExampleUseAuthentication() {
	UseAuthentication(app)
}

func ExampleUseAuthorization() {
	// must be register authentication middleware first
	UseAuthentication(app)
	UseAuthorization(app)
}
