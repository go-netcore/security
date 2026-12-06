package authentication

import (
	"sync"
	"testing"

	"github.com/go-netcore/core"

	"github.com/go-netcore/abs/security/authentication"
	"github.com/go-netcore/ginject"
)

func TestBuilderRejectsInvalidSchemeRegistration(t *testing.T) {
	services := core.New[*ginject.ServiceCollection]()
	builder := core.New[*Builder](services)
	assertSchemePanic(t, func() { builder.AddScheme("", func(*SchemeOptions) {}) })
	assertSchemePanic(t, func() { builder.AddScheme("Bearer", nil) })
	builder.AddScheme("Bearer", func(*SchemeOptions) {})
}

func TestSchemeProviderZeroValueAndDefaults(t *testing.T) {
	var provider SchemeProvider
	if provider.GetSchemeAsync("missing").Result() != nil {
		t.Fatal("zero-value provider returned a scheme")
	}
	if provider.GetDefaultSchemeAsync().Result() != nil {
		t.Fatal("zero-value provider returned a default scheme")
	}
	if len(provider.GetRequestHandlerSchemesAsync().Result()) != 0 {
		t.Fatal("zero-value provider returned handler schemes")
	}

	options := core.New[*Options]()
	options.DefaultScheme = "base"
	options.AddScheme("base", configureTestScheme)
	provider.Ctor()
	provider.Ctor_(testOptions{value: options})
	for name, task := range map[string]func() *authentication.Scheme{
		"authenticate": func() *authentication.Scheme { return provider.GetDefaultAuthenticateSchemeAsync().Result() },
		"challenge":    func() *authentication.Scheme { return provider.GetDefaultChallengeSchemeAsync().Result() },
		"forbid":       func() *authentication.Scheme { return provider.GetDefaultForbidSchemeAsync().Result() },
		"sign-in":      func() *authentication.Scheme { return provider.GetDefaultSignInSchemeAsync().Result() },
		"sign-out":     func() *authentication.Scheme { return provider.GetDefaultSignOutSchemeAsync().Result() },
	} {
		if scheme := task(); scheme == nil || scheme.Name() != "base" {
			t.Fatalf("%s default scheme = %#v", name, scheme)
		}
	}
	if provider.GetRequestHandlerSchemesAsync().Result()[0].Name() != "base" {
		t.Fatal("request handler schemes did not contain the registered scheme")
	}
}

func TestSchemeProviderConcurrentZeroValueReads(t *testing.T) {
	var provider SchemeProvider
	var wait sync.WaitGroup
	for index := 0; index < 32; index++ {
		wait.Add(1)
		go func() {
			defer wait.Done()
			for iteration := 0; iteration < 100; iteration++ {
				provider.GetSchemeAsync("missing").Result()
				provider.GetDefaultAuthenticateSchemeAsync().Result()
				provider.GetAllSchemesAsync().Result()
				provider.GetRequestHandlerSchemesAsync().Result()
			}
		}()
	}
	wait.Wait()
}

func TestSchemeProviderValidation(t *testing.T) {
	provider := core.New[*SchemeProvider]()
	assertSchemePanic(t, func() { provider.Ctor_(nil) })
	assertSchemePanic(t, func() { provider.AddScheme(nil) })
	invalid := &authentication.Scheme{}
	invalid.Ctor_("", "", nil)
	assertSchemePanic(t, func() { provider.AddScheme(invalid) })
}
