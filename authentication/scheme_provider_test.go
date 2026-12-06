package authentication

import (
	"fmt"
	"sync"
	"testing"

	"github.com/go-netcore/abs/security/authentication"
	"github.com/go-netcore/core"
)

func TestSchemeProviderDefaultsAndSnapshots(t *testing.T) {
	options := core.New[*Options]()
	options.DefaultScheme = "default"
	options.AddScheme("default", configureTestScheme)
	options.AddScheme("other", configureTestScheme)

	provider := core.New[*SchemeProvider]()
	provider.Ctor_(testOptions{value: options})

	defaultScheme := provider.GetDefaultAuthenticateSchemeAsync().Result()
	if defaultScheme == nil || defaultScheme.Name() != "default" {
		t.Fatalf("default authenticate scheme = %#v", defaultScheme)
	}
	all := provider.GetAllSchemesAsync().Result()
	if all.Count() != 2 {
		t.Fatalf("scheme count = %d, want 2", all.Count())
	}
	all.Add(providerTestScheme("injected"))
	if provider.GetAllSchemesAsync().Result().Count() != 2 {
		t.Fatal("GetAllSchemesAsync exposed the internal list")
	}
}

func TestSchemeProviderAddRemoveAndDuplicate(t *testing.T) {
	options := core.New[*Options]()
	provider := core.New[*SchemeProvider]()
	provider.Ctor_(testOptions{value: options})

	provider.AddScheme(providerTestScheme("custom"))
	if provider.GetSchemeAsync("custom").Result() == nil {
		t.Fatal("AddScheme did not register the scheme")
	}
	assertSchemePanic(t, func() { provider.AddScheme(providerTestScheme("custom")) })
	provider.RemoveScheme("custom")
	if provider.GetSchemeAsync("custom").Result() != nil {
		t.Fatal("RemoveScheme did not remove the scheme")
	}
}

func TestSchemeProviderConcurrentAccess(t *testing.T) {
	options := core.New[*Options]()
	options.DefaultScheme = "base"
	options.AddScheme("base", configureTestScheme)
	provider := core.New[*SchemeProvider]()
	provider.Ctor_(testOptions{value: options})

	var wait sync.WaitGroup
	for index := 0; index < 32; index++ {
		wait.Add(1)
		go func() {
			defer wait.Done()
			for iteration := 0; iteration < 100; iteration++ {
				provider.GetSchemeAsync("base").Result()
				provider.GetDefaultForbidSchemeAsync().Result()
				provider.GetAllSchemesAsync().Result()
			}
		}()
	}
	for index := 0; index < 32; index++ {
		name := fmt.Sprintf("scheme-%d", index)
		provider.AddScheme(providerTestScheme(name))
		provider.RemoveScheme(name)
	}
	wait.Wait()
}

type testOptions struct{ value *Options }

func (t testOptions) Value() *Options { return t.value }

func configureTestScheme(builder *SchemeBuilder) {
	builder.DisplayName().Set("test")
	builder.Handler().Set(&fakeAuthenticationHandler{})
}

func providerTestScheme(name string) *authentication.Scheme {
	return core.New[*authentication.Scheme](name, name, core.TypeOf[*fakeAuthenticationHandler]())
}

func assertSchemePanic(t *testing.T, action func()) {
	t.Helper()
	defer func() {
		if recover() == nil {
			t.Fatal("expected panic")
		}
	}()
	action()
}
