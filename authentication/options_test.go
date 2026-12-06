package authentication

import (
	"testing"

	"github.com/go-netcore/core"
)

func TestAuthenticationOptionsSchemeSnapshots(t *testing.T) {
	options := core.New[*Options]()
	options.AddScheme("Bearer", configureTestScheme)
	if len(options.Schemes()) != 1 || len(options.SchemesMap()) != 1 {
		t.Fatalf("scheme registrations = %d/%d", len(options.Schemes()), len(options.SchemesMap()))
	}
	schemes := options.Schemes()
	schemes[0] = nil
	if options.Schemes()[0] == nil {
		t.Fatal("Schemes() exposed the internal slice")
	}
	schemeMap := options.SchemesMap()
	delete(schemeMap, "Bearer")
	if options.SchemesMap()["Bearer"] == nil {
		t.Fatal("SchemesMap() exposed the internal map")
	}
}

func TestAuthenticationOptionsRejectInvalidSchemes(t *testing.T) {
	options := core.New[*Options]()
	assertSchemePanic(t, func() { options.AddScheme("", configureTestScheme) })
	assertSchemePanic(t, func() { options.AddScheme("nil-config", nil) })
	options.AddScheme("duplicate", configureTestScheme)
	assertSchemePanic(t, func() { options.AddScheme("duplicate", configureTestScheme) })

	builder := &SchemeBuilder{}
	assertSchemePanic(t, func() { builder.Build() })
	builder.CtorName("test")
	assertSchemePanic(t, func() { builder.Build() })
}
