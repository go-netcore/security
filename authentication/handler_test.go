package authentication

import (
	"testing"

	abshttp "github.com/go-netcore/abs/http"
	"github.com/go-netcore/abs/security/authentication"
	"github.com/go-netcore/core"
	"github.com/go-netcore/options"
)

func TestHandlerInitializeLoadsNamedOptions(t *testing.T) {
	monitor := &handlerOptionsMonitor{values: map[string]*handlerOptions{}}
	options := &handlerOptions{}
	options.SchemeOptions.Ctor()
	options.Events().Set("event-source")
	monitor.values["Bearer"] = options

	handler := core.New[*Handler[*handlerOptions]](monitor)
	scheme := core.New[*authentication.Scheme]("Bearer", "Bearer", core.TypeOf[*fakeAuthenticationHandler]())
	handler.Initialize(scheme)

	if handler.Scheme != scheme || handler.Events != "event-source" {
		t.Fatalf("handler initialization scheme=%#v events=%#v", handler.Scheme, handler.Events)
	}
}

func TestHandlerInitializeWithoutOptionsIsSafe(t *testing.T) {
	handler := &Handler[*handlerOptions]{}
	handler.Initialize(core.New[*authentication.Scheme]("Bearer", "Bearer", core.TypeOf[*fakeAuthenticationHandler]()))
	handler.Initialize(nil)

	if handler.Scheme == nil {
		t.Fatal("scheme was not assigned")
	}
}

func TestBaseContextExposesRequestState(t *testing.T) {
	request := &contextTestRequest{}
	response := &contextTestResponse{}
	ctx := &contextTestContext{request: request, response: response}
	scheme := core.New[*authentication.Scheme]("Bearer", "Bearer", core.TypeOf[*fakeAuthenticationHandler]())
	options := &handlerOptions{}
	options.SchemeOptions.Ctor()

	base := core.New[*BaseContext[*handlerOptions]](ctx, scheme, options)
	if base.Scheme() != scheme || base.HttpContext() != ctx || base.Request() != request || base.Response() != response {
		t.Fatal("BaseContext did not expose the wrapped request state")
	}
}

type handlerOptions struct {
	authentication.SchemeOptions
}

func (t *handlerOptions) Ctor() {
	t.SchemeOptions.Ctor()
}

type handlerOptionsMonitor struct {
	values map[string]*handlerOptions
}

func (t *handlerOptionsMonitor) CurrentValue() *handlerOptions { return t.values[""] }
func (t *handlerOptionsMonitor) Get(name string) *handlerOptions {
	return t.values[name]
}
func (t *handlerOptionsMonitor) OnChange(core.A2[*handlerOptions, string]) options.IOptionsChangeSubscription {
	return nil
}
func (t *handlerOptionsMonitor) LastError() error { return nil }

type contextTestContext struct {
	abshttp.IHttpContext
	request  abshttp.IHttpRequest
	response abshttp.IHttpResponse
}

func (t *contextTestContext) Request() abshttp.IHttpRequest   { return t.request }
func (t *contextTestContext) Response() abshttp.IHttpResponse { return t.response }

type contextTestRequest struct{ abshttp.IHttpRequest }
type contextTestResponse struct{ abshttp.IHttpResponse }
