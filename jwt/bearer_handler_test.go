package jwt

import (
	"errors"
	"strings"
	"testing"
	"time"

	abshttp "github.com/go-netcore/abs/http"
	"github.com/go-netcore/abs/http/features"
	"github.com/go-netcore/abs/http/header"
	"github.com/go-netcore/abs/security"
	"github.com/go-netcore/abs/security/authentication"
	"github.com/go-netcore/core"
	"github.com/go-netcore/core/threading"
	"github.com/go-netcore/security/jwt/jwtClaimNames"
)

func TestBearerHandlerRunsEventsAndBuildsPrincipal(t *testing.T) {
	options := testBearerOptions()
	tokenHandler := &SecurityTokenHandler{}
	encoded, err := tokenHandler.GenerateWithError(testSecurityToken([]*security.Claim{
		core.New[*security.Claim](jwtClaimNames.Name, "alice"),
	}, time.Hour), options)
	if err != nil {
		t.Fatalf("GenerateWithError() error = %v", err)
	}

	var messageCalled, validatedCalled bool
	events := &BearerEvents{
		OnMessageReceived: func(context *MessageReceivedContext) threading.Task {
			messageCalled = true
			context.Token = context.Request().Query().Get()["access_token"][0]
			return threading.CompletedTask()
		},
		OnTokenValidated: func(context *TokenValidatedContext) threading.Task {
			validatedCalled = true
			if context.Principal == nil || context.Principal.Identity().Name() != "alice" {
				t.Fatalf("TokenValidated principal = %#v", context.Principal)
			}
			return threading.CompletedTask()
		},
	}
	handler := testBearerHandler(options, events)
	ctx := &fakeHTTPContext{request: &fakeHTTPRequest{query: map[string][]string{"access_token": {encoded}}}}

	result := handler.AuthenticateAsync(ctx).Result()
	if !messageCalled || !validatedCalled {
		t.Fatalf("events called: message=%v validated=%v", messageCalled, validatedCalled)
	}
	if result == nil || !result.Succeeded() {
		t.Fatalf("authenticate result = %#v", result)
	}
	if result.Principal().Get().Identity().Name() != "alice" {
		t.Fatalf("principal name = %q", result.Principal().Get().Identity().Name())
	}
}

func TestBearerHandlerFailureRunsFailedEvent(t *testing.T) {
	options := testBearerOptions()
	var failedCalled bool
	var failedError error
	events := &BearerEvents{
		OnAuthenticationFailed: func(context *FailedContext) threading.Task {
			failedCalled = true
			failedError = context.Error
			return threading.CompletedTask()
		},
	}
	handler := testBearerHandler(options, events)
	ctx := &fakeHTTPContext{request: &fakeHTTPRequest{}}

	result := handler.AuthenticateAsync(ctx).Result()
	if result == nil || result.Succeeded() {
		t.Fatalf("authenticate result = %#v", result)
	}
	if !failedCalled || failedError == nil {
		t.Fatalf("failed event called=%v error=%v", failedCalled, failedError)
	}
	if result.Failure().Get() == nil {
		t.Fatal("failed result has no failure detail")
	}
}

func TestBearerHandlerTokenValidatedCanRejectPrincipal(t *testing.T) {
	options := testBearerOptions()
	tokenHandler := &SecurityTokenHandler{}
	encoded, err := tokenHandler.GenerateWithError(testSecurityToken([]*security.Claim{
		core.New[*security.Claim](jwtClaimNames.Name, "alice"),
	}, time.Hour), options)
	if err != nil {
		t.Fatalf("GenerateWithError() error = %v", err)
	}
	var failedCalled bool
	events := &BearerEvents{
		OnTokenValidated: func(context *TokenValidatedContext) threading.Task {
			context.Principal = nil
			return threading.CompletedTask()
		},
		OnAuthenticationFailed: func(context *FailedContext) threading.Task {
			failedCalled = true
			return threading.CompletedTask()
		},
	}
	handler := testBearerHandler(options, events)
	ctx := &fakeHTTPContext{request: &fakeHTTPRequest{authorization: "Bearer " + encoded}}

	result := handler.AuthenticateAsync(ctx).Result()
	if result == nil || result.Succeeded() {
		t.Fatalf("authenticate result = %#v", result)
	}
	if !failedCalled {
		t.Fatal("TokenValidated rejection did not trigger AuthenticationFailed")
	}
}

func TestBearerHandlerTokenValidatedTaskFailureFailsClosed(t *testing.T) {
	options := testBearerOptions()
	tokenHandler := &SecurityTokenHandler{}
	encoded, err := tokenHandler.GenerateWithError(testSecurityToken([]*security.Claim{
		core.New[*security.Claim](jwtClaimNames.Name, "alice"),
	}, time.Hour), options)
	if err != nil {
		t.Fatalf("GenerateWithError() error = %v", err)
	}
	events := &BearerEvents{
		OnTokenValidated: func(*TokenValidatedContext) threading.Task {
			task := threading.NewTask(func(...any) {
				panic("token rejected")
			})
			task.Catch(func(error) {})
			task.Start(nil)
			return task
		},
	}
	handler := testBearerHandler(options, events)
	ctx := &fakeHTTPContext{request: &fakeHTTPRequest{authorization: "Bearer " + encoded}}

	result := handler.AuthenticateAsync(ctx).Result()
	if result == nil || result.Succeeded() || result.Failure().Get() == nil {
		t.Fatalf("authenticate result = %#v", result)
	}
}

func TestBearerHandlerMessageReceivedTaskFailureFailsClosed(t *testing.T) {
	events := &BearerEvents{
		OnMessageReceived: func(*MessageReceivedContext) threading.Task {
			task := threading.NewTask(func(...any) {
				panic("message rejected")
			})
			task.Catch(func(error) {})
			task.Start(nil)
			return task
		},
	}
	handler := testBearerHandler(testBearerOptions(), events)
	ctx := &fakeHTTPContext{request: &fakeHTTPRequest{authorization: "Bearer token"}}

	result := handler.AuthenticateAsync(ctx).Result()
	if result == nil || result.Succeeded() || result.Failure().Get() == nil {
		t.Fatalf("authenticate result = %#v", result)
	}
}

func TestBearerHandlerChallengeAndForbidEvents(t *testing.T) {
	options := testBearerOptions()
	var challengeCalled, forbiddenCalled bool
	events := &BearerEvents{
		OnChallenge: func(context *ChallengeContext) threading.Task {
			challengeCalled = true
			return threading.CompletedTask()
		},
		OnForbidden: func(context *ForbiddenContext) threading.Task {
			forbiddenCalled = true
			return threading.CompletedTask()
		},
	}
	handler := testBearerHandler(options, events)
	response := &fakeHTTPResponse{headers: header.NewDefaultHeader()}
	ctx := &fakeHTTPContext{request: &fakeHTTPRequest{}, response: response}

	handler.ChallengeAsync(ctx).Wait()
	if !challengeCalled || response.statusCode != 401 {
		t.Fatalf("challenge called=%v status=%d", challengeCalled, response.statusCode)
	}
	if response.headers.Get("WWW-Authenticate") != `Bearer, realm="go-netcore"` {
		t.Fatalf("WWW-Authenticate = %q", response.headers.Get("WWW-Authenticate"))
	}

	handler.ForbidAsync(ctx).Wait()
	if !forbiddenCalled || response.statusCode != 403 {
		t.Fatalf("forbid called=%v status=%d", forbiddenCalled, response.statusCode)
	}
}

func TestBearerChallengeIncludesSafeErrorDetails(t *testing.T) {
	options := testBearerOptions()
	options.ChallengeRealm = `api "gateway"`
	options.IncludeErrorDetails = true
	handler := testBearerHandler(options, nil)
	response := &fakeHTTPResponse{headers: header.NewDefaultHeader()}
	collection := core.New[*features.FeatureCollection]()
	features.Set[authentication.IAuthenticateResultFeature](&challengeResultFeature{
		result: failedAuthenticationResult(errors.New("internal signing detail")),
	}, collection)
	ctx := &fakeHTTPContext{request: &fakeHTTPRequest{}, response: response, features: collection}

	handler.ChallengeAsync(ctx).Wait()
	value := response.headers.Get("WWW-Authenticate")
	if value != `Bearer, realm="api \"gateway\"", error="invalid_token", error_description="The access token is invalid or expired"` {
		t.Fatalf("WWW-Authenticate = %q", value)
	}
	if strings.Contains(value, "internal signing detail") {
		t.Fatal("challenge leaked the internal authentication error")
	}
}

func TestBearerEventsNilCallbacksAreSafe(t *testing.T) {
	events := &BearerEvents{}
	events.AuthenticationFailed(&FailedContext{}).Wait()
	events.Forbidden(&ForbiddenContext{}).Wait()
	events.MessageReceived(&MessageReceivedContext{}).Wait()
	events.TokenValidated(&TokenValidatedContext{}).Wait()
	events.Challenge(&ChallengeContext{}).Wait()
}

func TestBearerHandlerEventFailureFailsClosed(t *testing.T) {
	options := testBearerOptions()
	tokenHandler := &SecurityTokenHandler{}
	encoded, err := tokenHandler.GenerateWithError(testSecurityToken(nil, time.Hour), options)
	if err != nil {
		t.Fatalf("GenerateWithError() error = %v", err)
	}

	t.Run("message received", func(t *testing.T) {
		handler := testBearerHandler(options, &BearerEvents{
			OnMessageReceived: func(*MessageReceivedContext) threading.Task {
				return failedJWTEventTask()
			},
		})
		ctx := &fakeHTTPContext{request: &fakeHTTPRequest{authorization: "Bearer " + encoded}}
		result := waitForBearerResult(t, handler.AuthenticateAsync(ctx))
		if result == nil || result.Succeeded() || result.Failure().Get() == nil {
			t.Fatalf("authenticate result = %#v", result)
		}
		if !strings.Contains(result.Failure().Get().Error(), "message received event failed") {
			t.Fatalf("failure = %v", result.Failure().Get())
		}
	})

	t.Run("token validated", func(t *testing.T) {
		handler := testBearerHandler(options, &BearerEvents{
			OnTokenValidated: func(*TokenValidatedContext) threading.Task {
				return failedJWTEventTask()
			},
		})
		ctx := &fakeHTTPContext{request: &fakeHTTPRequest{authorization: "Bearer " + encoded}}
		result := waitForBearerResult(t, handler.AuthenticateAsync(ctx))
		if result == nil || result.Succeeded() || result.Failure().Get() == nil {
			t.Fatalf("authenticate result = %#v", result)
		}
		if !strings.Contains(result.Failure().Get().Error(), "token validated event failed") {
			t.Fatalf("failure = %v", result.Failure().Get())
		}
	})
}

func TestBearerChallengeAndForbidSurfaceEventFailureWithoutChangingStatus(t *testing.T) {
	handler := testBearerHandler(testBearerOptions(), &BearerEvents{
		OnChallenge: func(*ChallengeContext) threading.Task {
			return failedJWTEventTask()
		},
		OnForbidden: func(*ForbiddenContext) threading.Task {
			return failedJWTEventTask()
		},
	})
	response := &fakeHTTPResponse{headers: header.NewDefaultHeader()}
	ctx := &fakeHTTPContext{request: &fakeHTTPRequest{}, response: response}

	challengeTask := handler.ChallengeAsync(ctx)
	waitForJWTTask(t, challengeTask)
	if response.statusCode != 401 {
		t.Fatalf("challenge status = %d, want 401", response.statusCode)
	}
	if response.headers.Get("WWW-Authenticate") != `Bearer, realm="go-netcore"` {
		t.Fatalf("WWW-Authenticate = %q", response.headers.Get("WWW-Authenticate"))
	}
	assertJWTEventFailure(t, challengeTask)

	forbidTask := handler.ForbidAsync(ctx)
	waitForJWTTask(t, forbidTask)
	if response.statusCode != 403 {
		t.Fatalf("forbid status = %d, want 403", response.statusCode)
	}
	assertJWTEventFailure(t, forbidTask)
}

func TestBearerEventCallbackPanicIsConvertedToFailure(t *testing.T) {
	events := &BearerEvents{
		OnMessageReceived: func(*MessageReceivedContext) threading.Task {
			panic("event callback failed")
		},
	}
	task := events.MessageReceived(&MessageReceivedContext{})
	waitForJWTTask(t, task)
	if !task.IsCanceled() {
		t.Fatal("event callback panic did not fail the task")
	}
	failed, ok := task.(threading.TaskWithError)
	if !ok {
		t.Fatal("event callback failure is not observable through TaskWithError")
	}
	if failed.Error() == nil || !strings.Contains(failed.Error().Error(), "panicked") {
		t.Fatalf("event callback failure = %v", failed.Error())
	}
}

func testBearerHandler(options *BearerOptions, events *BearerEvents) *BearerHandler {
	scheme := core.New[*authentication.Scheme]("Bearer", "Bearer", core.TypeOf[*BearerHandler]())
	handler := &BearerHandler{_tokenHandler: &SecurityTokenHandler{}}
	handler.Scheme = scheme
	handler.Options = options
	handler.Events = events
	return handler
}

type fakeHTTPContext struct {
	abshttp.IHttpContext
	request  abshttp.IHttpRequest
	response abshttp.IHttpResponse
	features features.IFeatureCollection
}

func (t *fakeHTTPContext) Request() abshttp.IHttpRequest         { return t.request }
func (t *fakeHTTPContext) Response() abshttp.IHttpResponse       { return t.response }
func (t *fakeHTTPContext) Features() features.IFeatureCollection { return t.features }

type fakeHTTPRequest struct {
	abshttp.IHttpRequest
	authorization string
	query         map[string][]string
}

func (t *fakeHTTPRequest) Headers() header.IHeader {
	headers := header.NewDefaultHeader()
	if t.authorization != "" {
		headers.Set("Authorization", t.authorization)
	}
	return headers
}

func (t *fakeHTTPRequest) Query() core.Property[map[string][]string] {
	return core.PropertyFactory(func() map[string][]string { return t.query }, func(value map[string][]string) { t.query = value })
}

type fakeHTTPResponse struct {
	abshttp.IHttpResponse
	statusCode int
	headers    header.IHeader
}

func (t *fakeHTTPResponse) StatusCode() core.Property[int] {
	return core.PropertyFactory(func() int { return t.statusCode }, func(value int) { t.statusCode = value })
}

func (t *fakeHTTPResponse) Headers() header.IHeader { return t.headers }

func (t *fakeHTTPResponse) CompleteAsync() threading.Task { return threading.CompletedTask() }

type challengeResultFeature struct {
	result authentication.IAuthenticateResult
}

func (t *challengeResultFeature) AuthenticationResult() core.Property[authentication.IAuthenticateResult] {
	return core.PropertyFactory(func() authentication.IAuthenticateResult { return t.result }, func(authentication.IAuthenticateResult) {})
}

func failedJWTEventTask() threading.Task {
	return threading.RunTaskWithError(func(...any) error {
		return errors.New("JWT event task failed")
	}, nil)
}

func waitForBearerResult(t *testing.T, task threading.TaskAny[authentication.IAuthenticateResult]) authentication.IAuthenticateResult {
	t.Helper()
	result := make(chan authentication.IAuthenticateResult, 1)
	go func() {
		result <- task.Result()
	}()
	select {
	case value := <-result:
		return value
	case <-time.After(time.Second):
		t.Fatal("Bearer authentication did not complete")
		return nil
	}
}

func waitForJWTTask(t *testing.T, task threading.Task) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		task.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Bearer security task did not complete")
	}
}

func assertJWTEventFailure(t *testing.T, task threading.Task) {
	t.Helper()
	if !task.IsCanceled() {
		t.Fatal("event failure did not produce a failed task")
	}
	failed, ok := task.(threading.TaskWithError)
	if !ok {
		t.Fatal("event failure was not observable through TaskWithError")
	}
	if failed.Error() == nil {
		t.Fatal("event failure was not observable through TaskWithError")
	}
	if !strings.Contains(failed.Error().Error(), "JWT event task failed") {
		t.Fatalf("event failure = %v", failed.Error())
	}
}
