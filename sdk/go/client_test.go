package relink

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// seen is a request as the test server received it.
type seen struct {
	Method string
	Path   string // escaped, as sent
	Query  string
	Header http.Header
	Body   string
}

// reply is one scripted answer.
type reply struct {
	status int
	header map[string]string
	body   string
	hang   time.Duration // wait this long (or until the request is gone) first
}

func ok(body string) reply { return reply{status: 200, body: body} }

func apiErr(status int, code string) reply {
	return reply{status: status, body: `{"error":{"code":"` + code + `","message":"m","request_id":"r1"}}`}
}

// fake is an HTTP server that answers from a script and records requests.
// Once the script runs out it repeats the last answer.
type fake struct {
	t      *testing.T
	srv    *httptest.Server
	mu     sync.Mutex
	script []reply
	got    []seen
	waits  []time.Duration
}

func newFake(t *testing.T, script ...reply) *fake {
	f := &fake{t: t, script: script}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fake) serve(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	f.got = append(f.got, seen{r.Method, r.URL.EscapedPath(), r.URL.RawQuery, r.Header.Clone(), string(body)})
	rep := reply{status: 200, body: "{}"}
	if len(f.script) > 0 {
		rep = f.script[0]
		if len(f.script) > 1 {
			f.script = f.script[1:]
		}
	}
	f.mu.Unlock()
	if rep.hang > 0 {
		select {
		case <-time.After(rep.hang):
		case <-r.Context().Done():
			return
		}
	}
	for k, v := range rep.header {
		w.Header().Set(k, v)
	}
	if rep.status == 0 {
		rep.status = 200
	}
	w.WriteHeader(rep.status)
	io.WriteString(w, rep.body)
}

// client is a client of the fake that records its waits instead of sleeping.
func (f *fake) client(opts ...Option) *Client {
	c := NewClient(f.srv.URL+"/", "rlk_test", opts...)
	c.sleep = func(ctx context.Context, d time.Duration) error {
		f.mu.Lock()
		f.waits = append(f.waits, d)
		f.mu.Unlock()
		return ctx.Err()
	}
	c.jitter = func() float64 { return 0.5 }
	return c
}

func (f *fake) requests() []seen {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.got)
}

func (f *fake) only() seen {
	f.t.Helper()
	got := f.requests()
	if len(got) != 1 {
		f.t.Fatalf("%d requests, want 1: %+v", len(got), got)
	}
	return got[0]
}

const linkBody = `{"code":"spring","domain":null,"short_url":"https://rl.ink/spring","destinations":[],
"redirect_type":302,"expires_at":null,"max_clicks":null,"geo":null,"fallback_url":null,"enabled":true,
"health_check":false,"health_checked_at":null,"rules":[],"app":null,"protection":null,
"conversion_window_days":null,"optimize_conversions":false,"tags":[],"folder":null,"takedown":null,"probation_until":null,
"version":1,"created_at":"2027-01-04T09:00:00Z","updated_at":"2027-01-04T09:00:00Z"}`

var ctx = context.Background()

var uuidV4 = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

func TestAReadGoesToV2WithKeyAndWorkspaceAndNoIdempotencyKey(t *testing.T) {
	f := newFake(t, ok(linkBody))
	link, err := f.client(WithWorkspace("acme")).GetLink(ctx, Code("spring"))
	if err != nil {
		t.Fatal(err)
	}
	if link.Code != "spring" || link.Version != 1 {
		t.Fatalf("link = %+v", link)
	}
	r := f.only()
	if r.Method != "GET" || r.Path != "/v2/links/spring" || r.Query != "" || r.Body != "" {
		t.Fatalf("request = %+v", r)
	}
	want := map[string]string{
		"Authorization":    "Bearer rlk_test",
		"Accept":           "application/json",
		"User-Agent":       UserAgent,
		"Relink-Workspace": "acme",
		"Idempotency-Key":  "",
		"If-Match":         "",
		"Content-Type":     "",
	}
	for k, v := range want {
		if got := r.Header.Get(k); got != v {
			t.Errorf("%s = %q, want %q", k, got, v)
		}
	}
}

func TestALinkOnACustomDomainIsNamedByItsDomainAndPathsAreEncoded(t *testing.T) {
	f := newFake(t, ok(linkBody))
	c := f.client()
	if _, err := c.GetLink(ctx, LinkKey{Code: "a/b c?", Domain: "go.example.com"}); err != nil {
		t.Fatal(err)
	}
	r := f.only()
	if r.Path != "/v2/links/a%2Fb%20c%3F" || r.Query != "domain=go.example.com" {
		t.Fatalf("request = %+v", r)
	}
	if r.Header.Get("Relink-Workspace") != "" {
		t.Fatal("a workspace was sent")
	}
	domain := "go.example.com"
	if k := KeyOf(&Link{Code: "x", Domain: &domain}); k != (LinkKey{"x", "go.example.com"}) {
		t.Fatalf("KeyOf = %+v", k)
	}
	if k := KeyOf(&Link{Code: "x"}); k != Code("x") {
		t.Fatalf("KeyOf = %+v", k)
	}
}

func TestEveryWriteGetsItsOwnRandomKeyAndAJSONBody(t *testing.T) {
	f := newFake(t, ok(linkBody))
	c := f.client()
	body := CreateLink{URL: Some("https://example.com"), Alias: Some("spring")}
	for range 2 {
		if _, err := c.CreateLink(ctx, body); err != nil {
			t.Fatal(err)
		}
	}
	if err := c.DeleteLink(ctx, Code("spring")); err != nil {
		t.Fatal(err)
	}
	got := f.requests()
	keys := map[string]bool{}
	for _, r := range got {
		k := r.Header.Get("Idempotency-Key")
		if !uuidV4.MatchString(k) {
			t.Fatalf("Idempotency-Key = %q", k)
		}
		keys[k] = true
	}
	if len(keys) != 3 {
		t.Fatalf("keys = %v", keys)
	}
	r := got[0]
	if r.Method != "POST" || r.Path != "/v2/links" || r.Header.Get("Content-Type") != "application/json" {
		t.Fatalf("request = %+v", r)
	}
	if r.Body != `{"alias":"spring","url":"https://example.com"}` {
		t.Fatalf("body = %s", r.Body)
	}
	if d := got[2]; d.Method != "DELETE" || d.Body != "" || d.Header.Get("Content-Type") != "" {
		t.Fatalf("delete = %+v", d)
	}
}

func TestAPatchLeavesOutWhatWasNotSetAndWritesNullForNil(t *testing.T) {
	f := newFake(t, ok(linkBody))
	if _, err := f.client().UpdateLink(ctx, Code("spring"), PatchLink{Geo: Some[*Geo](nil)}); err != nil {
		t.Fatal(err)
	}
	if r := f.only(); r.Method != "PATCH" || r.Body != `{"geo":null}` {
		t.Fatalf("request = %+v", r)
	}
}

func TestAGivenKeyAndIfMatchAreSentAsTheyAre(t *testing.T) {
	f := newFake(t, ok(linkBody))
	_, err := f.client().UpdateLink(ctx, Code("spring"), PatchLink{Enabled: Some(false)},
		WithIdempotencyKey("my-key"), WithIfMatch(`"v3"`))
	if err != nil {
		t.Fatal(err)
	}
	r := f.only()
	if r.Header.Get("Idempotency-Key") != "my-key" || r.Header.Get("If-Match") != `"v3"` {
		t.Fatalf("headers = %v", r.Header)
	}
}

func Test429WaitsForRetryAfterSecondsAndRetriesWithTheSameKeyAndBody(t *testing.T) {
	limited := apiErr(429, "resource_exhausted")
	limited.header = map[string]string{"Retry-After": "2"}
	f := newFake(t, limited, ok(linkBody))
	if _, err := f.client().CreateLink(ctx, CreateLink{URL: Some("https://example.com")}); err != nil {
		t.Fatal(err)
	}
	got := f.requests()
	if len(got) != 2 || !slices.Equal(f.waits, []time.Duration{2 * time.Second}) {
		t.Fatalf("%d requests, waits %v", len(got), f.waits)
	}
	if got[0].Header.Get("Idempotency-Key") != got[1].Header.Get("Idempotency-Key") || got[0].Body != got[1].Body {
		t.Fatalf("the retry differs: %+v", got)
	}
}

func Test503HonoursRetryAfterAsAnHTTPDate(t *testing.T) {
	at := time.Now().Add(5 * time.Second).UTC().Format(http.TimeFormat)
	busy := reply{status: 503, body: "busy", header: map[string]string{"Retry-After": at}}
	f := newFake(t, busy, ok(linkBody))
	if _, err := f.client().GetLink(ctx, Code("spring")); err != nil {
		t.Fatal(err)
	}
	if len(f.waits) != 1 || f.waits[0] < 3*time.Second || f.waits[0] > 5*time.Second {
		t.Fatalf("waits = %v", f.waits)
	}
}

func TestAKeyStillInUseIsRetriedOtherConflictsAreNot(t *testing.T) {
	f := newFake(t, apiErr(409, "idempotency_in_progress"), ok(linkBody))
	if _, err := f.client().CreateLink(ctx, CreateLink{}); err != nil {
		t.Fatal(err)
	}
	if n := len(f.requests()); n != 2 {
		t.Fatalf("%d requests", n)
	}

	f = newFake(t, apiErr(409, "already_exists"), ok(linkBody))
	_, err := f.client().CreateLink(ctx, CreateLink{})
	if !errors.Is(err, ErrorCodeAlreadyExists) || len(f.requests()) != 1 {
		t.Fatalf("err = %v after %d requests", err, len(f.requests()))
	}
}

func TestWithoutRetryAfterWaitsBackOffExponentiallyWithJitter(t *testing.T) {
	f := newFake(t, reply{status: 503}, reply{status: 503}, reply{status: 503}, ok(linkBody))
	if _, err := f.client().GetLink(ctx, Code("spring")); err != nil {
		t.Fatal(err)
	}
	want := []time.Duration{125 * time.Millisecond, 250 * time.Millisecond, 500 * time.Millisecond}
	if !slices.Equal(f.waits, want) {
		t.Fatalf("waits = %v, want %v", f.waits, want)
	}
	c := NewClient("http://x", "k", WithMaxRetryDelay(time.Second))
	c.jitter = func() float64 { return 0.999 }
	if d := c.backoff(10); d > time.Second {
		t.Fatalf("backoff(10) = %v", d)
	}
	if d := c.backoff(100); d > time.Second || d < 900*time.Millisecond {
		t.Fatalf("backoff(100) = %v", d)
	}
}

func TestGivesUpAfterMaxRetriesAndReturnsTheLastAnswer(t *testing.T) {
	f := newFake(t, apiErr(503, "unavailable"))
	_, err := f.client(WithMaxRetries(2)).GetLink(ctx, Code("spring"))
	var e *APIError
	if !errors.As(err, &e) || e.Status != 503 || e.Code != ErrorCodeUnavailable || e.RequestID != "r1" {
		t.Fatalf("err = %#v", err)
	}
	if n := len(f.requests()); n != 3 || len(f.waits) != 2 {
		t.Fatalf("%d requests, waits %v", n, f.waits)
	}
	if e.Error() != "relink: 503 unavailable: m (request r1)" {
		t.Fatalf("message = %q", e.Error())
	}
}

func TestARetryAfterLongerThanMaxRetryDelayIsReturnedAtOnce(t *testing.T) {
	limited := apiErr(429, "resource_exhausted")
	limited.header = map[string]string{"Retry-After": "120"}
	f := newFake(t, limited)
	_, err := f.client().GetLink(ctx, Code("spring"))
	var e *APIError
	if !errors.As(err, &e) {
		t.Fatalf("err = %v", err)
	}
	if d, ok := e.RetryAfter.Get(); !ok || d != 2*time.Minute {
		t.Fatalf("RetryAfter = %v, %v", d, ok)
	}
	if len(f.requests()) != 1 || len(f.waits) != 0 {
		t.Fatalf("%d requests, waits %v", len(f.requests()), f.waits)
	}
}

func TestOtherErrorsAreNotRetried(t *testing.T) {
	for _, status := range []int{400, 401, 403, 404, 412, 500, 502, 504} {
		f := newFake(t, reply{status: status, body: "no"})
		_, err := f.client().GetLink(ctx, Code("spring"))
		var e *APIError
		if !errors.As(err, &e) || e.Status != status || len(f.requests()) != 1 {
			t.Fatalf("%d: err = %v after %d requests", status, err, len(f.requests()))
		}
		if _, ok := e.RetryAfter.Get(); ok {
			t.Fatalf("%d: RetryAfter is set", status)
		}
	}
}

func TestAnErrorPageThatIsNotTheAPIsJSONGetsACodeFromItsStatus(t *testing.T) {
	cases := []struct {
		status int
		body   string
		code   ErrorCode
		msg    string
	}{
		{502, "<html>bad gateway</html>", ErrorCodeBadGateway, "<html>bad gateway</html>"},
		{504, "", ErrorCodeGatewayTimeout, "HTTP 504"},
		{413, `{"message":"too big"}`, ErrorCodePayloadTooLarge, `{"message":"too big"}`},
		{418, "teapot", ErrorCodeInvalidArgument, "teapot"},
		{599, "x", ErrorCodeInternal, "x"},
		{500, strings.Repeat("é", 300), ErrorCodeInternal, strings.Repeat("é", 200)},
		{400, `{"error":{"code":7}}`, ErrorCodeInvalidArgument, `{"error":{"code":7}}`},
	}
	for _, tc := range cases {
		f := newFake(t, reply{status: tc.status, body: tc.body})
		_, err := f.client().GetLink(ctx, Code("spring"))
		var e *APIError
		if !errors.As(err, &e) || e.Code != tc.code || e.Message != tc.msg || e.RequestID != "" {
			t.Fatalf("%d %q: err = %#v", tc.status, tc.body, err)
		}
	}
}

func TestACodeFromANewerServerPassesThrough(t *testing.T) {
	f := newFake(t, reply{status: 400, body: `{"error":{"code":"brand_new","message":{"x":1}}}`})
	_, err := f.client().GetLink(ctx, Code("spring"))
	var e *APIError
	if !errors.As(err, &e) || e.Code != "brand_new" || e.Message != `{"x":1}` {
		t.Fatalf("err = %#v", err)
	}
	if errors.Is(err, ErrorCodeInvalidArgument) || !errors.Is(err, ErrorCode("brand_new")) {
		t.Fatal("errors.Is matched the wrong code")
	}
}

// errorCodes lists the ErrorCode constants the generator wrote.
func errorCodes(t *testing.T) []ErrorCode {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), "models.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var codes []ErrorCode
	for _, decl := range file.Decls {
		g, ok := decl.(*ast.GenDecl)
		if !ok || g.Tok != token.CONST {
			continue
		}
		for _, spec := range g.Specs {
			v := spec.(*ast.ValueSpec)
			if id, ok := v.Type.(*ast.Ident); ok && id.Name == "ErrorCode" {
				s, err := strconv.Unquote(v.Values[0].(*ast.BasicLit).Value)
				if err != nil {
					t.Fatal(err)
				}
				codes = append(codes, ErrorCode(s))
			}
		}
	}
	return codes
}

func TestEveryErrorCodeIsATypedErrorForErrorsIs(t *testing.T) {
	codes := errorCodes(t)
	if len(codes) < 20 {
		t.Fatalf("only %d error codes found", len(codes))
	}
	for _, code := range codes {
		f := newFake(t, apiErr(400, string(code)))
		_, err := f.client(WithMaxRetries(0)).GetLink(ctx, Code("spring"))
		if !errors.Is(err, code) {
			t.Fatalf("errors.Is(%v, %s) is false", err, code)
		}
		wrapped := fmt.Errorf("context: %w", err)
		var e *APIError
		if !errors.As(wrapped, &e) || e.Code != code || !errors.Is(wrapped, code) {
			t.Fatalf("%s: wrapped error lost its code", code)
		}
		for _, other := range codes {
			if other != code && errors.Is(err, other) {
				t.Fatalf("%s matched %s", code, other)
			}
		}
		if code.Error() != "relink: "+string(code) {
			t.Fatalf("%s.Error() = %q", code, code.Error())
		}
	}
}

// failing is a transport whose first n round trips fail to connect.
type failing struct {
	mu    sync.Mutex
	n     int
	calls int
	next  http.RoundTripper
}

func (f *failing) RoundTrip(r *http.Request) (*http.Response, error) {
	f.mu.Lock()
	f.calls++
	fail := f.calls <= f.n
	f.mu.Unlock()
	if fail {
		return nil, &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}
	}
	return f.next.RoundTrip(r)
}

func TestAFailedConnectionIsRetriedForReadsAndKeyedWritesNotImports(t *testing.T) {
	f := newFake(t, ok(linkBody))
	tr := &failing{n: 2, next: http.DefaultTransport}
	c := f.client(WithHTTPClient(&http.Client{Transport: tr}))
	if _, err := c.GetLink(ctx, Code("spring")); err != nil {
		t.Fatal(err)
	}
	tr.n, tr.calls = 1, 0
	if _, err := c.CreateLink(ctx, CreateLink{}); err != nil {
		t.Fatal(err)
	}
	tr.n, tr.calls = 1, 0
	_, err := c.CreateImport(ctx, strings.NewReader("url\nhttps://example.com\n"), ImportCSV)
	var op *net.OpError
	if !errors.As(err, &op) || tr.calls != 1 {
		t.Fatalf("import: err = %v after %d calls", err, tr.calls)
	}
	if len(f.waits) != 3 {
		t.Fatalf("waits = %v", f.waits)
	}
}

func TestAnImportIsNotRetriedOn503AndItsBodyIsStreamed(t *testing.T) {
	f := newFake(t, reply{status: 503, header: map[string]string{"Retry-After": "1"}})
	r, w := io.Pipe()
	go func() {
		io.WriteString(w, `{"url":"https://example.com/a"}`+"\n")
		io.WriteString(w, `{"url":"https://example.com/b"}`+"\n")
		w.Close()
	}()
	_, err := f.client().CreateImport(ctx, r, ImportNDJSON)
	if !errors.Is(err, ErrorCodeUnavailable) {
		t.Fatalf("err = %v", err)
	}
	got := f.only()
	if got.Path != "/v2/jobs/import" || got.Header.Get("Content-Type") != "application/x-ndjson" ||
		got.Header.Get("Idempotency-Key") != "" || strings.Count(got.Body, "\n") != 2 {
		t.Fatalf("request = %+v", got)
	}
	if !slices.Contains(got.Header.Values("Transfer-Encoding"), "chunked") && got.Header.Get("Content-Length") != "" {
		// net/http sends an unknown-length body chunked; the server's
		// handler sees it with no Content-Length.
		t.Fatalf("the import was not streamed: %v", got.Header)
	}

	f = newFake(t, ok(`{"id":7,"kind":"import","state":"queued","created_at":"t","created_by":"u",
		"error":null,"failed":0,"finished_at":null,"format":null,"output_url":null,"processed":0,
		"progress":0,"started_at":null,"succeeded":0,"total":0}`))
	job, err := f.client().CreateImport(ctx, strings.NewReader("url\n"), ImportCSV)
	if err != nil || job.ID != 7 || f.only().Header.Get("Content-Type") != "text/csv" {
		t.Fatalf("job = %+v, err = %v", job, err)
	}
}

func TestEachAttemptHasATimeLimitAndAReadThatTimesOutIsRetried(t *testing.T) {
	f := newFake(t, reply{hang: 5 * time.Second}, ok(linkBody))
	c := f.client(WithTimeout(100 * time.Millisecond))
	start := time.Now()
	if _, err := c.GetLink(ctx, Code("spring")); err != nil {
		t.Fatal(err)
	}
	if n := len(f.requests()); n != 2 || time.Since(start) > 3*time.Second {
		t.Fatalf("%d requests in %v", n, time.Since(start))
	}

	// An import that times out is not sent again.
	f = newFake(t, reply{hang: 5 * time.Second})
	_, err := f.client(WithTimeout(100*time.Millisecond)).CreateImport(ctx, strings.NewReader("url\n"), ImportCSV)
	if !errors.Is(err, context.DeadlineExceeded) || len(f.requests()) != 1 {
		t.Fatalf("err = %v after %d requests", err, len(f.requests()))
	}

	// No limit: a slow answer is waited for.
	f = newFake(t, reply{hang: 300 * time.Millisecond, body: linkBody})
	if _, err := f.client(WithTimeout(0)).GetLink(ctx, Code("spring")); err != nil {
		t.Fatal(err)
	}
}

func TestCancellingTheContextStopsTheRequestAndAnyWait(t *testing.T) {
	// During the request: not retried, the context's error comes back.
	f := newFake(t, reply{hang: 5 * time.Second})
	c, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := f.client().GetLink(c, Code("spring"))
	if !errors.Is(err, context.DeadlineExceeded) || len(f.requests()) != 1 || time.Since(start) > 2*time.Second {
		t.Fatalf("err = %v after %d requests in %v", err, len(f.requests()), time.Since(start))
	}

	// During a Retry-After wait, with the real sleep.
	limited := apiErr(429, "resource_exhausted")
	limited.header = map[string]string{"Retry-After": "20"}
	f = newFake(t, limited)
	cl := NewClient(f.srv.URL, "k")
	c2, cancel2 := context.WithCancel(ctx)
	time.AfterFunc(100*time.Millisecond, cancel2)
	start = time.Now()
	_, err = cl.GetLink(c2, Code("spring"))
	if !errors.Is(err, context.Canceled) || time.Since(start) > 2*time.Second {
		t.Fatalf("err = %v in %v", err, time.Since(start))
	}

	// Already cancelled: nothing is sent.
	f = newFake(t, ok(linkBody))
	c3, cancel3 := context.WithCancel(ctx)
	cancel3()
	if _, err := f.client().GetLink(c3, Code("spring")); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	if n := len(f.requests()); n != 0 {
		t.Fatalf("%d requests", n)
	}

	// An iterator stops with the context's error.
	f = newFake(t, ok(`{"jobs":[],"next_cursor":null}`))
	for _, err := range f.client().IterJobs(c3, PageParams{}) {
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v", err)
		}
	}
}

func TestAnAnswerThatIsNotTheModelReturnsADecodeError(t *testing.T) {
	for _, body := range []string{"not json", `{"code":5}`} {
		f := newFake(t, ok(body))
		_, err := f.client().GetLink(ctx, Code("spring"))
		var syntax *json.SyntaxError
		var typ *json.UnmarshalTypeError
		if err == nil || !(errors.As(err, &syntax) || errors.As(err, &typ)) || !strings.HasPrefix(err.Error(), "relink: decoding *relink.Link") {
			t.Fatalf("%q: err = %v", body, err)
		}
	}
}

func TestETagsAreKeptForReturnedResourcesAndForgottenWithThem(t *testing.T) {
	tagged := ok(linkBody)
	tagged.header = map[string]string{"ETag": `"v1"`}
	f := newFake(t, tagged, ok(linkBody))
	c := f.client()
	link, err := c.GetLink(ctx, Code("spring"))
	if err != nil {
		t.Fatal(err)
	}
	if got := c.ETagOf(link); got != `"v1"` {
		t.Fatalf("ETagOf = %q", got)
	}
	untagged, err := c.GetLink(ctx, Code("spring"))
	if err != nil {
		t.Fatal(err)
	}
	copied := *link
	if c.ETagOf(untagged) != "" || c.ETagOf(&copied) != "" || c.ETagOf(*link) != "" || c.ETagOf(&Domain{}) != "" {
		t.Fatal("an ETag was found for a value that was not returned with one")
	}
	for _, v := range []any{&Domain{}, &Template{}, &Webhook{}, "x"} {
		if c.ETagOf(v) != "" {
			t.Fatalf("ETagOf(%T) is set", v)
		}
	}

	link, untagged = nil, nil
	runtime.KeepAlive(link)
	deadline := time.Now().Add(5 * time.Second)
	for {
		runtime.GC()
		c.mu.Lock()
		n := len(c.etags)
		c.mu.Unlock()
		if n == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d ETags still kept", n)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestETagsOfEveryMutableResource(t *testing.T) {
	tag := func(body string) reply {
		r := ok(body)
		r.header = map[string]string{"ETag": `W/"t"`}
		return r
	}
	f := newFake(t, tag(`{"hostname":"go.example.com"}`), tag(`{"name":"t"}`), tag(`{"id":1}`))
	c := f.client()
	d, err1 := c.GetDomain(ctx, "go.example.com")
	tp, err2 := c.GetTemplate(ctx, "t")
	w, err3 := c.GetWebhook(ctx, 1)
	if err := errors.Join(err1, err2, err3); err != nil {
		t.Fatal(err)
	}
	if c.ETagOf(d) != `W/"t"` || c.ETagOf(tp) != `W/"t"` || c.ETagOf(w) != `W/"t"` {
		t.Fatal("an ETag is missing")
	}
}

func TestListsWithoutCursorsReturnTheirItems(t *testing.T) {
	f := newFake(t,
		ok(`{"tags":[{"name":"a","links":2}]}`),
		ok(`{"folders":[{"name":"f","links":1}]}`),
		ok(`{"domains":[{"hostname":"go.example.com"}]}`),
		ok(`{"templates":[{"name":"t"}]}`),
		ok(`{"webhooks":[{"id":3}]}`),
	)
	c := f.client()
	tags, err := c.ListTags(ctx)
	if err != nil || len(tags) != 1 || tags[0].Name != "a" || tags[0].Links != 2 {
		t.Fatalf("tags = %+v, %v", tags, err)
	}
	folders, err := c.ListFolders(ctx)
	if err != nil || len(folders) != 1 || folders[0].Name != "f" {
		t.Fatalf("folders = %+v, %v", folders, err)
	}
	domains, err := c.ListDomains(ctx)
	if err != nil || len(domains) != 1 || domains[0].Hostname != "go.example.com" {
		t.Fatalf("domains = %+v, %v", domains, err)
	}
	templates, err := c.ListTemplates(ctx)
	if err != nil || len(templates) != 1 || templates[0].Name != "t" {
		t.Fatalf("templates = %+v, %v", templates, err)
	}
	webhooks, err := c.ListWebhooks(ctx)
	if err != nil || len(webhooks) != 1 || webhooks[0].ID != 3 {
		t.Fatalf("webhooks = %+v, %v", webhooks, err)
	}
	var paths []string
	for _, r := range f.requests() {
		paths = append(paths, r.Path)
	}
	want := []string{"/v2/tags", "/v2/folders", "/v2/domains", "/v2/templates", "/v2/webhooks"}
	if !slices.Equal(paths, want) {
		t.Fatalf("paths = %v", paths)
	}

	// Each returns the error instead of its items.
	f = newFake(t, apiErr(404, "not_found"))
	c = f.client()
	for name, call := range map[string]func() error{
		"tags":      func() error { _, err := c.ListTags(ctx); return err },
		"folders":   func() error { _, err := c.ListFolders(ctx); return err },
		"domains":   func() error { _, err := c.ListDomains(ctx); return err },
		"templates": func() error { _, err := c.ListTemplates(ctx); return err },
		"webhooks":  func() error { _, err := c.ListWebhooks(ctx); return err },
	} {
		if err := call(); !errors.Is(err, ErrorCodeNotFound) {
			t.Fatalf("%s: err = %v", name, err)
		}
	}
}

func TestQRCodesComeBackAsBytesAndJobOutputUnread(t *testing.T) {
	f := newFake(t, reply{status: 200, body: "\x89PNG", header: map[string]string{"Content-Type": "image/png"}},
		ok("a\nb\n"))
	c := f.client()
	png, err := c.LinkQR(ctx, LinkKey{Code: "spring", Domain: "go.example.com"},
		QRParams{Format: "png", EC: "H", Border: Some(0), Scale: Some(8), Dark: "#000", Light: "#fff"})
	if err != nil || string(png) != "\x89PNG" {
		t.Fatalf("png = %q, %v", png, err)
	}
	r := f.requests()[0]
	if r.Path != "/v2/links/spring/qr" || r.Query != "border=0&dark=%23000&domain=go.example.com&ec=H&format=png&light=%23fff&scale=8" {
		t.Fatalf("request = %+v", r)
	}
	out, err := c.JobOutput(ctx, 9)
	if err != nil {
		t.Fatal(err)
	}
	first := make([]byte, 2)
	if _, err := io.ReadFull(out, first); err != nil || string(first) != "a\n" {
		t.Fatalf("first = %q, %v", first, err)
	}
	rest, _ := io.ReadAll(out)
	if string(rest) != "b\n" || out.Close() != nil {
		t.Fatalf("rest = %q", rest)
	}
	if p := f.requests()[1].Path; p != "/v2/jobs/9/output" {
		t.Fatalf("path = %s", p)
	}

	f = newFake(t, apiErr(404, "not_found"))
	if _, err := f.client().LinkQR(ctx, Code("x"), QRParams{}); !errors.Is(err, ErrorCodeNotFound) {
		t.Fatalf("err = %v", err)
	}
	if _, err := f.client().JobOutput(ctx, 1); !errors.Is(err, ErrorCodeNotFound) {
		t.Fatalf("err = %v", err)
	}
}

func TestAnalyticsListsAreCommaSeparatedAndBooleansWrittenOut(t *testing.T) {
	f := newFake(t, ok(`{"granularity":"day"}`), ok(`{}`))
	c := f.client()
	_, err := c.Analytics(ctx, AnalyticsParams{
		From: "2027-01-01", To: "2027-01-31", Granularity: AnalyticsGranularityDay,
		GroupBy: []AnalyticsGroupByItem{"country", "device"}, Link: []string{"a", "go.example.com/b"},
		Country: []string{"US", "DE"}, Device: []Device{DeviceMobile}, Referrer: []string{"x.com"},
		Limit: 5, Compare: "previous", IncludeBots: Some(false),
	})
	if err != nil {
		t.Fatal(err)
	}
	want := "compare=previous&country=US%2CDE&device=mobile&from=2027-01-01&granularity=day" +
		"&group_by=country%2Cdevice&include_bots=false&limit=5&link=a%2Cgo.example.com%2Fb" +
		"&referrer=x.com&to=2027-01-31"
	if q := f.requests()[0].Query; q != want {
		t.Fatalf("query = %s\nwant    %s", q, want)
	}
	if _, err := c.Analytics(ctx, AnalyticsParams{IncludeBots: Some(true)}); err != nil {
		t.Fatal(err)
	}
	if q := f.requests()[1].Query; q != "include_bots=true" {
		t.Fatalf("query = %s", q)
	}
}

func TestTheRestOfTheAPIMapsToTheDocumentedMethodAndPath(t *testing.T) {
	f := newFake(t, ok("{}"))
	c := f.client()
	on := LinkKey{Code: "c", Domain: "d.example"}
	calls := []struct {
		method, path, query string
		call                func() error
	}{
		{"GET", "/v2/links", "cursor=x&folder=f&limit=10&q=sale&tag=t", func() error {
			_, err := c.ListLinks(ctx, ListLinksParams{Limit: 10, Cursor: "x", Tag: "t", Folder: "f", Q: "sale"})
			return err
		}},
		{"GET", "/v2/links/c/stats", "domain=d.example&from=2027-01-01&to=2027-01-02", func() error {
			_, err := c.LinkStats(ctx, on, StatsParams{From: "2027-01-01", To: "2027-01-02"})
			return err
		}},
		{"GET", "/v2/links/c/conversions", "event=signup&from=a&to=b", func() error {
			_, err := c.LinkConversions(ctx, Code("c"), ConversionsParams{From: "a", To: "b", Event: "signup"})
			return err
		}},
		{"GET", "/v2/links/c/versions", "domain=d.example&limit=2", func() error {
			_, err := c.ListLinkVersions(ctx, on, PageParams{Limit: 2})
			return err
		}},
		{"POST", "/v2/links/c/rollback", "", func() error {
			_, err := c.RollbackLink(ctx, Code("c"), Rollback{Version: 2})
			return err
		}},
		{"GET", "/v2/links/c/schedules", "cursor=z", func() error {
			_, err := c.ListLinkSchedules(ctx, Code("c"), PageParams{Cursor: "z"})
			return err
		}},
		{"POST", "/v2/links/c/schedules", "domain=d.example", func() error {
			_, err := c.CreateLinkSchedule(ctx, on, CreateSchedule{})
			return err
		}},
		{"DELETE", "/v2/links/c/schedules/4", "", func() error {
			_, err := c.CancelLinkSchedule(ctx, Code("c"), 4)
			return err
		}},
		{"GET", "/v2/usage", "", func() error { _, err := c.Usage(ctx); return err }},
		{"POST", "/v2/conversions", "", func() error {
			_, err := c.PostConversion(ctx, PostConversion{})
			return err
		}},
		{"POST", "/v2/domains", "", func() error { _, err := c.CreateDomain(ctx, CreateDomain{}); return err }},
		{"PATCH", "/v2/domains/go.example.com", "", func() error {
			_, err := c.UpdateDomain(ctx, "go.example.com", PatchDomain{})
			return err
		}},
		{"DELETE", "/v2/domains/go.example.com", "", func() error { return c.DeleteDomain(ctx, "go.example.com") }},
		{"POST", "/v2/domains/go.example.com/verify", "", func() error {
			_, err := c.VerifyDomain(ctx, "go.example.com")
			return err
		}},
		{"POST", "/v2/templates", "", func() error { _, err := c.CreateTemplate(ctx, CreateTemplate{}); return err }},
		{"PATCH", "/v2/templates/a%20b", "", func() error {
			_, err := c.UpdateTemplate(ctx, "a b", PatchTemplate{})
			return err
		}},
		{"DELETE", "/v2/templates/t", "", func() error { return c.DeleteTemplate(ctx, "t") }},
		{"POST", "/v2/webhooks", "", func() error { _, err := c.CreateWebhook(ctx, CreateWebhook{}); return err }},
		{"PATCH", "/v2/webhooks/5", "", func() error { _, err := c.UpdateWebhook(ctx, 5, PatchWebhook{}); return err }},
		{"DELETE", "/v2/webhooks/5", "", func() error { return c.DeleteWebhook(ctx, 5) }},
		{"GET", "/v2/webhooks/5/deliveries", "limit=3&state=failed", func() error {
			_, err := c.ListDeliveries(ctx, 5, ListDeliveriesParams{Limit: 3, State: DeliveryStateFailed})
			return err
		}},
		{"GET", "/v2/webhooks/5/deliveries/6", "", func() error { _, err := c.GetDelivery(ctx, 5, 6); return err }},
		{"POST", "/v2/webhooks/5/deliveries/6/retry", "", func() error {
			_, err := c.RetryDelivery(ctx, 5, 6)
			return err
		}},
		{"POST", "/v2/jobs/export", "", func() error { _, err := c.CreateExport(ctx, CreateExport{}); return err }},
		{"POST", "/v2/jobs/patch", "", func() error { _, err := c.CreatePatch(ctx, CreatePatch{}); return err }},
		{"GET", "/v2/jobs", "limit=1", func() error { _, err := c.ListJobs(ctx, PageParams{Limit: 1}); return err }},
		{"GET", "/v2/jobs/8", "", func() error { _, err := c.GetJob(ctx, 8); return err }},
		{"POST", "/v2/jobs/8/cancel", "", func() error { _, err := c.CancelJob(ctx, 8); return err }},
	}
	for i, tc := range calls {
		if err := tc.call(); err != nil {
			t.Fatalf("%s %s: %v", tc.method, tc.path, err)
		}
		r := f.requests()[i]
		if r.Method != tc.method || r.Path != tc.path || r.Query != tc.query {
			t.Fatalf("got %s %s?%s, want %s %s?%s", r.Method, r.Path, r.Query, tc.method, tc.path, tc.query)
		}
		write := tc.method != "GET"
		if write != (r.Header.Get("Idempotency-Key") != "") {
			t.Fatalf("%s %s: Idempotency-Key = %q", r.Method, r.Path, r.Header.Get("Idempotency-Key"))
		}
	}

	// A body that cannot be encoded is an error before anything is sent.
	before := len(f.requests())
	if _, err := call[Link](ctx, c, "POST", "/links", nil, func() {}, nil); err == nil || len(f.requests()) != before {
		t.Fatalf("err = %v", err)
	}
	// A failed delete answer is returned.
	f = newFake(t, apiErr(412, "precondition_failed"))
	if err := f.client().DeleteLink(ctx, Code("c"), WithIfMatch(`"old"`)); !errors.Is(err, ErrorCodePreconditionFailed) {
		t.Fatalf("err = %v", err)
	}
}

func TestIteratorsFollowCursorsToTheEndKeepingTheFilters(t *testing.T) {
	f := newFake(t,
		ok(`{"links":[{"code":"a"},{"code":"b"}],"next_cursor":"c2"}`),
		ok(`{"links":[],"next_cursor":"c3"}`),
		ok(`{"links":[{"code":"c"}],"next_cursor":null}`),
	)
	var codes []string
	for link, err := range f.client().IterLinks(ctx, ListLinksParams{Tag: "t", Limit: 2, Cursor: "c1"}) {
		if err != nil {
			t.Fatal(err)
		}
		codes = append(codes, link.Code)
	}
	if !slices.Equal(codes, []string{"a", "b", "c"}) {
		t.Fatalf("codes = %v", codes)
	}
	var queries []string
	for _, r := range f.requests() {
		queries = append(queries, r.Query)
	}
	want := []string{"cursor=c1&limit=2&tag=t", "cursor=c2&limit=2&tag=t", "cursor=c3&limit=2&tag=t"}
	if !slices.Equal(queries, want) {
		t.Fatalf("queries = %v", queries)
	}
}

func TestAnIteratorFetchesAPageOnlyWhenTheLastIsUsedUpAndStopsOnError(t *testing.T) {
	f := newFake(t,
		ok(`{"jobs":[{"id":1},{"id":2}],"next_cursor":"n"}`),
		apiErr(404, "not_found"),
	)
	c := f.client()
	seq := c.IterJobs(ctx, PageParams{})
	if n := len(f.requests()); n != 0 {
		t.Fatalf("%d requests before iterating", n)
	}
	for job, err := range seq {
		if err != nil || job.ID != 1 {
			t.Fatalf("job = %+v, %v", job, err)
		}
		break
	}
	if n := len(f.requests()); n != 1 {
		t.Fatalf("%d requests after one item", n)
	}
	f = newFake(t,
		ok(`{"jobs":[{"id":1},{"id":2}],"next_cursor":"n"}`),
		apiErr(404, "not_found"),
	)
	var ids []int64
	var last error
	for job, err := range f.client().IterJobs(ctx, PageParams{}) {
		if err != nil {
			last = err
			continue
		}
		ids = append(ids, job.ID)
	}
	if !slices.Equal(ids, []int64{1, 2}) || !errors.Is(last, ErrorCodeNotFound) {
		t.Fatalf("ids = %v, err = %v", ids, last)
	}
}

func TestEveryCursorPagedListHasAnIterator(t *testing.T) {
	f := newFake(t,
		ok(`{"versions":[{"version":2}],"next_cursor":"v"}`),
		ok(`{"versions":[{"version":1}],"next_cursor":null}`),
		ok(`{"schedules":[{"id":4}],"next_cursor":null}`),
		ok(`{"deliveries":[{"id":6}],"next_cursor":"d"}`),
		ok(`{"deliveries":[{"id":7}],"next_cursor":null}`),
	)
	c := f.client()
	collect := func(seq func(func(int64, error) bool)) []int64 {
		var out []int64
		for v, err := range seq {
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, v)
		}
		return out
	}
	versions := collect(func(yield func(int64, error) bool) {
		for v, err := range c.IterLinkVersions(ctx, Code("c"), PageParams{}) {
			if !yield(v.Version, err) {
				return
			}
		}
	})
	schedules := collect(func(yield func(int64, error) bool) {
		for s, err := range c.IterLinkSchedules(ctx, LinkKey{Code: "c", Domain: "d.example"}, PageParams{}) {
			if !yield(s.ID, err) {
				return
			}
		}
	})
	deliveries := collect(func(yield func(int64, error) bool) {
		for d, err := range c.IterDeliveries(ctx, 5, ListDeliveriesParams{State: DeliveryStateFailed}) {
			if !yield(d.ID, err) {
				return
			}
		}
	})
	if !slices.Equal(versions, []int64{2, 1}) || !slices.Equal(schedules, []int64{4}) || !slices.Equal(deliveries, []int64{6, 7}) {
		t.Fatalf("versions %v, schedules %v, deliveries %v", versions, schedules, deliveries)
	}
	got := f.requests()
	if got[1].Query != "cursor=v" || got[2].Query != "domain=d.example" || got[4].Query != "cursor=d&state=failed" {
		t.Fatalf("queries: %q %q %q", got[1].Query, got[2].Query, got[4].Query)
	}

	// Each yields its list's error.
	f = newFake(t, apiErr(403, "permission_denied"))
	c = f.client()
	for _, err := range c.IterLinks(ctx, ListLinksParams{}) {
		if !errors.Is(err, ErrorCodePermissionDenied) {
			t.Fatalf("links: %v", err)
		}
	}
	for _, err := range c.IterLinkVersions(ctx, Code("c"), PageParams{}) {
		if !errors.Is(err, ErrorCodePermissionDenied) {
			t.Fatalf("versions: %v", err)
		}
	}
	for _, err := range c.IterLinkSchedules(ctx, Code("c"), PageParams{}) {
		if !errors.Is(err, ErrorCodePermissionDenied) {
			t.Fatalf("schedules: %v", err)
		}
	}
	for _, err := range c.IterDeliveries(ctx, 1, ListDeliveriesParams{}) {
		if !errors.Is(err, ErrorCodePermissionDenied) {
			t.Fatalf("deliveries: %v", err)
		}
	}
}

func TestParseRetryAfterReadsSecondsAndHTTPDates(t *testing.T) {
	now := time.Date(2027, 1, 4, 9, 0, 0, 0, time.UTC)
	cases := []struct {
		in   string
		want time.Duration
		ok   bool
	}{
		{"0", 0, true},
		{" 7 ", 7 * time.Second, true},
		{"99999999999999999999", time.Duration(1<<63 - 1), true},
		{"Mon, 04 Jan 2027 09:00:30 GMT", 30 * time.Second, true},
		{"Monday, 04-Jan-27 09:01:00 GMT", time.Minute, true},
		{"Mon Jan  4 09:00:05 2027", 5 * time.Second, true},
		{"Sun, 03 Jan 2027 09:00:00 GMT", 0, true},
		{"", 0, false},
		{"-5", 0, false},
		{"1.5", 0, false},
		{"soon", 0, false},
		{"Mon, 32 Jan 2027 09:00:00 GMT", 0, false},
	}
	for _, tc := range cases {
		got, ok := ParseRetryAfter(tc.in, now)
		if got != tc.want || ok != tc.ok {
			t.Errorf("ParseRetryAfter(%q) = %v, %v; want %v, %v", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}

func TestARedirectIsNotFollowedSoTheKeyStaysHere(t *testing.T) {
	var elsewhere int
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { elsewhere++ }))
	defer other.Close()
	f := newFake(t, reply{status: 302, header: map[string]string{"Location": other.URL + "/steal"}})
	_, err := f.client().GetLink(ctx, Code("spring"))
	var e *APIError
	if !errors.As(err, &e) || e.Status != 302 || elsewhere != 0 {
		t.Fatalf("err = %v, %d requests elsewhere", err, elsewhere)
	}
}

func TestARefusedConnectionIsRetriedThenReturned(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	c := NewClient("http://"+addr, "k", WithMaxRetries(2))
	var waits int
	c.sleep = func(context.Context, time.Duration) error { waits++; return nil }
	_, err = c.GetLink(ctx, Code("spring"))
	var op *net.OpError
	if !errors.As(err, &op) || waits != 2 {
		t.Fatalf("err = %v after %d waits", err, waits)
	}
}

func TestOptionsAndKeys(t *testing.T) {
	c := NewClient("https://relink.example.com///", "k", WithMaxRetries(-1))
	if c.base != "https://relink.example.com/v2" || c.maxRetries != 0 || c.timeout != 30*time.Second {
		t.Fatalf("client = %+v", c)
	}
	seen := map[string]bool{}
	for range 100 {
		k := newKey()
		if !uuidV4.MatchString(k) || seen[k] {
			t.Fatalf("key %q", k)
		}
		seen[k] = true
	}
	if err := sleepContext(ctx, time.Millisecond); err != nil {
		t.Fatal(err)
	}
	if _, err := NewClient("http://\x7f", "k").GetLink(ctx, Code("x")); err == nil {
		t.Fatal("a bad base URL was accepted")
	}
}
