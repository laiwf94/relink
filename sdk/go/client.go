package relink

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"iter"
	mathrand "math/rand/v2"
	"net/http"
	"net/url"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
	"weak"
)

// UserAgent is sent with every request.
const UserAgent = "relink-go/0.1.0"

// Client is the relink API v2 for API keys. Each method is one request, with
// retries; the Iter methods follow cursors. It is safe for concurrent use.
//
// A 429, a 503 and a 409 idempotency_in_progress are tried again up to
// WithMaxRetries times, waiting as Retry-After says or backing off with
// jitter. A Retry-After longer than WithMaxRetryDelay is returned as the
// error, with its RetryAfter, instead of waited out. A failed connection or
// an attempt over WithTimeout is retried only when sending again is safe: a
// read, or a write, which always carries an Idempotency-Key. Cancelling the
// context stops the request and any wait at once.
type Client struct {
	base          string
	auth          string
	workspace     string
	maxRetries    int
	maxRetryDelay time.Duration
	timeout       time.Duration
	http          *http.Client

	// sleep waits d or until ctx is done; replaced in tests.
	sleep func(ctx context.Context, d time.Duration) error
	// jitter returns a uniform float in [0, 1); replaced in tests.
	jitter func() float64

	mu    sync.Mutex
	etags map[any]string // weak.Pointer[T] of a returned resource → its ETag
}

// Option configures a Client.
type Option func(*Client)

// WithWorkspace sends the workspace as Relink-Workspace. A key acts only in
// its own workspace.
func WithWorkspace(workspace string) Option {
	return func(c *Client) { c.workspace = workspace }
}

// WithMaxRetries sets how many times a request is tried again (default 3).
func WithMaxRetries(n int) Option {
	return func(c *Client) { c.maxRetries = max(0, n) }
}

// WithMaxRetryDelay sets the longest wait between attempts (default 30 s).
// A Retry-After longer than this is returned instead of waited out.
func WithMaxRetryDelay(d time.Duration) Option {
	return func(c *Client) { c.maxRetryDelay = d }
}

// WithTimeout sets each attempt's time limit (default 30 s); 0 for none.
// The context's own deadline still applies to the whole call.
func WithTimeout(d time.Duration) Option {
	return func(c *Client) { c.timeout = d }
}

// WithHTTPClient replaces the default client, which uses the environment's
// proxies and answers a redirect as an error, so the API key is never sent
// to wherever it points.
func WithHTTPClient(hc *http.Client) Option {
	return func(c *Client) { c.http = hc }
}

// NewClient returns a client for relink served at baseURL, such as
// https://relink.example.com, with an API key: rlk_ and 64 hex characters.
func NewClient(baseURL, apiKey string, opts ...Option) *Client {
	c := &Client{
		base:          strings.TrimRight(baseURL, "/") + "/v2",
		auth:          "Bearer " + apiKey,
		maxRetries:    3,
		maxRetryDelay: 30 * time.Second,
		timeout:       30 * time.Second,
		http: &http.Client{
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		sleep:  sleepContext,
		jitter: mathrand.Float64,
		etags:  make(map[any]string),
	}
	for _, opt := range opts {
		opt(c)
	}
	return c
}

func sleepContext(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// RequestOption sets a header of one write.
type RequestOption func(*requestOptions)

type requestOptions struct {
	idempotencyKey string
	ifMatch        string
}

// WithIdempotencyKey sends key as the Idempotency-Key instead of a fresh
// random one. It is kept across retries either way.
func WithIdempotencyKey(key string) RequestOption {
	return func(o *requestOptions) { o.idempotencyKey = key }
}

// WithIfMatch applies the change only if the resource still has this ETag
// (from ETagOf), or "*".
func WithIfMatch(etag string) RequestOption {
	return func(o *requestOptions) { o.ifMatch = etag }
}

// ETagOf returns the ETag a *Link, *Domain, *Template or *Webhook was
// returned with, for WithIfMatch, and "" for anything else. The client
// forgets it once the value is garbage.
func (c *Client) ETagOf(resource any) string {
	var key any
	switch v := resource.(type) {
	case *Link:
		key = weak.Make(v)
	case *Domain:
		key = weak.Make(v)
	case *Template:
		key = weak.Make(v)
	case *Webhook:
		key = weak.Make(v)
	default:
		return ""
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.etags[key]
}

func remember[T any](c *Client, v *T, etag string) {
	key := weak.Make(v)
	c.mu.Lock()
	c.etags[key] = etag
	c.mu.Unlock()
	runtime.AddCleanup(v, func(key weak.Pointer[T]) {
		c.mu.Lock()
		delete(c.etags, key)
		c.mu.Unlock()
	}, key)
}

// APIError is an error answer from relink, or a non-JSON one from something
// in front of it, such as a proxy's error page. errors.Is(err, code) reports
// whether it has that ErrorCode.
type APIError struct {
	// Status is the HTTP status.
	Status int
	// Code is the API's error code; an unknown code from a newer server
	// passes through, and a non-JSON answer gets one from its status.
	Code    ErrorCode
	Message string
	// RequestID names the request in the server log; "" when there was none.
	RequestID string
	// RetryAfter is the wait Retry-After asked for, when it was sent.
	RetryAfter Optional[time.Duration]
}

func (e *APIError) Error() string {
	s := fmt.Sprintf("relink: %d %s: %s", e.Status, string(e.Code), e.Message)
	if e.RequestID != "" {
		s += " (request " + e.RequestID + ")"
	}
	return s
}

// Is reports whether target is the ErrorCode of e.
func (e *APIError) Is(target error) bool {
	code, ok := target.(ErrorCode)
	return ok && code == e.Code
}

// Error makes each ErrorCode an error to match an *APIError with errors.Is.
func (c ErrorCode) Error() string {
	return "relink: " + string(c)
}

// Codes for error answers whose body is not the API's JSON.
var statusCodes = map[int]ErrorCode{
	400: ErrorCodeInvalidArgument,
	401: ErrorCodeUnauthenticated,
	403: ErrorCodePermissionDenied,
	404: ErrorCodeNotFound,
	405: ErrorCodeMethodNotAllowed,
	409: ErrorCodeAlreadyExists,
	412: ErrorCodePreconditionFailed,
	413: ErrorCodePayloadTooLarge,
	415: ErrorCodeUnsupportedMediaType,
	429: ErrorCodeResourceExhausted,
	502: ErrorCodeBadGateway,
	503: ErrorCodeUnavailable,
	504: ErrorCodeGatewayTimeout,
}

// ParseRetryAfter reads Retry-After (RFC 9110, 10.2.3) as a wait from now:
// delay-seconds or an HTTP date in any of its three formats. It reports
// false when the value is absent or unreadable.
func ParseRetryAfter(value string, now time.Time) (time.Duration, bool) {
	v := strings.TrimSpace(value)
	if v == "" {
		return 0, false
	}
	if strings.Trim(v, "0123456789") == "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n > int64(1<<63-1)/int64(time.Second) {
			return time.Duration(1<<63 - 1), true
		}
		return time.Duration(n) * time.Second, true
	}
	at, err := http.ParseTime(v)
	if err != nil {
		return 0, false
	}
	return max(0, at.Sub(now)), true
}

func newAPIError(res *http.Response) *APIError {
	e := &APIError{Status: res.StatusCode}
	if d, ok := ParseRetryAfter(res.Header.Get("Retry-After"), time.Now()); ok {
		e.RetryAfter = Some(d)
	}
	raw, _ := io.ReadAll(io.LimitReader(res.Body, 64<<10))
	var body struct {
		Error *struct {
			Code      *string `json:"code"`
			Message   any     `json:"message"`
			RequestID any     `json:"request_id"`
		} `json:"error"`
	}
	if json.Unmarshal(raw, &body) == nil && body.Error != nil && body.Error.Code != nil {
		e.Code = ErrorCode(*body.Error.Code)
		e.Message = text(body.Error.Message)
		e.RequestID = text(body.Error.RequestID)
		return e
	}
	// Not the API's JSON: a proxy or load balancer answered.
	code, ok := statusCodes[res.StatusCode]
	switch {
	case ok:
	case res.StatusCode >= 500:
		code = ErrorCodeInternal
	default:
		code = ErrorCodeInvalidArgument
	}
	e.Code = code
	msg := strings.ToValidUTF8(string(raw), "\uFFFD")
	if r := []rune(msg); len(r) > 200 {
		msg = string(r[:200])
	}
	if msg == "" {
		msg = "HTTP " + strconv.Itoa(res.StatusCode)
	}
	e.Message = msg
	return e
}

func text(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return t
	default:
		b, _ := json.Marshal(t)
		return string(b)
	}
}

// LinkKey names a link by its code and, on a custom domain, its hostname.
type LinkKey struct {
	Code   string
	Domain string
}

// KeyOf returns the key of a link the API returned.
func KeyOf(link *Link) LinkKey {
	k := LinkKey{Code: link.Code}
	if link.Domain != nil {
		k.Domain = *link.Domain
	}
	return k
}

// Code names a link on the default domain.
func Code(code string) LinkKey {
	return LinkKey{Code: code}
}

// ImportFormat is the format of an import's body.
type ImportFormat string

// Values of ImportFormat.
const (
	ImportCSV    ImportFormat = "csv"
	ImportNDJSON ImportFormat = "ndjson"
)

// PageParams are a cursor-paged list's limit (0 for the server's default)
// and the cursor to start from ("" for the first page).
type PageParams struct {
	Limit  int
	Cursor string
}

// ListLinksParams filter ListLinks; Q matches the code or destination URL.
type ListLinksParams struct {
	Limit  int
	Cursor string
	Tag    string
	Folder string
	Q      string
}

// ListDeliveriesParams filter ListDeliveries.
type ListDeliveriesParams struct {
	Limit  int
	Cursor string
	State  DeliveryState
}

// StatsParams bound LinkStats to dates, as YYYY-MM-DD.
type StatsParams struct {
	From string
	To   string
}

// ConversionsParams filter LinkConversions.
type ConversionsParams struct {
	From  string
	To    string
	Event string
}

// QRParams style LinkQR. Format is "svg" or "png" and EC one of L, M, Q, H.
type QRParams struct {
	Format string
	EC     string
	Border Optional[int]
	Scale  Optional[int]
	Dark   string
	Light  string
}

// AnalyticsParams select Analytics. Each link is a code (default domain) or
// hostname/code; Compare is "previous" or "year".
type AnalyticsParams struct {
	From        string
	To          string
	Granularity AnalyticsGranularity
	GroupBy     []AnalyticsGroupByItem
	Link        []string
	Country     []string
	Device      []Device
	Referrer    []string
	Limit       int
	Compare     string
	IncludeBots Optional[bool]
}

type query url.Values

func (q query) str(k, v string) query {
	if v != "" {
		q[k] = []string{v}
	}
	return q
}

func (q query) num(k string, v int) query {
	if v != 0 {
		q[k] = []string{strconv.Itoa(v)}
	}
	return q
}

func (q query) opt(k string, v Optional[int]) query {
	if n, ok := v.Get(); ok {
		q[k] = []string{strconv.Itoa(n)}
	}
	return q
}

func list[S ~string](q query, k string, v []S) query {
	if len(v) > 0 {
		s := make([]string, len(v))
		for i, x := range v {
			s[i] = string(x)
		}
		q[k] = []string{strings.Join(s, ",")}
	}
	return q
}

func page(p PageParams) query {
	return query{}.num("limit", p.Limit).str("cursor", p.Cursor)
}

func linkPath(link LinkKey, rest string) (string, query) {
	return "/links/" + url.PathEscape(link.Code) + rest, query{}.str("domain", link.Domain)
}

func esc(s string) string { return url.PathEscape(s) }

func id(n int64) string { return strconv.FormatInt(n, 10) }

// Links.

// CreateLink creates a link.
func (c *Client) CreateLink(ctx context.Context, body CreateLink, opts ...RequestOption) (*Link, error) {
	return call[Link](ctx, c, "POST", "/links", nil, body, opts)
}

// GetLink returns a link.
func (c *Client) GetLink(ctx context.Context, link LinkKey) (*Link, error) {
	path, q := linkPath(link, "")
	return call[Link](ctx, c, "GET", path, q, nil, nil)
}

// UpdateLink changes the fields set in body.
func (c *Client) UpdateLink(ctx context.Context, link LinkKey, body PatchLink, opts ...RequestOption) (*Link, error) {
	path, q := linkPath(link, "")
	return call[Link](ctx, c, "PATCH", path, q, body, opts)
}

// DeleteLink deletes a link.
func (c *Client) DeleteLink(ctx context.Context, link LinkKey, opts ...RequestOption) error {
	path, q := linkPath(link, "")
	return c.empty(ctx, "DELETE", path, q, opts)
}

// ListLinks returns a page of links.
func (c *Client) ListLinks(ctx context.Context, p ListLinksParams) (*LinkList, error) {
	q := query{}.num("limit", p.Limit).str("cursor", p.Cursor).str("tag", p.Tag).
		str("folder", p.Folder).str("q", p.Q)
	return call[LinkList](ctx, c, "GET", "/links", q, nil, nil)
}

// IterLinks yields every link from p.Cursor on, a page at a time, keeping
// the filters. It stops at the first error, which it yields.
func (c *Client) IterLinks(ctx context.Context, p ListLinksParams) iter.Seq2[Link, error] {
	return pages(p.Cursor, func(cursor string) ([]Link, *string, error) {
		p.Cursor = cursor
		r, err := c.ListLinks(ctx, p)
		if err != nil {
			return nil, nil, err
		}
		return r.Links, r.NextCursor, nil
	})
}

// ListTags returns the tags in use with their link counts.
func (c *Client) ListTags(ctx context.Context) ([]LabelCount, error) {
	r, err := call[TagList](ctx, c, "GET", "/tags", nil, nil, nil)
	if err != nil {
		return nil, err
	}
	return r.Tags, nil
}

// ListFolders returns the folders in use with their link counts.
func (c *Client) ListFolders(ctx context.Context) ([]LabelCount, error) {
	r, err := call[FolderList](ctx, c, "GET", "/folders", nil, nil, nil)
	if err != nil {
		return nil, err
	}
	return r.Folders, nil
}

// LinkStats returns a link's clicks by day, country, device and referrer.
func (c *Client) LinkStats(ctx context.Context, link LinkKey, p StatsParams) (*Stats, error) {
	path, q := linkPath(link, "/stats")
	return call[Stats](ctx, c, "GET", path, q.str("from", p.From).str("to", p.To), nil, nil)
}

// LinkConversions returns a link's conversions.
func (c *Client) LinkConversions(ctx context.Context, link LinkKey, p ConversionsParams) (*ConversionStats, error) {
	path, q := linkPath(link, "/conversions")
	q = q.str("from", p.From).str("to", p.To).str("event", p.Event)
	return call[ConversionStats](ctx, c, "GET", path, q, nil, nil)
}

// LinkQR returns the link's QR code as SVG or PNG bytes.
func (c *Client) LinkQR(ctx context.Context, link LinkKey, p QRParams) ([]byte, error) {
	path, q := linkPath(link, "/qr")
	q = q.str("format", p.Format).str("ec", p.EC).opt("border", p.Border).opt("scale", p.Scale).
		str("dark", p.Dark).str("light", p.Light)
	res, err := c.send(ctx, "GET", path, q, nil, "", nil)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	return io.ReadAll(res.Body)
}

// ListLinkVersions returns a page of a link's versions, newest first.
func (c *Client) ListLinkVersions(ctx context.Context, link LinkKey, p PageParams) (*VersionList, error) {
	path, q := linkPath(link, "/versions")
	return call[VersionList](ctx, c, "GET", path, q.num("limit", p.Limit).str("cursor", p.Cursor), nil, nil)
}

// IterLinkVersions yields every version of a link from p.Cursor on.
func (c *Client) IterLinkVersions(ctx context.Context, link LinkKey, p PageParams) iter.Seq2[Version, error] {
	return pages(p.Cursor, func(cursor string) ([]Version, *string, error) {
		p.Cursor = cursor
		r, err := c.ListLinkVersions(ctx, link, p)
		if err != nil {
			return nil, nil, err
		}
		return r.Versions, r.NextCursor, nil
	})
}

// RollbackLink restores a link to an earlier version.
func (c *Client) RollbackLink(ctx context.Context, link LinkKey, body Rollback, opts ...RequestOption) (*Link, error) {
	path, q := linkPath(link, "/rollback")
	return call[Link](ctx, c, "POST", path, q, body, opts)
}

// ListLinkSchedules returns a page of a link's scheduled changes.
func (c *Client) ListLinkSchedules(ctx context.Context, link LinkKey, p PageParams) (*ScheduleList, error) {
	path, q := linkPath(link, "/schedules")
	return call[ScheduleList](ctx, c, "GET", path, q.num("limit", p.Limit).str("cursor", p.Cursor), nil, nil)
}

// IterLinkSchedules yields every scheduled change of a link from p.Cursor on.
func (c *Client) IterLinkSchedules(ctx context.Context, link LinkKey, p PageParams) iter.Seq2[Schedule, error] {
	return pages(p.Cursor, func(cursor string) ([]Schedule, *string, error) {
		p.Cursor = cursor
		r, err := c.ListLinkSchedules(ctx, link, p)
		if err != nil {
			return nil, nil, err
		}
		return r.Schedules, r.NextCursor, nil
	})
}

// CreateLinkSchedule schedules a change to a link.
func (c *Client) CreateLinkSchedule(ctx context.Context, link LinkKey, body CreateSchedule, opts ...RequestOption) (*Schedule, error) {
	path, q := linkPath(link, "/schedules")
	return call[Schedule](ctx, c, "POST", path, q, body, opts)
}

// CancelLinkSchedule cancels a scheduled change that has not run.
func (c *Client) CancelLinkSchedule(ctx context.Context, link LinkKey, schedule int64, opts ...RequestOption) (*Schedule, error) {
	path, q := linkPath(link, "/schedules/"+id(schedule))
	return call[Schedule](ctx, c, "DELETE", path, q, nil, opts)
}

// Statistics and conversions.

// Analytics returns clicks over time and by group.
func (c *Client) Analytics(ctx context.Context, p AnalyticsParams) (*Analytics, error) {
	q := query{}.str("from", p.From).str("to", p.To).str("granularity", string(p.Granularity))
	q = list(q, "group_by", p.GroupBy)
	q = list(q, "link", p.Link)
	q = list(q, "country", p.Country)
	q = list(q, "device", p.Device)
	q = list(q, "referrer", p.Referrer)
	q = q.num("limit", p.Limit).str("compare", p.Compare)
	if b, ok := p.IncludeBots.Get(); ok {
		q = q.str("include_bots", strconv.FormatBool(b))
	}
	return call[Analytics](ctx, c, "GET", "/analytics", q, nil, nil)
}

// Usage returns the workspace's usage against its plan.
func (c *Client) Usage(ctx context.Context) (*Usage, error) {
	return call[Usage](ctx, c, "GET", "/usage", nil, nil, nil)
}

// PostConversion records a conversion; the same click and event again
// answers the first one.
func (c *Client) PostConversion(ctx context.Context, body PostConversion, opts ...RequestOption) (*Conversion, error) {
	return call[Conversion](ctx, c, "POST", "/conversions", nil, body, opts)
}

// Domains.

// CreateDomain adds a custom domain.
func (c *Client) CreateDomain(ctx context.Context, body CreateDomain, opts ...RequestOption) (*Domain, error) {
	return call[Domain](ctx, c, "POST", "/domains", nil, body, opts)
}

// ListDomains returns the workspace's domains.
func (c *Client) ListDomains(ctx context.Context) ([]Domain, error) {
	r, err := call[DomainList](ctx, c, "GET", "/domains", nil, nil, nil)
	if err != nil {
		return nil, err
	}
	return r.Domains, nil
}

// GetDomain returns a domain.
func (c *Client) GetDomain(ctx context.Context, hostname string) (*Domain, error) {
	return call[Domain](ctx, c, "GET", "/domains/"+esc(hostname), nil, nil, nil)
}

// UpdateDomain changes a domain's settings.
func (c *Client) UpdateDomain(ctx context.Context, hostname string, body PatchDomain, opts ...RequestOption) (*Domain, error) {
	return call[Domain](ctx, c, "PATCH", "/domains/"+esc(hostname), nil, body, opts)
}

// DeleteDomain removes a domain.
func (c *Client) DeleteDomain(ctx context.Context, hostname string, opts ...RequestOption) error {
	return c.empty(ctx, "DELETE", "/domains/"+esc(hostname), nil, opts)
}

// VerifyDomain checks a domain's DNS record now.
func (c *Client) VerifyDomain(ctx context.Context, hostname string, opts ...RequestOption) (*Domain, error) {
	return call[Domain](ctx, c, "POST", "/domains/"+esc(hostname)+"/verify", nil, nil, opts)
}

// Templates.

// CreateTemplate creates a link template.
func (c *Client) CreateTemplate(ctx context.Context, body CreateTemplate, opts ...RequestOption) (*Template, error) {
	return call[Template](ctx, c, "POST", "/templates", nil, body, opts)
}

// ListTemplates returns the workspace's templates.
func (c *Client) ListTemplates(ctx context.Context) ([]Template, error) {
	r, err := call[TemplateList](ctx, c, "GET", "/templates", nil, nil, nil)
	if err != nil {
		return nil, err
	}
	return r.Templates, nil
}

// GetTemplate returns a template.
func (c *Client) GetTemplate(ctx context.Context, name string) (*Template, error) {
	return call[Template](ctx, c, "GET", "/templates/"+esc(name), nil, nil, nil)
}

// UpdateTemplate changes the fields set in body.
func (c *Client) UpdateTemplate(ctx context.Context, name string, body PatchTemplate, opts ...RequestOption) (*Template, error) {
	return call[Template](ctx, c, "PATCH", "/templates/"+esc(name), nil, body, opts)
}

// DeleteTemplate deletes a template.
func (c *Client) DeleteTemplate(ctx context.Context, name string, opts ...RequestOption) error {
	return c.empty(ctx, "DELETE", "/templates/"+esc(name), nil, opts)
}

// Webhooks.

// CreateWebhook creates a webhook; its secret is in the answer only.
func (c *Client) CreateWebhook(ctx context.Context, body CreateWebhook, opts ...RequestOption) (*Webhook, error) {
	return call[Webhook](ctx, c, "POST", "/webhooks", nil, body, opts)
}

// ListWebhooks returns the workspace's webhooks.
func (c *Client) ListWebhooks(ctx context.Context) ([]Webhook, error) {
	r, err := call[WebhookList](ctx, c, "GET", "/webhooks", nil, nil, nil)
	if err != nil {
		return nil, err
	}
	return r.Webhooks, nil
}

// GetWebhook returns a webhook.
func (c *Client) GetWebhook(ctx context.Context, webhook int64) (*Webhook, error) {
	return call[Webhook](ctx, c, "GET", "/webhooks/"+id(webhook), nil, nil, nil)
}

// UpdateWebhook changes the fields set in body.
func (c *Client) UpdateWebhook(ctx context.Context, webhook int64, body PatchWebhook, opts ...RequestOption) (*Webhook, error) {
	return call[Webhook](ctx, c, "PATCH", "/webhooks/"+id(webhook), nil, body, opts)
}

// DeleteWebhook deletes a webhook.
func (c *Client) DeleteWebhook(ctx context.Context, webhook int64, opts ...RequestOption) error {
	return c.empty(ctx, "DELETE", "/webhooks/"+id(webhook), nil, opts)
}

// ListDeliveries returns a page of a webhook's deliveries.
func (c *Client) ListDeliveries(ctx context.Context, webhook int64, p ListDeliveriesParams) (*DeliveryList, error) {
	q := query{}.num("limit", p.Limit).str("cursor", p.Cursor).str("state", string(p.State))
	return call[DeliveryList](ctx, c, "GET", "/webhooks/"+id(webhook)+"/deliveries", q, nil, nil)
}

// IterDeliveries yields every delivery of a webhook from p.Cursor on,
// keeping the state filter.
func (c *Client) IterDeliveries(ctx context.Context, webhook int64, p ListDeliveriesParams) iter.Seq2[Delivery, error] {
	return pages(p.Cursor, func(cursor string) ([]Delivery, *string, error) {
		p.Cursor = cursor
		r, err := c.ListDeliveries(ctx, webhook, p)
		if err != nil {
			return nil, nil, err
		}
		return r.Deliveries, r.NextCursor, nil
	})
}

// GetDelivery returns a delivery with its attempts.
func (c *Client) GetDelivery(ctx context.Context, webhook, delivery int64) (*DeliveryDetail, error) {
	path := "/webhooks/" + id(webhook) + "/deliveries/" + id(delivery)
	return call[DeliveryDetail](ctx, c, "GET", path, nil, nil, nil)
}

// RetryDelivery sends a delivery again.
func (c *Client) RetryDelivery(ctx context.Context, webhook, delivery int64, opts ...RequestOption) (*Delivery, error) {
	path := "/webhooks/" + id(webhook) + "/deliveries/" + id(delivery) + "/retry"
	return call[Delivery](ctx, c, "POST", path, nil, nil, opts)
}

// Jobs: imports, exports and bulk changes.

// CreateImport starts an import of CSV or NDJSON, streamed from body.
//
// The server refuses idempotency keys for imports, so none is sent and the
// upload is not retried; list jobs before starting another.
func (c *Client) CreateImport(ctx context.Context, body io.Reader, format ImportFormat) (*Job, error) {
	kind := "application/x-ndjson"
	if format == ImportCSV {
		kind = "text/csv"
	}
	res, err := c.send(ctx, "POST", "/jobs/import", nil, nil, kind, body)
	if err != nil {
		return nil, err
	}
	return decode[Job](c, res)
}

// CreateExport starts an export.
func (c *Client) CreateExport(ctx context.Context, body CreateExport, opts ...RequestOption) (*Job, error) {
	return call[Job](ctx, c, "POST", "/jobs/export", nil, body, opts)
}

// CreatePatch starts a bulk change.
func (c *Client) CreatePatch(ctx context.Context, body CreatePatch, opts ...RequestOption) (*Job, error) {
	return call[Job](ctx, c, "POST", "/jobs/patch", nil, body, opts)
}

// ListJobs returns a page of jobs, newest first.
func (c *Client) ListJobs(ctx context.Context, p PageParams) (*JobList, error) {
	return call[JobList](ctx, c, "GET", "/jobs", page(p), nil, nil)
}

// IterJobs yields every job from p.Cursor on.
func (c *Client) IterJobs(ctx context.Context, p PageParams) iter.Seq2[Job, error] {
	return pages(p.Cursor, func(cursor string) ([]Job, *string, error) {
		p.Cursor = cursor
		r, err := c.ListJobs(ctx, p)
		if err != nil {
			return nil, nil, err
		}
		return r.Jobs, r.NextCursor, nil
	})
}

// GetJob returns a job.
func (c *Client) GetJob(ctx context.Context, job int64) (*Job, error) {
	return call[Job](ctx, c, "GET", "/jobs/"+id(job), nil, nil, nil)
}

// CancelJob cancels a job that has not finished.
func (c *Client) CancelJob(ctx context.Context, job int64, opts ...RequestOption) (*Job, error) {
	return call[Job](ctx, c, "POST", "/jobs/"+id(job)+"/cancel", nil, nil, opts)
}

// JobOutput returns a finished job's output unread, so a large export can be
// streamed. Close it when done. WithTimeout limits the whole read.
func (c *Client) JobOutput(ctx context.Context, job int64) (io.ReadCloser, error) {
	res, err := c.send(ctx, "GET", "/jobs/"+id(job)+"/output", nil, nil, "", nil)
	if err != nil {
		return nil, err
	}
	return res.Body, nil
}

// The machinery.

func pages[T any](cursor string, fetch func(cursor string) ([]T, *string, error)) iter.Seq2[T, error] {
	// Each page is fetched only once the last one is used up.
	return func(yield func(T, error) bool) {
		for {
			items, next, err := fetch(cursor)
			if err != nil {
				var zero T
				yield(zero, err)
				return
			}
			for _, item := range items {
				if !yield(item, nil) {
					return
				}
			}
			if next == nil {
				return
			}
			cursor = *next
		}
	}
}

func call[T any](ctx context.Context, c *Client, method, path string, q query, body any, opts []RequestOption) (*T, error) {
	var o requestOptions
	for _, opt := range opts {
		opt(&o)
	}
	res, err := c.send(ctx, method, path, q, &request{body: body, opts: o}, "", nil)
	if err != nil {
		return nil, err
	}
	return decode[T](c, res)
}

func (c *Client) empty(ctx context.Context, method, path string, q query, opts []RequestOption) error {
	var o requestOptions
	for _, opt := range opts {
		opt(&o)
	}
	res, err := c.send(ctx, method, path, q, &request{opts: o}, "", nil)
	if err != nil {
		return err
	}
	_, err = io.Copy(io.Discard, res.Body)
	if cerr := res.Body.Close(); err == nil {
		err = cerr
	}
	return err
}

func decode[T any](c *Client, res *http.Response) (*T, error) {
	defer res.Body.Close()
	raw, err := io.ReadAll(res.Body)
	if err != nil {
		return nil, err
	}
	v := new(T)
	if err := json.Unmarshal(raw, v); err != nil {
		return nil, fmt.Errorf("relink: decoding %T: %w", v, err)
	}
	if etag := res.Header.Get("ETag"); etag != "" {
		remember(c, v, etag)
	}
	return v, nil
}

// request is a JSON call: its body (nil for none) and write options.
type request struct {
	body any
	opts requestOptions
}

// send makes a JSON call (req) or a raw upload (contentType and raw), with
// retries, and returns a 2xx answer with its body unread. Closing the body
// releases the attempt's time limit.
func (c *Client) send(ctx context.Context, method, path string, q query, req *request, contentType string, raw io.Reader) (*http.Response, error) {
	u := c.base + path
	if len(q) > 0 {
		u += "?" + url.Values(q).Encode()
	}
	h := http.Header{}
	h.Set("Authorization", c.auth)
	h.Set("Accept", "application/json")
	h.Set("User-Agent", UserAgent)
	if c.workspace != "" {
		h.Set("Relink-Workspace", c.workspace)
	}
	var data []byte
	if req != nil {
		if req.body != nil {
			var err error
			if data, err = json.Marshal(req.body); err != nil {
				return nil, fmt.Errorf("relink: encoding %T: %w", req.body, err)
			}
			h.Set("Content-Type", "application/json")
		}
		if method != "GET" {
			key := req.opts.idempotencyKey
			if key == "" {
				key = newKey()
			}
			h.Set("Idempotency-Key", key)
		}
		if req.opts.ifMatch != "" {
			h.Set("If-Match", req.opts.ifMatch)
		}
	} else if raw != nil {
		h.Set("Content-Type", contentType)
	}
	// Safe to send again: a read, or a write the server answers once per key.
	retryable := method == "GET" || h.Get("Idempotency-Key") != ""

	for attempt := 0; ; attempt++ {
		actx, cancel := ctx, context.CancelFunc(func() {})
		if c.timeout > 0 {
			actx, cancel = context.WithTimeout(ctx, c.timeout)
		}
		var body io.Reader
		if raw != nil {
			body = raw
		} else if data != nil {
			body = bytes.NewReader(data)
		}
		r, err := http.NewRequestWithContext(actx, method, u, body)
		if err != nil {
			cancel()
			return nil, err
		}
		r.Header = h.Clone()
		res, err := c.http.Do(r)
		if err != nil {
			cancel()
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if !retryable || attempt >= c.maxRetries {
				return nil, err
			}
			if err := c.sleep(ctx, c.backoff(attempt)); err != nil {
				return nil, err
			}
			continue
		}
		if res.StatusCode >= 200 && res.StatusCode < 300 {
			res.Body = &cancelOnClose{ReadCloser: res.Body, cancel: cancel}
			return res, nil
		}
		apiErr := newAPIError(res)
		res.Body.Close()
		cancel()
		again := res.StatusCode == 429 || res.StatusCode == 503 || apiErr.Code == ErrorCodeIdempotencyInProgress
		wait, ok := apiErr.RetryAfter.Get()
		if !ok {
			wait = c.backoff(attempt)
		}
		if !again || !retryable || attempt >= c.maxRetries || wait > c.maxRetryDelay {
			return nil, apiErr
		}
		if err := c.sleep(ctx, wait); err != nil {
			return nil, err
		}
	}
}

// backoff is exponential with full jitter: 0 to 250 ms, then 0 to 500 ms,
// and so on, up to the longest retry delay.
func (c *Client) backoff(attempt int) time.Duration {
	ceiling := c.maxRetryDelay
	if attempt < 30 {
		ceiling = min(ceiling, 250*time.Millisecond<<attempt)
	}
	return time.Duration(c.jitter() * float64(ceiling))
}

type cancelOnClose struct {
	io.ReadCloser
	cancel context.CancelFunc
}

func (b *cancelOnClose) Close() error {
	err := b.ReadCloser.Close()
	b.cancel()
	return err
}

// newKey returns a random (version 4) UUID.
func newKey() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err) // crypto/rand.Read does not fail on supported platforms.
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

var _ error = (*APIError)(nil)
