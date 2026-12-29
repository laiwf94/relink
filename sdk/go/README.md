# relink for Go

A client for the relink API v2 on the standard library alone (`net/http`), for Go 1.24 and later. Bodies and answers are typed structs generated from the API's OpenAPI document.

```go
c := relink.NewClient("https://relink.example.com", os.Getenv("RELINK_KEY"))

link, err := c.CreateLink(ctx, relink.CreateLink{
	URL:  relink.Some("https://example.com/spring"),
	Tags: relink.Some([]string{"spring"}),
})

// Change it only if nobody else has since: a 412 precondition_failed otherwise.
_, err = c.UpdateLink(ctx, relink.KeyOf(link), relink.PatchLink{Enabled: relink.Some(false)},
	relink.WithIfMatch(c.ETagOf(link)))
if errors.Is(err, relink.ErrorCodePreconditionFailed) {
	// read it again
}

for l, err := range c.IterLinks(ctx, relink.ListLinksParams{Tag: "spring"}) {
	if err != nil {
		return err
	}
	fmt.Println(l.ShortURL)
}
```

- **Context.** Every method takes a `context.Context`; cancelling it stops the request and any wait between retries at once.
- **Retries.** A 429, a 503 and a key still in use are retried up to `WithMaxRetries` (3) times. The client waits as `Retry-After` says, or backs off with jitter when there is none; a `Retry-After` over `WithMaxRetryDelay` (30 s) is returned in the error's `RetryAfter` instead. A failed connection or an attempt over `WithTimeout` (30 s) is retried as well, but only when it is safe.
- **Idempotency.** Every write sends a fresh `Idempotency-Key` and keeps it across its retries, so a retried write is applied once. Pass `WithIdempotencyKey` to use your own. Imports send none, are streamed from an `io.Reader` and are not retried.
- **Errors.** An error answer is an `*APIError` with its status, code, message, request ID and `RetryAfter`. Every `ErrorCode` is itself an error, so `errors.Is(err, relink.ErrorCodeNotFound)` works.
- **PATCH.** An `Optional` left unset is left out; `relink.Some[*T](nil)` sends null, which removes the field.
- **Redirects** are not followed, so the API key is never sent anywhere else.

Test with `go vet ./...`, `staticcheck ./...` and `go test -race ./...`.
