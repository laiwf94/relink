// Command contract runs the contract cases (../cases.json) through the Go
// SDK. RELINK_CONTRACT_URL and RELINK_CONTRACT_KEY name the server and an
// API key. It prints TAP and exits 1 if any case fails.
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	relink "github.com/laiwf94/relink/sdk/go"
)

// Suite is cases.json.
type Suite struct {
	MatcherChecks []struct {
		Expected any  `json:"expected"`
		Actual   any  `json:"actual"`
		Match    bool `json:"match"`
	} `json:"matcher_checks"`
	Cases []Case `json:"cases"`
}

// Case is one named sequence of steps.
type Case struct {
	Name  string `json:"name"`
	Steps []Step `json:"steps"`
}

// Step is one operation and what it should give.
type Step struct {
	Op     string         `json:"op"`
	Args   map[string]any `json:"args"`
	Save   string         `json:"save"`
	Expect struct {
		Result any `json:"result"`
		Error  *struct {
			Code   string `json:"code"`
			Status int    `json:"status"`
		} `json:"error"`
	} `json:"expect"`
	// hasResult tells an expected null result from none.
	hasResult bool
}

// UnmarshalJSON notes whether expect.result was given.
func (s *Step) UnmarshalJSON(b []byte) error {
	type plain Step
	if err := json.Unmarshal(b, (*plain)(s)); err != nil {
		return err
	}
	var raw struct {
		Expect map[string]json.RawMessage `json:"expect"`
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		return err
	}
	_, s.hasResult = raw.Expect["result"]
	return nil
}

// ----- the shared rules: matching and substitution (README.md) -----

func show(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// mismatch says why actual does not match expected, or "" if it does.
func mismatch(expected, actual any, path string) string {
	if e, ok := expected.(map[string]any); ok {
		if want, ok := e["$includes"]; ok {
			list, ok := actual.([]any)
			if !ok {
				return path + ": expected a list"
			}
			for i, w := range want.([]any) {
				if !anyMatches(w, list) {
					return fmt.Sprintf("%s: no element matches $includes[%d]", path, i)
				}
			}
			return ""
		}
		if bad, ok := e["$excludes"]; ok {
			list, ok := actual.([]any)
			if !ok {
				return path + ": expected a list"
			}
			for i, b := range bad.([]any) {
				if anyMatches(b, list) {
					return fmt.Sprintf("%s: an element matches $excludes[%d]", path, i)
				}
			}
			return ""
		}
		a, ok := actual.(map[string]any)
		if !ok {
			return fmt.Sprintf("%s: expected an object, got %s", path, show(actual))
		}
		for k, want := range e {
			p := path + "." + k
			got, present := a[k]
			if want == nil {
				if got != nil {
					return fmt.Sprintf("%s: expected null, got %s", p, show(got))
				}
				continue
			}
			if !present {
				return p + ": missing"
			}
			if why := mismatch(want, got, p); why != "" {
				return why
			}
		}
		return ""
	}
	if e, ok := expected.([]any); ok {
		a, ok := actual.([]any)
		if !ok {
			return fmt.Sprintf("%s: expected a list, got %s", path, show(actual))
		}
		if len(a) != len(e) {
			return fmt.Sprintf("%s: expected %d elements, got %d", path, len(e), len(a))
		}
		for i := range e {
			if why := mismatch(e[i], a[i], fmt.Sprintf("%s[%d]", path, i)); why != "" {
				return why
			}
		}
		return ""
	}
	// Scalars: JSON numbers decode as float64 on both sides.
	if expected != actual {
		return fmt.Sprintf("%s: expected %s, got %s", path, show(expected), show(actual))
	}
	return ""
}

func anyMatches(want any, list []any) bool {
	for _, a := range list {
		if mismatch(want, a, "$") == "" {
			return true
		}
	}
	return false
}

// Vars are what a case's strings may refer to.
type Vars struct {
	run   string
	saved map[string]any
	etags map[string]string
	// keep holds what the ETags were returned with, so that the client
	// does not forget them while the case runs.
	keep []any
}

var ref = regexp.MustCompile(`\$\{([^}]+)\}`)

func lookup(v any, path []string) any {
	for _, part := range path {
		switch x := v.(type) {
		case map[string]any:
			v = x[part]
		case []any:
			i, err := strconv.Atoi(part)
			if err != nil || i < 0 || i >= len(x) {
				return nil
			}
			v = x[i]
		default:
			return nil
		}
	}
	return v
}

// substitute replaces ${run}, ${etag:NAME} and ${NAME.field...} in every string.
func substitute(v any, vars *Vars) (any, error) {
	switch x := v.(type) {
	case string:
		var err error
		out := ref.ReplaceAllStringFunc(x, func(m string) string {
			r := m[2 : len(m)-1]
			if r == "run" {
				return vars.run
			}
			if name, ok := strings.CutPrefix(r, "etag:"); ok {
				t, ok := vars.etags[name]
				if !ok {
					err = fmt.Errorf("no ETag saved as %s", name)
				}
				return t
			}
			parts := strings.Split(r, ".")
			switch s := lookup(vars.saved[parts[0]], parts[1:]).(type) {
			case string:
				return s
			case float64:
				return strconv.FormatFloat(s, 'f', -1, 64)
			}
			err = fmt.Errorf("nothing to substitute for %s", m)
			return ""
		})
		return out, err
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			s, err := substitute(e, vars)
			if err != nil {
				return nil, err
			}
			out[i] = s
		}
		return out, nil
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, e := range x {
			s, err := substitute(e, vars)
			if err != nil {
				return nil, err
			}
			out[k] = s
		}
		return out, nil
	}
	return v, nil
}

// ----- the operations, through the SDK -----

// asJSON turns what the SDK returned back into JSON values, as a server
// would have sent them, to compare with the case.
func asJSON(v any) (any, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var out any
	return out, json.Unmarshal(b, &out)
}

// into decodes a case's body as one of the SDK's types.
func into[T any](v any) (T, error) {
	var out T
	b, err := json.Marshal(v)
	if err != nil {
		return out, err
	}
	return out, json.Unmarshal(b, &out)
}

func str(a map[string]any, k string) string {
	s, _ := a[k].(string)
	return s
}

func requestOpts(a map[string]any) []relink.RequestOption {
	var o []relink.RequestOption
	if t, ok := a["if_match"].(string); ok {
		o = append(o, relink.WithIfMatch(t))
	}
	if k, ok := a["idempotency_key"].(string); ok {
		o = append(o, relink.WithIdempotencyKey(k))
	}
	return o
}

func waitForJob(ctx context.Context, c *relink.Client, id int64) (*relink.Job, error) {
	deadline := time.Now().Add(time.Minute)
	for {
		job, err := c.GetJob(ctx, id)
		if err != nil {
			return nil, err
		}
		if job.State != "queued" && job.State != "running" {
			return job, nil
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("job %d still %s after 60 s", id, job.State)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// perform runs one operation and returns what it gave, and the value it
// returned for an ETag (nil if none).
func perform(ctx context.Context, c *relink.Client, op string, a map[string]any) (any, any, error) {
	code := relink.Code(str(a, "code"))
	switch op {
	case "create_link":
		body, err := into[relink.CreateLink](a["body"])
		if err != nil {
			return nil, nil, err
		}
		l, err := c.CreateLink(ctx, body, requestOpts(a)...)
		return l, l, err
	case "get_link":
		l, err := c.GetLink(ctx, code)
		return l, l, err
	case "update_link":
		body, err := into[relink.PatchLink](a["body"])
		if err != nil {
			return nil, nil, err
		}
		l, err := c.UpdateLink(ctx, code, body, requestOpts(a)...)
		return l, l, err
	case "delete_link":
		return nil, nil, c.DeleteLink(ctx, code, requestOpts(a)...)
	case "list_links":
		p := relink.ListLinksParams{Tag: str(a, "tag"), Folder: str(a, "folder"), Q: str(a, "q")}
		if n, ok := a["limit"].(float64); ok {
			p.Limit = int(n)
		}
		links := []relink.Link{}
		for l, err := range c.IterLinks(ctx, p) {
			if err != nil {
				return nil, nil, err
			}
			links = append(links, l)
		}
		return links, nil, nil
	case "link_stats":
		s, err := c.LinkStats(ctx, code, relink.StatsParams{From: str(a, "from"), To: str(a, "to")})
		return s, nil, err
	case "import":
		format := relink.ImportFormat(str(a, "format"))
		job, err := c.CreateImport(ctx, strings.NewReader(str(a, "content")), format)
		if err != nil {
			return nil, nil, err
		}
		job, err = waitForJob(ctx, c, job.ID)
		return job, nil, err
	case "create_domain":
		d, err := c.CreateDomain(ctx, relink.CreateDomain{Hostname: str(a, "hostname")})
		return d, d, err
	case "get_domain":
		d, err := c.GetDomain(ctx, str(a, "hostname"))
		return d, d, err
	case "list_domains":
		ds, err := c.ListDomains(ctx)
		return ds, nil, err
	case "delete_domain":
		return nil, nil, c.DeleteDomain(ctx, str(a, "hostname"), requestOpts(a)...)
	}
	return nil, nil, fmt.Errorf("unknown operation %s", op)
}

func runCase(ctx context.Context, c *relink.Client, tc Case, run string) string {
	vars := &Vars{run: run, saved: map[string]any{}, etags: map[string]string{}}
	defer runtime.KeepAlive(vars)
	for i, step := range tc.Steps {
		where := fmt.Sprintf("step %d (%s)", i+1, step.Op)
		args, err := substitute(map[string]any(step.Args), vars)
		if err != nil {
			return where + ": " + err.Error()
		}
		got, resource, err := perform(ctx, c, step.Op, args.(map[string]any))
		want := step.Expect.Error
		var apiErr *relink.APIError
		if errors.As(err, &apiErr) {
			if want == nil {
				return fmt.Sprintf("%s: failed with %s (HTTP %d): %s", where, apiErr.Code, apiErr.Status, apiErr.Message)
			}
			if string(apiErr.Code) != want.Code || apiErr.Status != want.Status {
				return fmt.Sprintf("%s: expected %s (HTTP %d), got %s (HTTP %d)",
					where, want.Code, want.Status, apiErr.Code, apiErr.Status)
			}
			continue
		}
		if err != nil {
			return where + ": " + err.Error()
		}
		if want != nil {
			return fmt.Sprintf("%s: expected %s, but it succeeded", where, want.Code)
		}
		result, err := asJSON(got)
		if err != nil {
			return where + ": " + err.Error()
		}
		if step.hasResult {
			expected, err := substitute(step.Expect.Result, vars)
			if err != nil {
				return where + ": " + err.Error()
			}
			if why := mismatch(expected, result, "$"); why != "" {
				return where + ": " + why
			}
		}
		if step.Save != "" {
			vars.saved[step.Save] = result
			if resource != nil {
				if t := c.ETagOf(resource); t != "" {
					vars.etags[step.Save] = t
					vars.keep = append(vars.keep, resource)
				}
			}
		}
	}
	return ""
}

func main() {
	os.Exit(run())
}

func run() int {
	_, self, _, _ := runtime.Caller(0)
	data, err := os.ReadFile(filepath.Join(filepath.Dir(self), "..", "cases.json"))
	if err != nil {
		fmt.Println("Bail out!", err)
		return 1
	}
	var suite Suite
	if err := json.Unmarshal(data, &suite); err != nil {
		fmt.Println("Bail out!", err)
		return 1
	}
	var bad []string
	for i, check := range suite.MatcherChecks {
		if (mismatch(check.Expected, check.Actual, "$") == "") != check.Match {
			bad = append(bad, strconv.Itoa(i+1))
		}
	}
	if len(bad) > 0 {
		fmt.Println("Bail out! the matcher disagrees with matcher checks", strings.Join(bad, ", "))
		return 1
	}
	url, key := os.Getenv("RELINK_CONTRACT_URL"), os.Getenv("RELINK_CONTRACT_KEY")
	if url == "" || key == "" {
		fmt.Println("Bail out! set RELINK_CONTRACT_URL and RELINK_CONTRACT_KEY")
		return 1
	}
	var b [4]byte
	_, _ = rand.Read(b[:])
	token := "go" + hex.EncodeToString(b[:])
	c := relink.NewClient(url, key)
	ctx := context.Background()
	fmt.Printf("TAP version 13\n1..%d\n# go, run %s\n", len(suite.Cases), token)
	failed := 0
	for i, tc := range suite.Cases {
		if why := runCase(ctx, c, tc, token); why == "" {
			fmt.Printf("ok %d - %s\n", i+1, tc.Name)
		} else {
			failed++
			fmt.Printf("not ok %d - %s\n  # %s\n", i+1, tc.Name, strings.ReplaceAll(why, "\n", "\n  # "))
		}
	}
	if failed > 0 {
		return 1
	}
	return 0
}
