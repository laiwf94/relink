package relink

import (
	"encoding/json"
	"reflect"
	"testing"
)

// A link as the server writes it, with one property a newer server added.
const linkJSON = `{
	"code": "spring",
	"domain": null,
	"short_url": "https://rl.ink/spring",
	"destinations": [
		{"url": "https://example.com/a", "weight": 70, "healthy": true},
		{"url": "https://example.com/b", "weight": 30, "healthy": null}
	],
	"redirect_type": 302,
	"expires_at": null,
	"max_clicks": 1000,
	"geo": {"mode": "deny", "countries": ["KP"]},
	"fallback_url": null,
	"enabled": true,
	"health_check": false,
	"health_checked_at": null,
	"rules": [
		{"if": {"all": [{"country": ["US"]}, {"not": {"device": ["bot"]}}]}, "url": "https://example.com/us"},
		{"if": {"query": {"name": "ref", "values": ["mail"]}}, "url": "https://example.com/mail"}
	],
	"app": null,
	"protection": {"password": true, "max_attempts": 5},
	"conversion_window_days": null,
	"optimize_conversions": false,
	"tags": ["launch"],
	"folder": null,
	"takedown": null,
	"probation_until": null,
	"version": 3,
	"created_at": "2027-01-04T09:00:00Z",
	"updated_at": "2027-01-04T09:30:00Z",
	"a_property_from_a_newer_server": {"ignored": true}
}`

func TestLinkDecodes(t *testing.T) {
	var link Link
	if err := json.Unmarshal([]byte(linkJSON), &link); err != nil {
		t.Fatal(err)
	}
	if link.Code != "spring" || link.Domain != nil || link.RedirectType != RedirectType302 {
		t.Fatalf("link = %+v", link)
	}
	if link.MaxClicks == nil || *link.MaxClicks != 1000 {
		t.Fatalf("max_clicks = %v", link.MaxClicks)
	}
	if h := link.Destinations[0].Healthy; h == nil || !*h || link.Destinations[1].Healthy != nil {
		t.Fatalf("destinations = %+v", link.Destinations)
	}
	if link.Geo == nil || link.Geo.Mode != GeoModeDeny || !reflect.DeepEqual(link.Geo.Countries, []string{"KP"}) {
		t.Fatalf("geo = %+v", link.Geo)
	}
	if p, ok := link.Protection.Password.Get(); !ok || !p {
		t.Fatal("protection.password is not set")
	}
	if link.Protection.Consent.IsSet() {
		t.Fatal("protection.consent is set")
	}

	all, ok := link.Rules[0].If.All.Get()
	if !ok || len(all) != 2 {
		t.Fatalf("rules[0].if = %+v", link.Rules[0].If)
	}
	if c, _ := all[0].Country.Get(); !reflect.DeepEqual(c, []string{"US"}) {
		t.Fatalf("all[0] = %+v", all[0])
	}
	not, ok := all[1].Not.Get()
	if d, _ := not.Device.Get(); !ok || !reflect.DeepEqual(d, []Device{DeviceBot}) {
		t.Fatalf("all[1] = %+v", all[1])
	}
	q, ok := link.Rules[1].If.Query.Get()
	if v, _ := q.Values.Get(); !ok || q.Name != "ref" || !reflect.DeepEqual(v, []string{"mail"}) {
		t.Fatalf("rules[1].if = %+v", link.Rules[1].If)
	}
}

func TestLinkRoundTrips(t *testing.T) {
	var link Link
	if err := json.Unmarshal([]byte(linkJSON), &link); err != nil {
		t.Fatal(err)
	}
	out, err := json.Marshal(link)
	if err != nil {
		t.Fatal(err)
	}
	var got, want map[string]any
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(linkJSON), &want); err != nil {
		t.Fatal(err)
	}
	delete(want, "a_property_from_a_newer_server")
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("round trip:\n got %s", out)
	}
}

func TestPatchTellsAbsentFromNull(t *testing.T) {
	patch := PatchLink{
		Geo:  Some[*Geo](nil),
		Tags: Some([]string{"a"}),
		Rules: Some([]Rule{{
			If:  Condition{Country: Some([]string{"DE"})},
			URL: "https://example.com/de",
		}}),
	}
	out, err := json.Marshal(patch)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"geo":null,"rules":[{"if":{"country":["DE"]},"url":"https://example.com/de"}],"tags":["a"]}`
	if string(out) != want {
		t.Fatalf("got  %s\nwant %s", out, want)
	}
	if out, _ := json.Marshal(PatchLink{}); string(out) != "{}" {
		t.Fatalf("empty patch = %s", out)
	}

	var absent, null PatchLink
	if err := json.Unmarshal([]byte(`{}`), &absent); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(`{"geo":null}`), &null); err != nil {
		t.Fatal(err)
	}
	if absent.Geo.IsSet() {
		t.Fatal("absent geo is set")
	}
	if g, ok := null.Geo.Get(); !ok || g != nil {
		t.Fatalf("null geo = %v, %v", g, ok)
	}
	var unset Optional[int64]
	if v, ok := unset.Get(); ok || v != 0 {
		t.Fatalf("unset = %v, %v", v, ok)
	}
	if out, _ := json.Marshal(unset); string(out) != "null" {
		t.Fatalf("unset marshals as %s", out)
	}
}

func TestErrorDecodes(t *testing.T) {
	var e Error
	body := `{"error":{"code":"not_found","message":"no such link","request_id":"r1"}}`
	if err := json.Unmarshal([]byte(body), &e); err != nil {
		t.Fatal(err)
	}
	if e.Error.Code != ErrorCodeNotFound || e.Error.RequestID != "r1" {
		t.Fatalf("error = %+v", e)
	}
	var p Protection
	if err := json.Unmarshal([]byte(`{"max_attempts":"five"}`), &p); err == nil {
		t.Fatal("a string decoded as max_attempts")
	}
}
