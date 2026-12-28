"""The client's behaviour: requests as sent, retries and their waits,
idempotency keys, ETags, cursors, errors and time limits. The last tests
use urllib itself against a real HTTP server.

Run from sdk/python: python -m unittest discover -s tests
"""

from __future__ import annotations

import dataclasses
import email.message
import gc
import http.server
import io
import json
import re
import socket
import threading
import time
import types
import typing
import unittest
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterator
from email.utils import formatdate
from typing import Literal, Union

from relink import LinkKey, RelinkClient, RelinkError, parse_retry_after
from relink import models as m
from relink.client import Response

KEY = "rlk_" + "ab" * 32
UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")


def sample(tp: object) -> object:
    """The smallest JSON a model type decodes: required properties only."""
    origin = typing.get_origin(tp)
    args = typing.get_args(tp)
    if tp is object:
        return {}
    if origin is Union or origin is types.UnionType:
        if type(None) in args:
            return None
        return sample(next(a for a in args if a is not m.Unset))
    if origin is Literal:
        return args[0]
    if origin is list:
        return []
    if origin is dict:
        return {}
    if isinstance(tp, type) and dataclasses.is_dataclass(tp):
        hints = typing.get_type_hints(tp)
        return {
            f.metadata.get("json", f.name): sample(hints[f.name])
            for f in dataclasses.fields(tp)
            if f.default is dataclasses.MISSING
        }
    return {bool: False, int: 0, float: 0.0, str: "x"}[typing.cast(type, tp)]


def obj(cls: type, **fields: object) -> dict[str, object]:
    out = typing.cast(dict[str, object], sample(cls))
    out.update(fields)
    return out


LINK = obj(m.Link, code="spring", short_url="https://rl.example/spring", tags=["a"])


class Fake:
    """An answer as http.client would give it."""

    def __init__(self, status: int, body: bytes | str | object = b"", headers: dict[str, str] | None = None) -> None:
        self.status = status
        self.headers = email.message.Message()
        if isinstance(body, str):
            self._body = body.encode()
        elif isinstance(body, bytes):
            self._body = body
        else:
            self._body = json.dumps(body).encode()
            self.headers["Content-Type"] = "application/json"
        for k, v in (headers or {}).items():
            self.headers[k] = v
        self._stream = io.BytesIO(self._body)
        self.closed = False

    def read(self, amt: int | None = None, /) -> bytes:
        return self._stream.read(amt)

    def close(self) -> None:
        self.closed = True


def ok(body: object, status: int = 200, **headers: str) -> Fake:
    return Fake(status, body, {k.replace("_", "-"): v for k, v in headers.items()})


def api_error(status: int, code: str, **headers: str) -> Fake:
    body = {"error": {"code": code, "message": f"{code} happened", "request_id": "req-1"}}
    return Fake(status, body, {k.replace("_", "-"): v for k, v in headers.items()})


Answer = Union[Fake, BaseException, Callable[[urllib.request.Request, Union[float, None]], Fake]]


class Script:
    """A transport that answers from a script and records every request."""

    def __init__(self, *answers: Answer) -> None:
        self.answers = list(answers)
        self.calls: list[urllib.request.Request] = []
        self.timeouts: list[float | None] = []

    def __call__(self, req: urllib.request.Request, timeout: float | None) -> Response:
        self.calls.append(req)
        self.timeouts.append(timeout)
        if not self.answers:
            raise AssertionError(f"unexpected request {req.full_url}")
        nxt = self.answers.pop(0)
        if isinstance(nxt, BaseException):
            raise nxt
        if isinstance(nxt, Fake):
            return nxt
        return nxt(req, timeout)


def header(req: urllib.request.Request, name: str) -> str | None:
    return req.get_header(name.capitalize())


def url(req: urllib.request.Request) -> urllib.parse.SplitResult:
    return urllib.parse.urlsplit(req.full_url)


def query(req: urllib.request.Request) -> dict[str, str]:
    return dict(urllib.parse.parse_qsl(url(req).query))


def client(script: Script, **extra: typing.Any) -> tuple[RelinkClient, list[float]]:
    waits: list[float] = []
    c = RelinkClient("https://rl.example/", KEY, transport=script, sleep=waits.append, **extra)
    return c, waits


class RequestTest(unittest.TestCase):
    def test_a_read_goes_to_v2_with_key_and_workspace_and_no_idempotency_key(self) -> None:
        s = Script(ok(LINK, etag='"18f.3"'))
        c, _ = client(s, workspace="42")
        link = c.get_link("spring")
        self.assertIsInstance(link, m.Link)
        self.assertEqual(link.code, "spring")
        self.assertEqual(link.tags, ["a"])
        [req] = s.calls
        self.assertEqual(req.full_url, "https://rl.example/v2/links/spring")
        self.assertEqual(req.get_method(), "GET")
        self.assertEqual(header(req, "Authorization"), f"Bearer {KEY}")
        self.assertEqual(header(req, "Accept"), "application/json")
        self.assertEqual(header(req, "Relink-Workspace"), "42")
        self.assertEqual(header(req, "User-Agent"), "relink-python/0.1.0")
        self.assertIsNone(header(req, "Idempotency-Key"))
        self.assertIsNone(req.data)
        self.assertEqual(s.timeouts, [30.0])
        self.assertEqual(c.etag_of(link), '"18f.3"')
        self.assertIsNone(c.etag_of(m.Link(**{**link.__dict__})))

    def test_a_link_on_a_custom_domain_is_named_by_its_domain_and_paths_are_encoded(self) -> None:
        s = Script(ok(sample(m.Stats)), ok(sample(m.Domain)), ok(sample(m.Template)), ok(LINK))
        c, _ = client(s)
        c.link_stats(LinkKey("a-b", "go.example.com"), from_="2027-01-01")
        c.get_domain("Go.Example.com/x")
        c.get_template("a b")
        link = m.from_json(m.Link, {**LINK, "domain": "go.example"})
        c.get_link(link)
        self.assertEqual(url(s.calls[0]).path, "/v2/links/a-b/stats")
        self.assertEqual(query(s.calls[0]), {"domain": "go.example.com", "from": "2027-01-01"})
        self.assertEqual(url(s.calls[1]).path, "/v2/domains/Go.Example.com%2Fx")
        self.assertEqual(url(s.calls[2]).path, "/v2/templates/a%20b")
        self.assertEqual(s.calls[3].full_url, "https://rl.example/v2/links/spring?domain=go.example")

    def test_every_write_gets_its_own_random_key_and_a_json_body(self) -> None:
        s = Script(ok(LINK, 201), ok(LINK, 201), ok(sample(m.Job)))
        c, _ = client(s)
        c.create_link(m.CreateLink(url="https://example.com/é"))
        c.create_link(m.CreateLink(url="https://example.com/é"))
        c.cancel_job(7)
        keys = [header(r, "Idempotency-Key") for r in s.calls]
        for k in keys:
            assert k is not None
            self.assertRegex(k, UUID)
        self.assertEqual(len(set(keys)), 3)
        self.assertEqual(s.calls[0].get_method(), "POST")
        self.assertEqual(header(s.calls[0], "Content-Type"), "application/json")
        self.assertEqual(s.calls[0].data, '{"url":"https://example.com/é"}'.encode())
        self.assertEqual(url(s.calls[2]).path, "/v2/jobs/7/cancel")
        self.assertEqual(s.calls[2].get_method(), "POST")
        self.assertIsNone(s.calls[2].data)
        self.assertIsNone(header(s.calls[2], "Content-Type"))

    def test_a_patch_leaves_out_what_was_not_set_and_writes_null_for_none(self) -> None:
        s = Script(ok(LINK))
        c, _ = client(s)
        c.update_link("spring", m.PatchLink(enabled=False, geo=None))
        self.assertEqual(json.loads(typing.cast(bytes, s.calls[0].data)), {"enabled": False, "geo": None})

    def test_a_given_key_and_if_match_are_sent_as_they_are(self) -> None:
        s = Script(ok(LINK), Fake(204))
        c, _ = client(s)
        link = m.from_json(m.Link, LINK)
        c.update_link(link, m.PatchLink(enabled=False), idempotency_key="mine-1", if_match='"18f.3"')
        c.delete_webhook(3, if_match="*")
        self.assertEqual(s.calls[0].get_method(), "PATCH")
        self.assertEqual(header(s.calls[0], "Idempotency-Key"), "mine-1")
        self.assertEqual(header(s.calls[0], "If-Match"), '"18f.3"')
        self.assertEqual(url(s.calls[0]).query, "")
        self.assertEqual(s.calls[1].get_method(), "DELETE")
        self.assertEqual(header(s.calls[1], "If-Match"), "*")


class RetryTest(unittest.TestCase):
    def test_429_waits_for_retry_after_seconds_and_retries_with_the_same_key(self) -> None:
        s = Script(api_error(429, "resource_exhausted", retry_after="2"), ok(LINK, 201))
        c, waits = client(s)
        self.assertEqual(c.create_link(m.CreateLink(url="https://example.com/")).code, "spring")
        self.assertEqual(waits, [2.0])
        self.assertEqual(len(s.calls), 2)
        self.assertEqual(header(s.calls[0], "Idempotency-Key"), header(s.calls[1], "Idempotency-Key"))
        self.assertEqual(s.calls[0].data, s.calls[1].data)

    def test_503_honours_retry_after_as_an_http_date(self) -> None:
        at = formatdate(time.time() + 5, usegmt=True)
        s = Script(api_error(503, "unavailable", retry_after=at), ok(LINK))
        c, waits = client(s)
        c.get_link("spring")
        self.assertEqual(len(waits), 1)
        self.assertTrue(3 < waits[0] <= 5, waits)

    def test_a_key_still_in_use_is_retried_other_conflicts_are_not(self) -> None:
        s = Script(
            api_error(409, "idempotency_in_progress", retry_after="1"),
            ok(LINK, 201),
            api_error(409, "already_exists"),
        )
        c, waits = client(s)
        c.create_link(m.CreateLink(url="https://example.com/", alias="x"))
        self.assertEqual(waits, [1.0])
        with self.assertRaises(RelinkError) as raised:
            c.create_link(m.CreateLink(url="https://example.com/", alias="x"))
        e = raised.exception
        self.assertEqual(e.status, 409)
        self.assertEqual(e.code, "already_exists")
        self.assertEqual(e.message, "already_exists happened")
        self.assertEqual(str(e), "already_exists happened")
        self.assertEqual(e.request_id, "req-1")
        self.assertIsNone(e.retry_after)
        self.assertEqual(repr(e), "RelinkError(409, 'already_exists', 'already_exists happened')")
        self.assertEqual(len(s.calls), 3)

    def test_without_retry_after_waits_back_off_exponentially_with_jitter(self) -> None:
        s = Script(*[api_error(503, "unavailable") for _ in range(3)], ok(LINK))
        c, waits = client(s)
        c.get_link("spring")
        self.assertEqual(len(waits), 3)
        for i, w in enumerate(waits):
            self.assertTrue(0 <= w <= 0.25 * 2**i, f"wait {i} was {w}")

    def test_gives_up_after_max_retries_and_raises_the_last_answer(self) -> None:
        s = Script(
            api_error(429, "resource_exhausted", retry_after="1"),
            api_error(429, "resource_exhausted", retry_after="1"),
            api_error(429, "velocity_exceeded", retry_after="3"),
        )
        c, waits = client(s, max_retries=2)
        with self.assertRaises(RelinkError) as raised:
            c.create_link(m.CreateLink(url="https://example.com/"))
        self.assertEqual(raised.exception.status, 429)
        self.assertEqual(raised.exception.code, "velocity_exceeded")
        self.assertEqual(raised.exception.retry_after, 3.0)
        self.assertEqual(len(s.calls), 3)
        self.assertEqual(waits, [1.0, 1.0])

    def test_a_retry_after_longer_than_max_retry_delay_is_raised_at_once(self) -> None:
        s = Script(api_error(429, "resource_exhausted", retry_after="3600"))
        c, waits = client(s, max_retry_delay=10)
        with self.assertRaises(RelinkError) as raised:
            c.list_links()
        self.assertEqual(raised.exception.code, "resource_exhausted")
        self.assertEqual(raised.exception.retry_after, 3600.0)
        self.assertEqual(len(s.calls), 1)
        self.assertEqual(waits, [])

    def test_other_errors_are_not_retried(self) -> None:
        for status, code in [
            (400, "invalid_argument"),
            (401, "unauthenticated"),
            (403, "permission_denied"),
            (404, "not_found"),
            (412, "precondition_failed"),
            (422, "idempotency_key_reused"),
            (500, "internal"),
            (502, "bad_gateway"),
            (504, "gateway_timeout"),
        ]:
            with self.subTest(status=status):
                s = Script(api_error(status, code))
                c, _ = client(s)
                with self.assertRaises(RelinkError) as raised:
                    c.update_link("spring", m.PatchLink(enabled=True))
                self.assertEqual((raised.exception.status, raised.exception.code), (status, code))
                self.assertEqual(len(s.calls), 1)

    def test_an_error_page_that_is_not_the_apis_json_gets_a_code_from_its_status(self) -> None:
        page = "<html>upstream went away</html>"
        s = Script(Fake(502, page), Fake(418, page), Fake(599, page), Fake(400, {"error": "flat"}), Fake(404, ""))
        c, _ = client(s)
        expected = [
            (502, "bad_gateway", page),
            (418, "invalid_argument", page),
            (599, "internal", page),
            (400, "invalid_argument", '{"error": "flat"}'),
            (404, "not_found", "HTTP 404"),
        ]
        for status, code, message in expected:
            with self.assertRaises(RelinkError) as raised:
                c.get_link("a1b")
            e = raised.exception
            self.assertEqual((e.status, e.code, e.message, e.request_id), (status, code, message, ""))

    def test_a_code_from_a_newer_server_passes_through(self) -> None:
        c, _ = client(Script(api_error(400, "brand_new_code")))
        with self.assertRaises(RelinkError) as raised:
            c.get_link("a1b")
        self.assertEqual(raised.exception.code, "brand_new_code")

    def test_a_failed_connection_is_retried_for_reads_and_keyed_writes_not_imports(self) -> None:
        def down() -> urllib.error.URLError:
            return urllib.error.URLError(ConnectionRefusedError(111, "refused"))

        s = Script(down(), ok(LINK), TimeoutError("timed out"), ok(LINK, 201), down())
        c, waits = client(s)
        c.get_link("spring")
        c.create_link(m.CreateLink(url="https://example.com/"))
        self.assertEqual(len(waits), 2)
        self.assertEqual(header(s.calls[2], "Idempotency-Key"), header(s.calls[3], "Idempotency-Key"))
        with self.assertRaises(urllib.error.URLError):
            c.create_import("url\nhttps://example.com/\n", "csv")
        self.assertEqual(len(s.calls), 5)
        imp = s.calls[4]
        self.assertEqual(url(imp).path, "/v2/jobs/import")
        self.assertEqual(header(imp, "Content-Type"), "text/csv")
        self.assertIsNone(header(imp, "Idempotency-Key"))
        self.assertEqual(imp.data, b"url\nhttps://example.com/\n")

    def test_an_ndjson_import_is_not_retried_on_503_and_a_file_is_streamed(self) -> None:
        s = Script(api_error(503, "unavailable", retry_after="1"), ok(obj(m.Job, id=4), 202))
        c, waits = client(s)
        with self.assertRaises(RelinkError):
            c.create_import('{"url":"https://example.com/"}\n', "ndjson")
        self.assertEqual(len(s.calls), 1)
        self.assertEqual(header(s.calls[0], "Content-Type"), "application/x-ndjson")
        upload = io.BytesIO(b"url\nhttps://example.com/\n")
        self.assertEqual(c.create_import(upload, "csv").id, 4)
        self.assertIs(s.calls[1].data, upload)
        self.assertEqual(waits, [])

    def test_the_time_limit_reaches_the_transport_and_none_means_none(self) -> None:
        s = Script(ok(LINK), ok(LINK))
        RelinkClient("https://rl.example", KEY, transport=s, timeout=2.5).get_link("a")
        RelinkClient("https://rl.example", KEY, transport=s, timeout=None).get_link("a")
        self.assertEqual(s.timeouts, [2.5, None])


class ResponseTest(unittest.TestCase):
    def test_an_answer_that_is_not_the_model_raises_decode_error(self) -> None:
        s = Script(ok({**LINK, "version": "three"}), Fake(200, "<html>"))
        c, _ = client(s)
        with self.assertRaisesRegex(m.DecodeError, r"\$\.version"):
            c.get_link("spring")
        with self.assertRaisesRegex(m.DecodeError, "not JSON"):
            c.get_link("spring")

    def test_answers_are_closed_and_etags_are_forgotten_with_their_object(self) -> None:
        answer = ok(LINK, etag='"1"')
        s = Script(answer, ok(LINK, etag='"2"'))
        c, _ = client(s)
        first = c.get_link("spring")
        self.assertTrue(answer.closed)
        self.assertEqual(c.etag_of(first), '"1"')
        del first
        gc.collect()
        self.assertEqual(c._etags, {})
        second = c.get_link("spring")
        self.assertEqual(c.etag_of(second), '"2"')

    def test_lists_without_cursors_return_their_items(self) -> None:
        s = Script(
            ok({"tags": [{"name": "a", "links": 1}]}),
            ok({"folders": []}),
            ok({"domains": [obj(m.Domain, hostname="go.example")]}),
            ok({"templates": []}),
            ok({"webhooks": [obj(m.Webhook, id=1)]}),
        )
        c, _ = client(s)
        self.assertEqual(c.list_tags(), [m.LabelCount(name="a", links=1)])
        self.assertEqual(c.list_folders(), [])
        self.assertEqual([d.hostname for d in c.list_domains()], ["go.example"])
        self.assertEqual(c.list_templates(), [])
        self.assertEqual([w.id for w in c.list_webhooks()], [1])
        self.assertEqual(
            [url(r).path for r in s.calls],
            ["/v2/tags", "/v2/folders", "/v2/domains", "/v2/templates", "/v2/webhooks"],
        )

    def test_qr_codes_come_back_as_bytes_and_job_output_unread(self) -> None:
        png = bytes([0x89, 0x50, 0x4E, 0x47])
        qr = Fake(200, png, {"Content-Type": "image/png"})
        output = Fake(200, "code,url\n", {"Content-Type": "text/csv"})
        s = Script(qr, output)
        c, _ = client(s)
        self.assertEqual(c.link_qr("q1r", format="png", scale=4), png)
        self.assertTrue(qr.closed)
        self.assertEqual(url(s.calls[0]).query, "format=png&scale=4")
        out = c.job_output(12)
        self.assertFalse(output.closed)
        self.assertEqual(out.read(4), b"code")
        self.assertEqual(out.read(), b",url\n")

    def test_analytics_lists_are_comma_separated_and_booleans_written_out(self) -> None:
        s = Script(ok(sample(m.Analytics)))
        c, _ = client(s)
        c.analytics(group_by=["country", "device"], link=["spring", "go.example/x"], include_bots=True, limit=5, from_="2027-01-01")
        self.assertEqual(
            query(s.calls[0]),
            {
                "from": "2027-01-01",
                "group_by": "country,device",
                "link": "spring,go.example/x",
                "limit": "5",
                "include_bots": "true",
            },
        )

    def test_the_rest_of_the_api_maps_to_the_documented_method_and_path(self) -> None:
        answers: list[tuple[Callable[[RelinkClient], object], object, str]] = [
            (lambda c: c.delete_link("x1y"), None, "DELETE /v2/links/x1y"),
            (lambda c: c.list_links(q="sale"), m.LinkList, "GET /v2/links?q=sale"),
            (lambda c: c.link_conversions("x1y", event="signup"), m.ConversionStats, "GET /v2/links/x1y/conversions?event=signup"),
            (lambda c: c.rollback_link("x1y", m.Rollback(version=2)), m.Link, "POST /v2/links/x1y/rollback"),
            (
                lambda c: c.create_link_schedule("x1y", m.CreateSchedule(run_at="2027-02-01T00:00:00Z", enabled=False)),
                m.Schedule,
                "POST /v2/links/x1y/schedules",
            ),
            (lambda c: c.cancel_link_schedule("x1y", 4), m.Schedule, "DELETE /v2/links/x1y/schedules/4"),
            (lambda c: c.usage(), m.Usage, "GET /v2/usage"),
            (lambda c: c.post_conversion(m.PostConversion(click_id="c", event="e")), m.Conversion, "POST /v2/conversions"),
            (lambda c: c.create_domain(m.CreateDomain(hostname="go.example")), m.Domain, "POST /v2/domains"),
            (lambda c: c.update_domain("go.example", m.PatchDomain()), m.Domain, "PATCH /v2/domains/go.example"),
            (lambda c: c.delete_domain("go.example"), None, "DELETE /v2/domains/go.example"),
            (lambda c: c.verify_domain("go.example"), m.Domain, "POST /v2/domains/go.example/verify"),
            (lambda c: c.create_template(m.CreateTemplate(name="t")), m.Template, "POST /v2/templates"),
            (lambda c: c.update_template("t", m.PatchTemplate()), m.Template, "PATCH /v2/templates/t"),
            (lambda c: c.delete_template("t"), None, "DELETE /v2/templates/t"),
            (lambda c: c.create_webhook(m.CreateWebhook(url="https://hooks.example/", events=[])), m.Webhook, "POST /v2/webhooks"),
            (lambda c: c.get_webhook(2), m.Webhook, "GET /v2/webhooks/2"),
            (lambda c: c.update_webhook(2, m.PatchWebhook()), m.Webhook, "PATCH /v2/webhooks/2"),
            (lambda c: c.get_delivery(2, 5), m.DeliveryDetail, "GET /v2/webhooks/2/deliveries/5"),
            (lambda c: c.retry_delivery(2, 5), m.Delivery, "POST /v2/webhooks/2/deliveries/5/retry"),
            (lambda c: c.create_export(m.CreateExport(format="csv")), m.Job, "POST /v2/jobs/export"),
            (
                lambda c: c.create_patch(m.CreatePatch(filter=m.CreatePatchFilter(), patch=m.PatchLink())),
                m.Job,
                "POST /v2/jobs/patch",
            ),
            (lambda c: c.get_job(8), m.Job, "GET /v2/jobs/8"),
            (lambda c: c.list_jobs(limit=10), m.JobList, "GET /v2/jobs?limit=10"),
        ]
        s = Script(*[Fake(204) if cls is None else ok(sample(cls)) for _, cls, _ in answers])
        c, _ = client(s)
        for call, cls, _ in answers:
            result = call(c)
            if cls is None:
                self.assertIsNone(result)
            else:
                self.assertIsInstance(result, typing.cast(type, cls))
        seen = [f"{r.get_method()} {url(r).path}{'?' + url(r).query if url(r).query else ''}" for r in s.calls]
        self.assertEqual(seen, [want for _, _, want in answers])
        for r in s.calls:
            self.assertEqual(header(r, "Idempotency-Key") is None, r.get_method() == "GET")


class PagingTest(unittest.TestCase):
    def test_iterators_follow_cursors_to_the_end_keeping_the_filters(self) -> None:
        def page(codes: list[str], nxt: str | None) -> Fake:
            return ok({"links": [{**LINK, "code": c} for c in codes], "next_cursor": nxt})

        s = Script(page(["a", "b"], "c1"), page(["c"], "c2"), page([], None))
        c, _ = client(s)
        self.assertEqual([link.code for link in c.iter_links(limit=2, tag="spring")], ["a", "b", "c"])
        self.assertEqual(
            [query(r) for r in s.calls],
            [
                {"limit": "2", "tag": "spring"},
                {"limit": "2", "tag": "spring", "cursor": "c1"},
                {"limit": "2", "tag": "spring", "cursor": "c2"},
            ],
        )

    def test_an_iterator_fetches_a_page_only_when_the_last_is_used_up(self) -> None:
        s = Script(ok({"jobs": [obj(m.Job, id=3), obj(m.Job, id=2)], "next_cursor": "x"}))
        c, _ = client(s)
        jobs = c.iter_jobs()
        self.assertEqual(s.calls, [])
        self.assertEqual(next(jobs).id, 3)
        self.assertEqual(next(jobs).id, 2)
        self.assertEqual(len(s.calls), 1)

    def test_every_cursor_paged_list_has_an_iterator(self) -> None:
        def one(key: str, cls: type) -> Fake:
            return ok({key: [sample(cls)], "next_cursor": None})

        s = Script(one("versions", m.Version), one("schedules", m.Schedule), one("deliveries", m.Delivery))
        c, _ = client(s)
        versions: Iterator[m.Version] = c.iter_link_versions(LinkKey("v1x", "go.example"))
        self.assertEqual(len(list(versions)), 1)
        self.assertEqual(len(list(c.iter_link_schedules("v1x", limit=5))), 1)
        self.assertEqual(len(list(c.iter_deliveries(9, state="failed", cursor="from-here"))), 1)
        self.assertEqual(url(s.calls[0]).path, "/v2/links/v1x/versions")
        self.assertEqual(query(s.calls[0]), {"domain": "go.example"})
        self.assertEqual(query(s.calls[1]), {"limit": "5"})
        self.assertEqual(url(s.calls[2]).path, "/v2/webhooks/9/deliveries")
        self.assertEqual(query(s.calls[2]), {"state": "failed", "cursor": "from-here"})


class RetryAfterTest(unittest.TestCase):
    def test_reads_seconds_and_http_dates(self) -> None:
        now = 1799056800.0  # Mon, 04 Jan 2027 10:00:00 GMT
        self.assertEqual(formatdate(now, usegmt=True), "Mon, 04 Jan 2027 10:00:00 GMT")
        self.assertIsNone(parse_retry_after(None))
        self.assertEqual(parse_retry_after("0"), 0)
        self.assertEqual(parse_retry_after(" 120 "), 120)
        self.assertEqual(parse_retry_after("Mon, 04 Jan 2027 10:00:30 GMT", now), 30)
        self.assertEqual(parse_retry_after("Mon, 04 Jan 2027 09:00:00 GMT", now), 0)
        for bad in ["soon", "-5", "1.5", "١٢", "", "Mon, 32 Jan 2027 10:00:00 GMT", "Mon, 04 Foo 2027 10:00:00 GMT"]:
            self.assertIsNone(parse_retry_after(bad, now), bad)
        # The obsolete formats a recipient must still accept (RFC 9110, 5.6.7).
        self.assertEqual(parse_retry_after("Monday, 04-Jan-27 10:01:00 GMT", now), 60)
        self.assertEqual(parse_retry_after("Mon Jan  4 10:00:10 2027", now), 10)
        # A two-digit year more than 50 years ahead is in the past century.
        self.assertEqual(parse_retry_after("Sunday, 04-Jan-87 10:00:00 GMT", now), 0)


class Handler(http.server.BaseHTTPRequestHandler):
    """Answers from the server's script, recording each request."""

    def do_any(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length)
        server = typing.cast("Server", self.server)
        server.seen.append((self.command, self.path, dict(self.headers.items()), body))
        status, headers, out, delay = server.script.pop(0)
        time.sleep(delay)
        try:
            self.send_response(status)
            for k, v in headers.items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)
        except OSError:
            pass  # The client gave up waiting.

    do_GET = do_POST = do_any

    def log_message(self, format: str, *args: object) -> None:
        pass


class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True
    seen: list[tuple[str, str, dict[str, str], bytes]]
    script: list[tuple[int, dict[str, str], bytes, float]]


class RealServerTest(unittest.TestCase):
    def serve(self, *script: tuple[int, dict[str, str], bytes, float]) -> tuple[Server, str]:
        server = Server(("127.0.0.1", 0), Handler)
        server.seen = []
        server.script = list(script)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return server, f"http://127.0.0.1:{server.server_address[1]}"

    def test_retries_a_429_with_the_same_key_and_body(self) -> None:
        json_type = {"Content-Type": "application/json"}
        error = b'{"error":{"code":"resource_exhausted","message":"slow down","request_id":"r1"}}'
        server, base = self.serve(
            (429, {**json_type, "Retry-After": "0"}, error, 0),
            (201, {**json_type, "ETag": '"1a.1"'}, json.dumps({**LINK, "url": "x"}).encode(), 0),
        )
        c = RelinkClient(base, KEY, workspace="7")
        link = c.create_link(m.CreateLink(url="https://example.com/é", tags=["a"]))
        self.assertEqual(c.etag_of(link), '"1a.1"')
        self.assertEqual(len(server.seen), 2)
        for method, path, headers, body in server.seen:
            self.assertEqual((method, path), ("POST", "/v2/links"))
            self.assertEqual(headers["Authorization"], f"Bearer {KEY}")
            self.assertEqual(headers["Relink-Workspace"], "7")
            self.assertEqual(headers["Content-Type"], "application/json")
            self.assertEqual(body, '{"tags":["a"],"url":"https://example.com/é"}'.encode())
        keys = [h["Idempotency-Key"] for _, _, h, _ in server.seen]
        self.assertRegex(keys[0], UUID)
        self.assertEqual(keys[0], keys[1])

    def test_an_error_status_comes_back_as_a_relink_error(self) -> None:
        body = b'{"error":{"code":"not_found","message":"no such link","request_id":"r9"}}'
        _, base = self.serve((404, {"Content-Type": "application/json"}, body, 0))
        with self.assertRaises(RelinkError) as raised:
            RelinkClient(base, KEY).get_link("nope")
        e = raised.exception
        self.assertEqual((e.status, e.code, e.message, e.request_id), (404, "not_found", "no such link", "r9"))

    def test_a_redirect_is_not_followed_so_the_key_stays_here(self) -> None:
        server, base = self.serve((307, {"Location": "http://elsewhere.invalid/v2/links/x"}, b"", 0))
        with self.assertRaises(RelinkError) as raised:
            RelinkClient(base, KEY).get_link("x")
        self.assertEqual(raised.exception.status, 307)
        self.assertEqual(len(server.seen), 1)

    def test_each_attempt_has_a_time_limit_and_a_read_that_times_out_is_retried(self) -> None:
        late = (200, {"Content-Type": "application/json"}, json.dumps(LINK).encode(), 1.0)
        server, base = self.serve(late, late)
        c = RelinkClient(base, KEY, timeout=0.1, max_retries=1, max_retry_delay=0.01)
        started = time.monotonic()
        with self.assertRaises(OSError):
            c.get_link("spring")
        self.assertLess(time.monotonic() - started, 1.0)
        deadline = time.monotonic() + 2
        while len(server.seen) < 2 and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertEqual(len(server.seen), 2)

    def test_a_refused_connection_is_retried_then_raised(self) -> None:
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        waits: list[float] = []
        c = RelinkClient(f"http://127.0.0.1:{port}", KEY, max_retries=2, max_retry_delay=0.01, sleep=waits.append)
        with self.assertRaises(urllib.error.URLError):
            c.get_link("spring")
        self.assertEqual(len(waits), 2)


if __name__ == "__main__":
    unittest.main()
