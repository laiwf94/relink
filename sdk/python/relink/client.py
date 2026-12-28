"""The relink API v2 client, on the standard library's urllib alone.

RelinkClient has one method per API v2 operation for API keys, over the
generated models in relink.models. It has no dependencies outside the
standard library and supports Python 3.10 and later.
"""

from __future__ import annotations

import dataclasses
import datetime
import email.message
import http.client
import json
import random
import re
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import weakref
from collections.abc import Callable, Iterator, Mapping, Sequence
from typing import IO, Literal, Optional, Protocol, TypeVar, Union

from . import models as m

__all__ = [
    "LinkKey",
    "LinkRef",
    "RelinkClient",
    "RelinkError",
    "Response",
    "Transport",
    "parse_retry_after",
]

USER_AGENT = "relink-python/0.1.0"


class Response(Protocol):
    """An HTTP answer as the transport gives it: http.client.HTTPResponse."""

    @property
    def status(self) -> int: ...

    @property
    def headers(self) -> email.message.Message: ...

    def read(self, amt: Optional[int] = None, /) -> bytes: ...

    def close(self) -> None: ...


Transport = Callable[[urllib.request.Request, Optional[float]], Response]
"""Sends one request with a time limit in seconds (None for none) and returns
the answer, whatever its status. Raises OSError (such as URLError or
TimeoutError) or http.client.HTTPException when there is none."""


class _LinkLike(Protocol):
    @property
    def code(self) -> str: ...

    @property
    def domain(self) -> str | None: ...


@dataclasses.dataclass(frozen=True)
class LinkKey:
    """A link by its code and, for a custom domain, its hostname."""

    code: str
    domain: str | None = None


LinkRef = Union[str, _LinkLike]
"""A link: its code on the default domain, or anything with code and domain,
such as a Link the API returned or a LinkKey."""


class RelinkError(Exception):
    """An error answer from relink, or a non-JSON one from something in front of it."""

    status: int
    """HTTP status."""
    code: str
    """The API's error code (one of relink.models.ErrorCode); unknown codes
    from a newer server pass through."""
    message: str
    request_id: str
    """The request ID, for the server log; empty when there was none."""
    retry_after: float | None
    """The wait Retry-After asked for, in seconds."""

    def __init__(
        self,
        status: int,
        code: str,
        message: str,
        request_id: str = "",
        retry_after: float | None = None,
    ) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message
        self.request_id = request_id
        self.retry_after = retry_after

    def __repr__(self) -> str:
        return f"RelinkError({self.status}, {self.code!r}, {self.message!r})"


# Codes for error answers whose body is not the API's JSON, such as a proxy's page.
_STATUS_CODES: dict[int, m.ErrorCode] = {
    400: "invalid_argument",
    401: "unauthenticated",
    403: "permission_denied",
    404: "not_found",
    405: "method_not_allowed",
    409: "already_exists",
    412: "precondition_failed",
    413: "payload_too_large",
    415: "unsupported_media_type",
    429: "resource_exhausted",
    502: "bad_gateway",
    503: "unavailable",
    504: "gateway_timeout",
}

_MONTHS = {
    name: i
    for i, name in enumerate(
        ("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"), 1
    )
}
_DAYS = r"(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)"
_LONG_DAYS = r"(?:Monday|Tuesday|Wednesday|Thursday|Friday|Saturday|Sunday)"
# The three date formats of RFC 9110, 5.6.7: IMF-fixdate and the obsolete
# RFC 850 and asctime forms a recipient must still accept.
_IMF_FIXDATE = re.compile(
    _DAYS + r", (\d{2}) ([A-Za-z]{3}) (\d{4}) (\d{2}):(\d{2}):(\d{2}) GMT", re.IGNORECASE
)
_RFC850 = re.compile(
    _LONG_DAYS + r", (\d{2})-([A-Za-z]{3})-(\d{2}) (\d{2}):(\d{2}):(\d{2}) GMT", re.IGNORECASE
)
_ASCTIME = re.compile(
    _DAYS + r" ([A-Za-z]{3}) ([ \d]\d) (\d{2}):(\d{2}):(\d{2}) (\d{4})", re.IGNORECASE
)


def _http_date(value: str, now: float) -> float | None:
    """An HTTP date as seconds since the epoch, or None."""
    if match := _IMF_FIXDATE.fullmatch(value):
        day, mon, year, hh, mm, ss = match.groups()
    elif match := _ASCTIME.fullmatch(value):
        mon, day, hh, mm, ss, year = match.groups()
    elif match := _RFC850.fullmatch(value):
        day, mon, yy, hh, mm, ss = match.groups()
        # A two-digit year more than 50 years ahead is in the past century.
        this_year = datetime.datetime.fromtimestamp(now, datetime.timezone.utc).year
        full = this_year // 100 * 100 + int(yy)
        year = str(full - 100 if full > this_year + 50 else full)
    else:
        return None
    month = _MONTHS.get(mon.lower())
    if month is None:
        return None
    try:
        at = datetime.datetime(
            int(year), month, int(day), int(hh), int(mm), int(ss), tzinfo=datetime.timezone.utc
        )
    except ValueError:
        return None
    return at.timestamp()


def parse_retry_after(value: str | None, now: float | None = None) -> float | None:
    """Retry-After as seconds from now: delay-seconds or an HTTP date
    (RFC 9110, 10.2.3). None when absent or unreadable."""
    if value is None:
        return None
    v = value.strip()
    if re.fullmatch(r"[0-9]+", v):
        return float(int(v))
    current = time.time() if now is None else now
    at = _http_date(v, current)
    return None if at is None else max(0.0, at - current)


class _HTTPErrorResponse:
    """urllib's HTTPError, which is the answer of every non-2xx status, as a Response."""

    def __init__(self, error: urllib.error.HTTPError) -> None:
        self._error = error

    @property
    def status(self) -> int:
        return self._error.code

    @property
    def headers(self) -> email.message.Message:
        return self._error.headers

    def read(self, amt: Optional[int] = None, /) -> bytes:
        return self._error.read() if amt is None else self._error.read(amt)

    def close(self) -> None:
        self._error.close()


class _NoRedirects(urllib.request.HTTPRedirectHandler):
    # A redirect is answered as an error, so the API key is never sent to
    # wherever it points.
    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: IO[bytes],
        code: int,
        msg: str,
        headers: email.message.Message,
        newurl: str,
    ) -> None:
        return None


def urllib_transport() -> Transport:
    """The default transport: urllib with the environment's proxies, no redirects."""
    opener = urllib.request.build_opener(_NoRedirects())

    def send(req: urllib.request.Request, timeout: float | None) -> Response:
        try:
            res: http.client.HTTPResponse = opener.open(req, timeout=timeout)
            return res
        except urllib.error.HTTPError as e:
            return _HTTPErrorResponse(e)

    return send


class _Page(Protocol):
    @property
    def next_cursor(self) -> str | None: ...


_T = TypeVar("_T")
_P = TypeVar("_P", bound=_Page)
_QueryValue = Union[str, int, bool, Sequence[str], None]
_Query = Mapping[str, _QueryValue]


def _q(value: str) -> str:
    return urllib.parse.quote(value, safe="")


class RelinkClient:
    """The relink API v2. Each method is one request (with retries); iter_* follow cursors.

    A 429, a 503 and a 409 idempotency_in_progress are tried again up to
    max_retries times, waiting as Retry-After says or backing off with
    jitter. A Retry-After longer than max_retry_delay seconds is raised
    with its retry_after instead of waited out. A failed connection or an
    attempt over timeout seconds is retried only when sending again is
    safe: a read, or a write, which always carries an Idempotency-Key.
    """

    def __init__(
        self,
        base_url: str,
        api_key: str,
        *,
        workspace: str | None = None,
        max_retries: int = 3,
        max_retry_delay: float = 30.0,
        timeout: float | None = 30.0,
        transport: Transport | None = None,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        """
        base_url: where relink is served, such as https://relink.example.com.
        api_key: an API key, rlk_ followed by 64 hex characters.
        workspace: sent as Relink-Workspace; a key acts only in its own workspace.
        timeout: each attempt's time limit in seconds; None for none.
        transport: replaces urllib, for tests or a custom opener.
        sleep: replaces the wait between retries, for tests.
        """
        self._base = base_url.rstrip("/") + "/v2"
        self._auth = f"Bearer {api_key}"
        self._workspace = workspace
        self._max_retries = max_retries
        self._max_delay = max_retry_delay
        self._timeout = timeout
        self._transport = transport if transport is not None else urllib_transport()
        self._sleep = sleep
        self._etags: dict[int, str] = {}

    def etag_of(self, resource: object) -> str | None:
        """The ETag a link, domain, template or webhook was returned with, for if_match."""
        return self._etags.get(id(resource))

    # Links.

    def create_link(self, body: m.CreateLink, *, idempotency_key: str | None = None) -> m.Link:
        return self._call(m.Link, "POST", "/links", body=body, key=idempotency_key)

    def get_link(self, link: LinkRef) -> m.Link:
        return self._call(m.Link, "GET", *self._link(link, ""))

    def update_link(
        self,
        link: LinkRef,
        body: m.PatchLink,
        *,
        if_match: str | None = None,
        idempotency_key: str | None = None,
    ) -> m.Link:
        path, query = self._link(link, "")
        return self._call(
            m.Link, "PATCH", path, query, body=body, key=idempotency_key, if_match=if_match
        )

    def delete_link(
        self, link: LinkRef, *, if_match: str | None = None, idempotency_key: str | None = None
    ) -> None:
        path, query = self._link(link, "")
        self._empty("DELETE", path, query, key=idempotency_key, if_match=if_match)

    def list_links(
        self,
        *,
        limit: int | None = None,
        cursor: str | None = None,
        tag: str | None = None,
        folder: str | None = None,
        q: str | None = None,
    ) -> m.LinkList:
        """A page of links; q matches the code or destination URL."""
        query = {"limit": limit, "cursor": cursor, "tag": tag, "folder": folder, "q": q}
        return self._call(m.LinkList, "GET", "/links", query)

    def iter_links(
        self,
        *,
        limit: int | None = None,
        cursor: str | None = None,
        tag: str | None = None,
        folder: str | None = None,
        q: str | None = None,
    ) -> Iterator[m.Link]:
        return self._pages(
            lambda c: self.list_links(limit=limit, cursor=c, tag=tag, folder=folder, q=q),
            lambda r: r.links,
            cursor,
        )

    def list_tags(self) -> list[m.LabelCount]:
        return self._call(m.TagList, "GET", "/tags").tags

    def list_folders(self) -> list[m.LabelCount]:
        return self._call(m.FolderList, "GET", "/folders").folders

    def link_stats(
        self, link: LinkRef, *, from_: str | None = None, to: str | None = None
    ) -> m.Stats:
        path, query = self._link(link, "/stats")
        return self._call(m.Stats, "GET", path, {**query, "from": from_, "to": to})

    def link_conversions(
        self,
        link: LinkRef,
        *,
        from_: str | None = None,
        to: str | None = None,
        event: str | None = None,
    ) -> m.ConversionStats:
        path, query = self._link(link, "/conversions")
        return self._call(
            m.ConversionStats, "GET", path, {**query, "from": from_, "to": to, "event": event}
        )

    def link_qr(
        self,
        link: LinkRef,
        *,
        format: Literal["svg", "png"] | None = None,
        ec: Literal["L", "M", "Q", "H"] | None = None,
        border: int | None = None,
        scale: int | None = None,
        dark: str | None = None,
        light: str | None = None,
    ) -> bytes:
        """The link's QR code as SVG or PNG bytes."""
        path, query = self._link(link, "/qr")
        query.update({
            "format": format,
            "ec": ec,
            "border": border,
            "scale": scale,
            "dark": dark,
            "light": light,
        })
        res = self._send("GET", path, query)
        try:
            return res.read()
        finally:
            res.close()

    def list_link_versions(
        self, link: LinkRef, *, limit: int | None = None, cursor: str | None = None
    ) -> m.VersionList:
        path, query = self._link(link, "/versions")
        return self._call(m.VersionList, "GET", path, {**query, "limit": limit, "cursor": cursor})

    def iter_link_versions(
        self, link: LinkRef, *, limit: int | None = None, cursor: str | None = None
    ) -> Iterator[m.Version]:
        return self._pages(
            lambda c: self.list_link_versions(link, limit=limit, cursor=c),
            lambda r: r.versions,
            cursor,
        )

    def rollback_link(
        self, link: LinkRef, body: m.Rollback, *, idempotency_key: str | None = None
    ) -> m.Link:
        path, query = self._link(link, "/rollback")
        return self._call(m.Link, "POST", path, query, body=body, key=idempotency_key)

    def list_link_schedules(
        self, link: LinkRef, *, limit: int | None = None, cursor: str | None = None
    ) -> m.ScheduleList:
        path, query = self._link(link, "/schedules")
        return self._call(m.ScheduleList, "GET", path, {**query, "limit": limit, "cursor": cursor})

    def iter_link_schedules(
        self, link: LinkRef, *, limit: int | None = None, cursor: str | None = None
    ) -> Iterator[m.Schedule]:
        return self._pages(
            lambda c: self.list_link_schedules(link, limit=limit, cursor=c),
            lambda r: r.schedules,
            cursor,
        )

    def create_link_schedule(
        self, link: LinkRef, body: m.CreateSchedule, *, idempotency_key: str | None = None
    ) -> m.Schedule:
        path, query = self._link(link, "/schedules")
        return self._call(m.Schedule, "POST", path, query, body=body, key=idempotency_key)

    def cancel_link_schedule(
        self, link: LinkRef, id: int, *, idempotency_key: str | None = None
    ) -> m.Schedule:
        path, query = self._link(link, f"/schedules/{id}")
        return self._call(m.Schedule, "DELETE", path, query, key=idempotency_key)

    # Statistics and conversions.

    def analytics(
        self,
        *,
        from_: str | None = None,
        to: str | None = None,
        granularity: m.AnalyticsGranularity | None = None,
        group_by: Sequence[m.AnalyticsGroupByItem] | None = None,
        link: Sequence[str] | None = None,
        country: Sequence[str] | None = None,
        device: Sequence[m.Device] | None = None,
        referrer: Sequence[str] | None = None,
        limit: int | None = None,
        compare: Literal["previous", "year"] | None = None,
        include_bots: bool | None = None,
    ) -> m.Analytics:
        """Clicks over time and by group; each link is a code (default domain) or hostname/code."""
        query: _Query = {
            "from": from_,
            "to": to,
            "granularity": granularity,
            "group_by": group_by,
            "link": link,
            "country": country,
            "device": device,
            "referrer": referrer,
            "limit": limit,
            "compare": compare,
            "include_bots": include_bots,
        }
        return self._call(m.Analytics, "GET", "/analytics", query)

    def usage(self) -> m.Usage:
        return self._call(m.Usage, "GET", "/usage")

    def post_conversion(
        self, body: m.PostConversion, *, idempotency_key: str | None = None
    ) -> m.Conversion:
        """Records a conversion; the same click and event again answers the first one."""
        return self._call(m.Conversion, "POST", "/conversions", body=body, key=idempotency_key)

    # Domains.

    def create_domain(
        self, body: m.CreateDomain, *, idempotency_key: str | None = None
    ) -> m.Domain:
        return self._call(m.Domain, "POST", "/domains", body=body, key=idempotency_key)

    def list_domains(self) -> list[m.Domain]:
        return self._call(m.DomainList, "GET", "/domains").domains

    def get_domain(self, hostname: str) -> m.Domain:
        return self._call(m.Domain, "GET", f"/domains/{_q(hostname)}")

    def update_domain(
        self,
        hostname: str,
        body: m.PatchDomain,
        *,
        if_match: str | None = None,
        idempotency_key: str | None = None,
    ) -> m.Domain:
        return self._call(
            m.Domain,
            "PATCH",
            f"/domains/{_q(hostname)}",
            body=body,
            key=idempotency_key,
            if_match=if_match,
        )

    def delete_domain(
        self, hostname: str, *, if_match: str | None = None, idempotency_key: str | None = None
    ) -> None:
        self._empty("DELETE", f"/domains/{_q(hostname)}", key=idempotency_key, if_match=if_match)

    def verify_domain(self, hostname: str, *, idempotency_key: str | None = None) -> m.Domain:
        return self._call(m.Domain, "POST", f"/domains/{_q(hostname)}/verify", key=idempotency_key)

    # Templates.

    def create_template(
        self, body: m.CreateTemplate, *, idempotency_key: str | None = None
    ) -> m.Template:
        return self._call(m.Template, "POST", "/templates", body=body, key=idempotency_key)

    def list_templates(self) -> list[m.Template]:
        return self._call(m.TemplateList, "GET", "/templates").templates

    def get_template(self, name: str) -> m.Template:
        return self._call(m.Template, "GET", f"/templates/{_q(name)}")

    def update_template(
        self,
        name: str,
        body: m.PatchTemplate,
        *,
        if_match: str | None = None,
        idempotency_key: str | None = None,
    ) -> m.Template:
        return self._call(
            m.Template,
            "PATCH",
            f"/templates/{_q(name)}",
            body=body,
            key=idempotency_key,
            if_match=if_match,
        )

    def delete_template(
        self, name: str, *, if_match: str | None = None, idempotency_key: str | None = None
    ) -> None:
        self._empty("DELETE", f"/templates/{_q(name)}", key=idempotency_key, if_match=if_match)

    # Webhooks.

    def create_webhook(
        self, body: m.CreateWebhook, *, idempotency_key: str | None = None
    ) -> m.Webhook:
        return self._call(m.Webhook, "POST", "/webhooks", body=body, key=idempotency_key)

    def list_webhooks(self) -> list[m.Webhook]:
        return self._call(m.WebhookList, "GET", "/webhooks").webhooks

    def get_webhook(self, id: int) -> m.Webhook:
        return self._call(m.Webhook, "GET", f"/webhooks/{id}")

    def update_webhook(
        self,
        id: int,
        body: m.PatchWebhook,
        *,
        if_match: str | None = None,
        idempotency_key: str | None = None,
    ) -> m.Webhook:
        return self._call(
            m.Webhook,
            "PATCH",
            f"/webhooks/{id}",
            body=body,
            key=idempotency_key,
            if_match=if_match,
        )

    def delete_webhook(
        self, id: int, *, if_match: str | None = None, idempotency_key: str | None = None
    ) -> None:
        self._empty("DELETE", f"/webhooks/{id}", key=idempotency_key, if_match=if_match)

    def list_deliveries(
        self,
        id: int,
        *,
        limit: int | None = None,
        cursor: str | None = None,
        state: m.DeliveryState | None = None,
    ) -> m.DeliveryList:
        query = {"limit": limit, "cursor": cursor, "state": state}
        return self._call(m.DeliveryList, "GET", f"/webhooks/{id}/deliveries", query)

    def iter_deliveries(
        self,
        id: int,
        *,
        limit: int | None = None,
        cursor: str | None = None,
        state: m.DeliveryState | None = None,
    ) -> Iterator[m.Delivery]:
        return self._pages(
            lambda c: self.list_deliveries(id, limit=limit, cursor=c, state=state),
            lambda r: r.deliveries,
            cursor,
        )

    def get_delivery(self, id: int, delivery: int) -> m.DeliveryDetail:
        return self._call(m.DeliveryDetail, "GET", f"/webhooks/{id}/deliveries/{delivery}")

    def retry_delivery(
        self, id: int, delivery: int, *, idempotency_key: str | None = None
    ) -> m.Delivery:
        path = f"/webhooks/{id}/deliveries/{delivery}/retry"
        return self._call(m.Delivery, "POST", path, key=idempotency_key)

    # Jobs: imports, exports and bulk changes.

    def create_import(
        self, body: bytes | str | IO[bytes], format: Literal["csv", "ndjson"]
    ) -> m.Job:
        """Starts an import of CSV or NDJSON.

        The server refuses idempotency keys for imports, so none is sent and
        the upload is not retried; list jobs before starting another. A file
        opened in binary mode is streamed.
        """
        kind = "text/csv" if format == "csv" else "application/x-ndjson"
        data = body.encode() if isinstance(body, str) else body
        res = self._send("POST", "/jobs/import", raw=(data, kind))
        return self._decode(m.Job, res)

    def create_export(self, body: m.CreateExport, *, idempotency_key: str | None = None) -> m.Job:
        return self._call(m.Job, "POST", "/jobs/export", body=body, key=idempotency_key)

    def create_patch(self, body: m.CreatePatch, *, idempotency_key: str | None = None) -> m.Job:
        return self._call(m.Job, "POST", "/jobs/patch", body=body, key=idempotency_key)

    def list_jobs(self, *, limit: int | None = None, cursor: str | None = None) -> m.JobList:
        return self._call(m.JobList, "GET", "/jobs", {"limit": limit, "cursor": cursor})

    def iter_jobs(self, *, limit: int | None = None, cursor: str | None = None) -> Iterator[m.Job]:
        return self._pages(lambda c: self.list_jobs(limit=limit, cursor=c), lambda r: r.jobs, cursor)

    def get_job(self, id: int) -> m.Job:
        return self._call(m.Job, "GET", f"/jobs/{id}")

    def cancel_job(self, id: int, *, idempotency_key: str | None = None) -> m.Job:
        return self._call(m.Job, "POST", f"/jobs/{id}/cancel", key=idempotency_key)

    def job_output(self, id: int) -> Response:
        """A finished job's output, unread, so a large export can be streamed.

        Read it in pieces with read(n), and close it when done.
        """
        return self._send("GET", f"/jobs/{id}/output")

    # The machinery.

    def _link(self, link: LinkRef, rest: str) -> tuple[str, dict[str, _QueryValue]]:
        if isinstance(link, str):
            return f"/links/{_q(link)}{rest}", {}
        return f"/links/{_q(link.code)}{rest}", {"domain": link.domain}

    def _pages(
        self,
        page: Callable[[str | None], _P],
        items: Callable[[_P], list[_T]],
        cursor: str | None,
    ) -> Iterator[_T]:
        # A generator, so each page is fetched only once the last one is used up.
        while True:
            r = page(cursor)
            yield from items(r)
            cursor = r.next_cursor
            if cursor is None:
                return

    def _call(
        self,
        cls: type[_T],
        method: str,
        path: str,
        query: _Query | None = None,
        *,
        body: object = None,
        key: str | None = None,
        if_match: str | None = None,
    ) -> _T:
        res = self._send(method, path, query, body=body, key=key, if_match=if_match)
        return self._decode(cls, res)

    def _empty(
        self,
        method: str,
        path: str,
        query: _Query | None = None,
        *,
        key: str | None = None,
        if_match: str | None = None,
    ) -> None:
        res = self._send(method, path, query, key=key, if_match=if_match)
        try:
            res.read()
        finally:
            res.close()

    def _decode(self, cls: type[_T], res: Response) -> _T:
        try:
            raw = res.read()
            etag = res.headers.get("ETag")
        finally:
            res.close()
        try:
            data = json.loads(raw)
        except ValueError as e:
            raise m.DecodeError(f"$: the answer is not JSON: {e}") from None
        value = m.from_json(cls, data)
        if etag is not None:
            key = id(value)
            if key not in self._etags:
                weakref.finalize(value, self._etags.pop, key, None)
            self._etags[key] = etag
        return value

    def _send(
        self,
        method: str,
        path: str,
        query: _Query | None = None,
        *,
        body: object = None,
        raw: tuple[bytes | IO[bytes], str] | None = None,
        key: str | None = None,
        if_match: str | None = None,
    ) -> Response:
        url = self._base + path
        params: list[tuple[str, str]] = []
        for k, v in (query or {}).items():
            if v is None:
                continue
            if isinstance(v, bool):
                params.append((k, "true" if v else "false"))
            elif isinstance(v, (str, int)):
                params.append((k, str(v)))
            else:
                params.append((k, ",".join(v)))
        if params:
            url += "?" + urllib.parse.urlencode(params)
        headers = {
            "Authorization": self._auth,
            "Accept": "application/json",
            "User-Agent": USER_AGENT,
        }
        if self._workspace is not None:
            headers["Relink-Workspace"] = self._workspace
        data: bytes | IO[bytes] | None = None
        if raw is not None:
            data, headers["Content-Type"] = raw
        else:
            if body is not None:
                headers["Content-Type"] = "application/json"
                text = json.dumps(m.to_json(body), ensure_ascii=False, separators=(",", ":"))
                data = text.encode()
            if method != "GET":
                headers["Idempotency-Key"] = key if key is not None else str(uuid.uuid4())
        if if_match is not None:
            headers["If-Match"] = if_match
        # Safe to send again: a read, or a write the server answers once per key.
        retryable = method == "GET" or "Idempotency-Key" in headers

        attempt = 0
        while True:
            req = urllib.request.Request(url, data=data, headers=headers, method=method)
            try:
                res = self._transport(req, self._timeout)
            except (OSError, http.client.HTTPException):
                if not retryable or attempt >= self._max_retries:
                    raise
                self._sleep(self._backoff(attempt))
                attempt += 1
                continue
            if 200 <= res.status < 300:
                return res
            err = _error(res)
            again = res.status in (429, 503) or err.code == "idempotency_in_progress"
            wait = err.retry_after if err.retry_after is not None else self._backoff(attempt)
            if not again or not retryable or attempt >= self._max_retries or wait > self._max_delay:
                raise err
            self._sleep(wait)
            attempt += 1

    def _backoff(self, attempt: int) -> float:
        # Exponential with full jitter: 0 to 0.25 s, then 0 to 0.5 s, and so on.
        return random.uniform(0, min(self._max_delay, 0.25 * 2**attempt))


def _error(res: Response) -> RelinkError:
    retry_after = parse_retry_after(res.headers.get("Retry-After"))
    try:
        raw = res.read()
    except (OSError, http.client.HTTPException):
        raw = b""
    finally:
        res.close()
    text = raw.decode("utf-8", "replace")
    detail: object = None
    try:
        parsed: object = json.loads(text)
    except ValueError:
        parsed = None  # Not the API's JSON: a proxy or load balancer answered.
    if isinstance(parsed, dict):
        detail = parsed.get("error")
    if isinstance(detail, dict) and isinstance(detail.get("code"), str):
        message = detail.get("message")
        request_id = detail.get("request_id")
        return RelinkError(
            res.status,
            detail["code"],
            "" if message is None else str(message),
            "" if request_id is None else str(request_id),
            retry_after,
        )
    status = res.status
    code = _STATUS_CODES.get(status, "internal" if status >= 500 else "invalid_argument")
    return RelinkError(status, code, text[:200] or f"HTTP {status}", "", retry_after)
