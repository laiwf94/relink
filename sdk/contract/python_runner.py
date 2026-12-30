"""The contract cases (cases.json) through the Python SDK.

RELINK_CONTRACT_URL and RELINK_CONTRACT_KEY name the server and an API key.
Prints TAP and exits 1 if any case fails. Checked with mypy --strict.
"""

from __future__ import annotations

import json
import os
import pathlib
import re
import secrets
import sys
import time
import traceback
from collections.abc import Callable
from typing import Literal, cast

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "python"))

from relink import RelinkClient, RelinkError  # noqa: E402
from relink import models as m  # noqa: E402

Json = object


# ----- the shared rules: matching and substitution (README.md) -----


def _number(v: Json) -> bool:
    # bool is an int in Python; JSON keeps them apart.
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def mismatch(expected: Json, actual: Json, path: str = "$") -> str | None:
    """Why actual does not match expected, or None if it does."""
    if isinstance(expected, dict) and "$includes" in expected:
        if not isinstance(actual, list):
            return f"{path}: expected a list"
        for i, want in enumerate(cast(list[Json], expected["$includes"])):
            if not any(mismatch(want, a) is None for a in actual):
                return f"{path}: no element matches $includes[{i}]"
        return None
    if isinstance(expected, dict) and "$excludes" in expected:
        if not isinstance(actual, list):
            return f"{path}: expected a list"
        for i, bad in enumerate(cast(list[Json], expected["$excludes"])):
            if any(mismatch(bad, a) is None for a in actual):
                return f"{path}: an element matches $excludes[{i}]"
        return None
    if isinstance(expected, dict):
        if not isinstance(actual, dict):
            return f"{path}: expected an object, got {json.dumps(actual)}"
        for k, want in expected.items():
            p = f"{path}.{k}"
            if want is None:
                if actual.get(k) is not None:
                    return f"{p}: expected null, got {json.dumps(actual[k])}"
                continue
            if k not in actual:
                return f"{p}: missing"
            why = mismatch(want, actual[k], p)
            if why is not None:
                return why
        return None
    if isinstance(expected, list):
        if not isinstance(actual, list):
            return f"{path}: expected a list, got {json.dumps(actual)}"
        if len(actual) != len(expected):
            return f"{path}: expected {len(expected)} elements, got {len(actual)}"
        for i, (want, got) in enumerate(zip(expected, actual)):
            why = mismatch(want, got, f"{path}[{i}]")
            if why is not None:
                return why
        return None
    if _number(expected) or _number(actual):
        same = _number(expected) and _number(actual) and expected == actual
    else:
        same = type(expected) is type(actual) and expected == actual
    return None if same else f"{path}: expected {json.dumps(expected)}, got {json.dumps(actual)}"


class Vars:
    def __init__(self, run: str) -> None:
        self.run = run
        self.saved: dict[str, Json] = {}
        self.etags: dict[str, str] = {}


def _lookup(value: Json, path: list[str]) -> Json:
    v = value
    for part in path:
        if isinstance(v, dict) and part in v:
            v = v[part]
        elif isinstance(v, list) and part.isdigit() and int(part) < len(v):
            v = v[int(part)]
        else:
            return None
    return v


def substitute(value: Json, vars: Vars) -> Json:
    """${run}, ${etag:NAME} and ${NAME.field...} in every string."""
    if isinstance(value, str):

        def one(mt: re.Match[str]) -> str:
            ref = mt.group(1)
            if ref == "run":
                return vars.run
            if ref.startswith("etag:"):
                if ref[5:] not in vars.etags:
                    raise LookupError(f"no ETag saved as {ref[5:]}")
                return vars.etags[ref[5:]]
            name, *path = ref.split(".")
            v = _lookup(vars.saved[name], path) if name in vars.saved else None
            if not isinstance(v, (str, int)) or isinstance(v, bool):
                raise LookupError(f"nothing to substitute for ${{{ref}}}")
            return str(v)

        return re.sub(r"\$\{([^}]+)\}", one, value)
    if isinstance(value, list):
        return [substitute(v, vars) for v in value]
    if isinstance(value, dict):
        return {k: substitute(v, vars) for k, v in value.items()}
    return value


# ----- the operations, through the SDK -----


def _wait_for_job(client: RelinkClient, job: m.Job) -> m.Job:
    deadline = time.monotonic() + 60
    while True:
        job = client.get_job(job.id)
        if job.state not in ("queued", "running"):
            return job
        if time.monotonic() > deadline:
            raise TimeoutError(f"job {job.id} still {job.state} after 60 s")
        time.sleep(0.2)


def _str(a: dict[str, Json], k: str) -> str:
    v = a[k]
    assert isinstance(v, str), f"{k} must be a string"
    return v


def _opt_str(a: dict[str, Json], k: str) -> str | None:
    return _str(a, k) if k in a else None


def perform(client: RelinkClient, op: str, a: dict[str, Json]) -> tuple[Json, object | None]:
    """Runs one operation; returns its result as JSON and what it returned (for its ETag)."""
    if op == "create_link":
        link = client.create_link(
            m.from_json(m.CreateLink, a["body"]), idempotency_key=_opt_str(a, "idempotency_key")
        )
        return m.to_json(link), link
    if op == "get_link":
        link = client.get_link(_str(a, "code"))
        return m.to_json(link), link
    if op == "update_link":
        link = client.update_link(
            _str(a, "code"), m.from_json(m.PatchLink, a["body"]), if_match=_opt_str(a, "if_match")
        )
        return m.to_json(link), link
    if op == "delete_link":
        client.delete_link(_str(a, "code"), if_match=_opt_str(a, "if_match"))
        return None, None
    if op == "list_links":
        limit = a.get("limit")
        assert limit is None or isinstance(limit, int)
        links = client.iter_links(
            tag=_opt_str(a, "tag"), folder=_opt_str(a, "folder"), q=_opt_str(a, "q"), limit=limit
        )
        return [m.to_json(link) for link in links], None
    if op == "link_stats":
        stats = client.link_stats(_str(a, "code"), from_=_opt_str(a, "from"), to=_opt_str(a, "to"))
        return m.to_json(stats), None
    if op == "import":
        fmt = _str(a, "format")
        assert fmt in ("csv", "ndjson")
        job = client.create_import(_str(a, "content"), cast(Literal["csv", "ndjson"], fmt))
        return m.to_json(_wait_for_job(client, job)), None
    if op == "create_domain":
        domain = client.create_domain(m.CreateDomain(hostname=_str(a, "hostname")))
        return m.to_json(domain), domain
    if op == "get_domain":
        domain = client.get_domain(_str(a, "hostname"))
        return m.to_json(domain), domain
    if op == "list_domains":
        return [m.to_json(d) for d in client.list_domains()], None
    if op == "delete_domain":
        client.delete_domain(_str(a, "hostname"), if_match=_opt_str(a, "if_match"))
        return None, None
    raise ValueError(f"unknown operation {op}")


def run_case(client: RelinkClient, case: dict[str, Json], run: str) -> str | None:
    vars = Vars(run)
    steps = cast(list[dict[str, Json]], case["steps"])
    for i, step in enumerate(steps):
        op = cast(str, step["op"])
        where = f"step {i + 1} ({op})"
        args = cast(dict[str, Json], substitute(step["args"], vars))
        expect = cast(dict[str, Json], step.get("expect", {}))
        want_error = cast("dict[str, Json] | None", expect.get("error"))
        try:
            result, resource = perform(client, op, args)
        except RelinkError as e:
            if want_error is None:
                return f"{where}: failed with {e.code} (HTTP {e.status}): {e.message}"
            if e.code != want_error["code"] or e.status != want_error["status"]:
                return (
                    f"{where}: expected {want_error['code']} (HTTP {want_error['status']}), "
                    f"got {e.code} (HTTP {e.status})"
                )
            continue
        if want_error is not None:
            return f"{where}: expected {want_error['code']}, but it succeeded"
        if "result" in expect:
            why = mismatch(substitute(expect["result"], vars), result)
            if why is not None:
                return f"{where}: {why}"
        if "save" in step:
            name = cast(str, step["save"])
            vars.saved[name] = result
            etag = None if resource is None else client.etag_of(resource)
            if etag is not None:
                vars.etags[name] = etag
    return None


def main(out: Callable[[str], None] = print) -> int:
    suite = cast(dict[str, Json], json.loads((HERE / "cases.json").read_text()))
    bad = [
        str(i + 1)
        for i, check in enumerate(cast(list[dict[str, Json]], suite["matcher_checks"]))
        if (mismatch(check["expected"], check["actual"]) is None) != check["match"]
    ]
    if bad:
        out(f"Bail out! the matcher disagrees with matcher checks {', '.join(bad)}")
        return 1
    url = os.environ.get("RELINK_CONTRACT_URL")
    key = os.environ.get("RELINK_CONTRACT_KEY")
    if not url or not key:
        out("Bail out! set RELINK_CONTRACT_URL and RELINK_CONTRACT_KEY")
        return 1
    client = RelinkClient(url, key)
    run = "py" + secrets.token_hex(4)
    cases = cast(list[dict[str, Json]], suite["cases"])
    out(f"TAP version 13\n1..{len(cases)}\n# python, run {run}")
    failed = 0
    for i, case in enumerate(cases):
        try:
            why = run_case(client, case, run)
        except Exception:
            why = traceback.format_exc().rstrip()
        if why is None:
            out(f"ok {i + 1} - {case['name']}")
        else:
            failed += 1
            detail = why.replace("\n", "\n  # ")
            out(f"not ok {i + 1} - {case['name']}\n  # {detail}")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
