# relink for Python

A client for the relink API v2 on the standard library alone (`urllib`), for Python 3.10 and later. Bodies and answers are typed dataclasses generated from the API's OpenAPI document, and the package passes mypy `--strict`.

```python
import os

from relink import RelinkClient, RelinkError
from relink.models import CreateLink, PatchLink

relink = RelinkClient("https://relink.example.com", os.environ["RELINK_KEY"])

link = relink.create_link(CreateLink(url="https://example.com/spring", tags=["spring"]))

# Change it only if nobody else has since: a 412 precondition_failed otherwise.
relink.update_link(link, PatchLink(enabled=False), if_match=relink.etag_of(link))

for l in relink.iter_links(tag="spring"):
    print(l.short_url)

try:
    relink.get_link("missing")
except RelinkError as e:
    if e.code == "not_found":
        print("no such link", e.request_id)
```

- **Retries.** A 429, a 503 and a key still in use are retried up to `max_retries` (3) times. The client waits as `Retry-After` says, or backs off with jitter when there is none; a `Retry-After` over `max_retry_delay` (30 s) is raised with `retry_after` instead. A failed connection or an attempt over `timeout` (30 s) is retried as well, but only when it is safe.
- **Idempotency.** Every write sends a fresh `Idempotency-Key` and keeps it across its retries, so a retried write is applied once. Pass `idempotency_key=` to use your own. Imports send none and are not retried.
- **PATCH.** A field left `UNSET` (the default) is left out; `None` sends null, which removes it.
- **Redirects** are not followed, so the API key is never sent anywhere else.

Test with `mypy --strict relink tests` and `python -m unittest discover -s tests`.
