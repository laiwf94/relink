# The client contract

`cases.json` is one set of cases that every relink client runs against a
live server: the TypeScript, Python and Go SDKs and the `relink-cli`
command line. A behaviour the clients must share (a stale `If-Match` is a
412, a repeated idempotency key gives back the first link, an import lists
its bad rows) is written down once here. If one client drifts, its runner
fails in CI.

| Client     | Runner                                        | In CI                      |
| ---------- | --------------------------------------------- | -------------------------- |
| TypeScript | `typescript.mjs`, on the built bundle         | `sdk-contract`, Node 20.3  |
| Python     | `python_runner.py`, checked by mypy --strict  | `sdk-contract`, Python 3.10 |
| Go         | `go/` (its own module, on `../../go`)         | `sdk-contract`, Go 1.24    |
| CLI        | `crates/relink-server/tests/contract.rs`      | `test`, under `cargo test` |

## Running it

Start a server, make a key, build the TypeScript SDK, then run all three
SDKs:

```console
$ relink create-key contract sdk-contract
id=1 owner=contract workspace=1 ... key=rlk_...
$ (cd sdk/typescript && npm run build)
$ RELINK_CONTRACT_URL=http://127.0.0.1:8080 RELINK_CONTRACT_KEY=rlk_... sdk/contract/run.sh
```

Each runner prints TAP and exits 1 if a case fails. The command line's
runner is a test with its own server: `cargo test -p relink-server --test
contract`, with `RELINK_TEST_DATABASE_URL` set.

Each run picks a token (`ts`, `py`, `go` or `cl` and 8 hex digits) and uses
it in every code, tag, folder and hostname it creates. So runs can share a
server, a workspace and a key, and a case never sees another run's links.

## The format

```json
{
  "matcher_checks": [{ "expected": { "a": 1 }, "actual": { "a": 1, "b": 2 }, "match": true }],
  "cases": [
    {
      "name": "a change and a deletion hold to If-Match",
      "steps": [
        { "op": "get_link", "args": { "code": "ct-${run}-etag" }, "save": "v1" },
        {
          "op": "update_link",
          "args": { "code": "ct-${run}-etag", "body": { "enabled": false }, "if_match": "${etag:v1}" },
          "expect": { "result": { "enabled": false, "version": 2 } }
        },
        {
          "op": "update_link",
          "args": { "code": "ct-${run}-etag", "body": { "enabled": true }, "if_match": "${etag:v1}" },
          "expect": { "error": { "code": "precondition_failed", "status": 412 } }
        }
      ]
    }
  ]
}
```

A case's steps run in order and stop at the first that fails.

**Operations.** Each runner maps these onto its client. Results are
compared as the API's JSON: each SDK turns its typed result back into JSON.

| op              | args                                                    | result                                       |
| --------------- | ------------------------------------------------------- | -------------------------------------------- |
| `create_link`   | `body` (a `CreateLink`), `idempotency_key`              | the link                                     |
| `get_link`      | `code`                                                  | the link                                     |
| `update_link`   | `code`, `body` (a `PatchLink`), `if_match`              | the link                                     |
| `delete_link`   | `code`, `if_match`                                      | null                                         |
| `list_links`    | `tag`, `folder`, `q`, `limit` (page size)               | every link on every page, as one list        |
| `link_stats`    | `code`, `from`, `to`                                    | the stats                                    |
| `import`        | `format` (`csv` or `ndjson`), `content`                 | the job once finished, with its failed rows  |
| `create_domain` | `hostname`                                              | the domain                                   |
| `get_domain`    | `hostname`                                              | the domain                                   |
| `list_domains`  |                                                         | the list of domains                          |
| `delete_domain` | `hostname`, `if_match`                                  | null                                         |

A link body may only use what the command line has flags for: `url`,
`alias`, `tags`, `folder`, `max_clicks` and, in a change, `enabled` (and
`folder: null` or `tags: []` to clear). The command line's runner refuses
any other field, so every case stays one that every client can run.

**Expectations.** No `expect` means the step must succeed. `"error":
{"code", "status"}` means it must fail with that API error code and HTTP
status. `"result"` is matched against what it returned:

- an object matches if every key it names matches; other keys are ignored,
  and `null` matches null or a missing key;
- a list matches a list of the same length, element by element;
- `{"$includes": [...]}` matches a list with an element matching each
  item, and `{"$excludes": [...]}` one with no element matching any;
- anything else must be equal; numbers compare as numbers (`1` is `1.0`),
  never as booleans or strings.

`matcher_checks` pins these rules down: every runner checks its matcher
against them before it runs a case, and stops if it disagrees.

**Substitution.** In `args` and `expect`, every string has `${run}`
replaced by the run's token, `${NAME.field.0.url}` by a field of the
result a step saved with `"save": "NAME"`, and `${etag:NAME}` by the ETag
that result came with. The SDKs keep the ETag of what they return
(`etagOf`, `etag_of`, `ETagOf`); the command line shows it only in its
table view, so its runner reads it from `links get` or `domains get`.
