# Benchmarks

Two questions: how much does the WAF slow requests down, and how much does it catch? Both
were measured on the development machine, which is a shared 4-core cloud container that also
ran the backend, Redis, PostgreSQL, the admin panel and the load generator. Absolute numbers
on a dedicated server will be better; the comparisons between rows are what matter.

## Detection: GoTestWAF

[GoTestWAF](https://github.com/wallarm/gotestwaf) is an independent attack suite (SQL
injection, XSS, path traversal, RCE, SSTI, NoSQL/LDAP/mail injection, XXE, SSI, and more), sent
through many placements (query, path, form, multipart, JSON, XML, SOAP, headers) and encodings
(plain, URL, base64). It also sends 141 harmless texts that a WAF must not block.

Setup: gateway in `BLOCK` mode at paranoia level 1, the default threshold of 5, rate limiting
and automatic bans off (otherwise the tool's single IP gets banned and everything counts as
blocked), pointed at the catch-all route so every request is inspected and then answered 404.

```bash
gotestwaf --url http://127.0.0.1:28490/ --skipWAFIdentification --skipWAFBlockCheck \
  --blockStatusCodes 403,400 --passStatusCodes 200,404 --noEmailReport --reportFormat html
```

| Run | Attacks blocked | Harmless texts passed |
|---|---|---|
| First run (rules from Phases 1–5) | 309 / 675 (45.8%) | 141 / 141 (100%) |
| After closing the gaps | **655 / 675 (97.0%)** | **141 / 141 (100%)** |

What the first run exposed, and what changed:

- **Base64 payloads** (235 of the 366 misses). Values that are base64 of readable text are now
  decoded and inspected as an extra argument; tokens and binary data are skipped.
- **Custom headers.** Injection rules only looked at arguments, cookies, the path and a few
  standard headers. Non-standard headers (`X-Anything`) now get the argument rules.
- **A real bug:** the comment-stripping transform treated `<!--` without `-->` as a comment to
  the end of the value, so `<!--><svg onload=…>` erased its own payload. `<!-->` is a complete
  comment in HTML; unclosed comments are now left alone. MySQL executable comments
  (`/*!50000UNION*/`) also kept their content hidden; they no longer do.
- **Payloads split by `&`** (HTML entities in a form body or query). The whole decoded query
  string and form body are now inspected by the XSS rules as well.
- **Missing signatures:** indirect JavaScript calls (`(alert)(1)`, `alert.call(…)`,
  `alert?.()`), event handlers without a tag before them, server-side includes, mail command
  injection, NoSQL operators inside values, LDAP extensible-match filters, overlong UTF-8
  traversal, UNC admin shares, UTF-7 XML, remote schema includes, Unicode CRLF, PHP `${@…}`,
  Windows `set /a`, invisible characters (BOM, zero-width) inside keywords.

**Read the second number with care.** The rules were changed while looking at what this
benchmark missed, so 97% says how well the WAF does against *this* test set, after tuning.
Unseen attacks will do worse. Every new rule was checked against the benign corpus
(`waf-core/src/test/resources/corpus`), extended with 31 harmless inputs aimed at the new
mechanisms before they ran; one was flagged and that rule was narrowed. The 141 harmless
GoTestWAF texts are a small sample, and your traffic will have its own false positives: start
in `DETECT` mode.

The 20 attacks still missed include VBScript built from string concatenation, a JavaScript URL
split by an entity that only a browser's attribute parser rebuilds, and two remote
`schemaLocation` documents (scored as a warning at paranoia 2 on purpose: SOAP and other XML
clients send these legitimately).

## Speed: `tools/loadtest`

A small Go load generator (`go run ./tools/loadtest -h`). It sends a different
`X-Forwarded-For` per request (`-spread`), so per-IP rate limits do not interfere, and a named
`Host` header (`-host`) as nginx would.

```bash
go run ./tools/loadtest -url 'http://127.0.0.1:28490/api/v1/supplements?name=zinc' \
  -host api.example.com -spread -c 1 -d 10s
go run ./tools/loadtest -mix tools/loadtest/mix-benign.txt -host api.example.com -spread -c 32 -d 20s
```

Latency with one client (what a user notices):

| Path | Mean | p99 |
|---|---|---|
| Backend directly | 0.27 ms | 0.61 ms |
| Gateway, WAF `OFF` (plain proxy) | 0.89 ms | 1.71 ms |
| Gateway, WAF `BLOCK`, all features | **2.2 ms** | **3.7 ms** |

So the WAF adds about 1.3 ms per request on top of proxying: inspection, two Redis round trips
(bans and the rate-limit script), and buffering the request and response bodies so they can be
checked.

Throughput with 32 clients on the shared 4-core machine: about 2,500 requests/s for a mix of
searches, JSON reviews and logins (p99 29 ms, CPU-bound; gateway CPU about 1 ms per request).

### What was fixed along the way

The first load test (one search URL, 32 clients, warm JVM) gave about 1,900 requests/s and
1.06 ms of gateway CPU per request. A profile showed the rule engine spending most of its time
*around* the regexes: transformed values were cached under `List<Transform>` keys, so every
rule × value pair hashed and compared lists. Transform chains are now numbered once at startup
and the cache is a plain array. The same test then gave about 3,300 requests/s and 0.70 ms of
CPU per request. (The plain proxy on that test: about 5,500–6,700 requests/s, 0.3 ms.)

### Sizing

- Inspection cost grows with body size: the default `max-body-bytes` of 1 MiB can take
  hundreds of milliseconds of CPU for a large text body. Lower it on routes that do not need
  big bodies.
- Response scanning (`waf.response.data-leak-action`) buffers text responses up to
  `inspect-max-bytes` (256 KiB). Set it to `OFF` if responses are large and trusted.
- Several gateway instances can share one Redis and one admin panel; put them behind nginx with
  `upstream` and they share bans, rate limits and configuration.
