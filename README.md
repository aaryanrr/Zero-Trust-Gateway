# Zero Trust Gateway

A Web Application Firewall (WAF) and API gateway built on Spring Cloud Gateway (WebFlux).
It sits in front of your backend, checks every request, and forwards only the ones that pass.

**What it does:** request and header inspection with anomaly scoring (SQL injection, XSS, path
traversal, command injection, SSRF, SSTI, XXE, Log4Shell and more, through URL/HTML/JS/base64
decoding), rate limiting and automatic bans in Redis, IP allow and deny lists, AbuseIPDB and
other blocklists, country and ASN blocking, bot defences (honeypots, a proof-of-work browser
challenge), JWT and OpenAPI validation per route, upload checks, response hardening and
data-leak detection, and an admin panel with mandatory two-factor login, live configuration,
an event dashboard and webhook alerts.

- **Deploying it:** [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) (Docker or systemd, nginx, first login)
- **How well it works:** [docs/BENCHMARKS.md](docs/BENCHMARKS.md) (GoTestWAF: 97% of attacks blocked,
  no false positives on its benign set, after tuning; about 1.3 ms added per request)

## Running locally

Requirements: JDK 21 and Docker.

For the whole stack in containers, see [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md). For development:

```bash
cp .env.example .env                 # then change the passwords
docker compose up -d redis postgres  # only the infrastructure (loopback only)

./gradlew :test-app:bootRun          # vulnerable backend on 127.0.0.1:28480
./gradlew :gateway:bootRun           # WAF on :28490
./gradlew :admin:bootRun             # admin on 127.0.0.1:28491
```

The apps read the same variables as `.env` from the environment, with defaults that match a
local setup. If you changed the passwords, export them before `bootRun`, for example
`set -a; source .env; set +a; export WAF_UPSTREAM_URI=http://localhost:28480` (the `.env` value
is the Docker service name).

Try it:

```bash
curl -i 'http://localhost:28490/api/v1/supplements?search=whey'
curl -i -X POST http://localhost:28490/api/v1/auth/login \
     -H 'Content-Type: application/json' -d '{"username":"admin","password":"password123"}'
curl -s http://127.0.0.1:28590/actuator/health
```

Verbose routing logs (TRACE prints headers, cookies included): `SPRING_PROFILES_ACTIVE=dev`.

### Configuration

| Variable              | Default                | Meaning                                         |
|-----------------------|------------------------|-------------------------------------------------|
| `WAF_UPSTREAM_URI`    | `http://localhost:28480`| Backend that receives requests which pass       |
| `WAF_MODE`            | `DETECT`               | `OFF`, `DETECT` (log only) or `BLOCK`           |
| `WAF_PARANOIA_LEVEL`  | `1`                    | 1 (fewest false positives) to 4 (strictest)     |
| `WAF_ANOMALY_THRESHOLD` | `5`                  | Total rule score at which a request is an attack |
| `WAF_MAX_BODY_BYTES`  | `1048576`              | Largest body inspected; bigger bodies get 413   |
| `WAF_EVENTS_REDIS_ENABLED` | `true`            | Send security events to the `waf:events` Redis stream |
| `WAF_TRUSTED_PROXIES` | `127.0.0.1,::1`        | Peers allowed to set the client IP via `X-Forwarded-For` |
| `WAF_PORT`            | `28490`                 | Gateway port                                    |
| `REDIS_HOST` / `REDIS_PORT` / `REDIS_PASSWORD` | `localhost` / `28479` / dev password | Redis |
| `POSTGRES_HOST` / `POSTGRES_PORT` / `POSTGRES_DB` / `POSTGRES_USER` / `POSTGRES_PASSWORD` | `localhost` / `28432` / `waf` / `waf` / dev password | PostgreSQL (admin only) |

Per-route modes, protocol limits, exclusions and your own rule files are set in
`gateway/src/main/resources/application.yml` under `waf:` (each setting is commented there).

## Inspection

Every request through the gateway goes through these checks:

1. **Protocol checks.** Allowed methods, content types and charsets; Host allowlist; URI, header
   and range limits; request smuggling (Content-Length with Transfer-Encoding, repeated
   Content-Length); null bytes, CR/LF and raw non-ASCII in the path; bad percent-encoding.
2. **Parsing.** The query string, form, JSON (with nested names such as `items[0].name`) and
   multipart bodies, cookies and headers become named variables (`ARGS:search`,
   `HEADERS:user-agent`, `FILES`, …). A malformed JSON or multipart body is itself flagged, so
   the backend cannot parse something the WAF could not. Non-standard headers (`X-Anything`)
   are also `HEADERS_CUSTOM` and get the same rules as arguments. Values that are base64 of
   readable text (arguments, cookies, custom headers, path segments) get a decoded copy,
   `ARGS:<name>#base64`, which is inspected too.
3. **Rules.** 96 rules in `waf-core/src/main/resources/waf-rules/*.yml`. Each rule decodes the
   value first (URL, double URL, HTML entities, JavaScript escapes, Unicode and invisible
   characters, SQL and MySQL executable comments, shell quoting, path segments) so encoded
   payloads cannot slip past.

| IDs | Category |
|-----|----------|
| 100xxx | Protocol violations |
| 110xxx | Scanners and out-of-band domains |
| 120xxx | Path traversal and local file inclusion |
| 121xxx | Remote file inclusion |
| 125xxx | Dangerous file uploads |
| 130xxx | Command injection and code execution (shell, PHP, Java, Node, Python) |
| 131xxx | SSRF (cloud metadata, loopback, private networks) |
| 140xxx | SQL injection |
| 141xxx / 142xxx | NoSQL and LDAP injection |
| 150xxx | XSS |
| 160xxx / 161xxx | XXE and template injection |
| 170xxx | Java attacks (Log4Shell, deserialisation, Spring4Shell, OGNL) |
| 180xxx / 181xxx | Header injection and prototype pollution |
| 190xxx | Engine (inspection timeout, malformed body, parse limits) |

**Scoring.** Matches add up: CRITICAL 5, ERROR 4, WARNING 3, NOTICE 2. At or above
`anomaly-threshold` the request is an attack. In `BLOCK` mode it gets `403` with only a request id
in the body; in `DETECT` mode it is forwarded. Either way an event is logged.

**ReDoS protection.** Each regex gets a step budget per value. A request that exhausts it is
flagged (rule 190100) instead of tying up a CPU.

**Events.** Every request with a match produces one JSON event on the `waf.security` logger and
in the Redis stream `waf:events` (capped at 100,000 entries), which the admin panel will read.
Events hold the matched snippets but never bodies, cookies or query strings. Prometheus metrics
`waf_events_total` and `waf_rule_matches_total` are on the management port.

### Tuning false positives

Run in `DETECT` mode first and read the events. When a rule fires on legitimate traffic, switch it
off as narrowly as you can:

```yaml
waf:
  exclusions:
    - rule-ids: [150100, 150141]
      path-prefix: /api/v1/supplements/reviews   # only here and below
      targets: ["ARGS:review"]                   # only for this field
```

Other tools: `waf.routes.<route-id>.mode` (for example keep a noisy route in `DETECT`),
`waf.rules.disabled-ids`, and `waf.rules.extra-locations` for your own rule files.

The corpus in `waf-core/src/test/resources/corpus/` is the regression suite: 313 attack payloads
that must be caught and 227 legitimate requests that must pass. Add to it when you find a bypass
or a false positive.

## Access control, rate limiting and reputation

These run before payload inspection, in this order. Lists, geo rules, bans and rate limits are
explicit operator decisions, so they apply in `DETECT` mode too (only `OFF` turns them off).
Reputation listings add a CRITICAL match to the request's score instead, so like any rule they
block in `BLOCK` mode and are only reported in `DETECT` mode.

| Stage | What it does | Rule id |
|---|---|---|
| Allow list | `waf.ip-lists.allow` plus the admin panel's list. Skips everything below; the request is still inspected | |
| Deny list | `waf.ip-lists.deny` plus the admin panel's list (entries can expire) | 200100 |
| Geo | Block countries (`blocked-countries`), allow only some (`allowed-countries`), or block networks by ASN | 200130, 200131 |
| Reputation feeds | FireHOL level 1, Spamhaus DROP (IPv4 and IPv6) and Emerging Threats compromised hosts by default; Tor exits optional (`WAF_BLOCK_TOR=true`) | 200120 |
| AbuseIPDB | Daily blacklist download, plus background checks for other clients | 200120, 200121 |
| Bans | Clients banned by the rules below or by an operator get 403 | 200110 |
| Rate limits | Sliding-window counters in Redis, shared by all gateways. Over the limit: 429 with `Retry-After` | 200140 |

**Rate limits** are a list of rules; each counts requests per client (`key: IP`), per client and
path (`IP_PATH`) or per header value such as an API key (`HEADER:X-Api-Key`, stored hashed):

```yaml
waf:
  rate-limit:
    rules:
      - id: login
        path-prefix: /api/v1/auth/login
        methods: [POST]
        limit: 10
        window-seconds: 60
        action: BAN        # REJECT (default) answers 429; BAN also bans the client
        ban-seconds: 900
```

IPv6 clients are counted per /64 (`ipv6-prefix`), since one client usually controls a whole /64.

**Automatic bans.** Every blocked request is a strike. `strike-threshold` strikes within
`strike-window-seconds` ban the client for `ban-seconds`; each further ban within a week doubles
the duration, up to `max-ban-seconds`. Bans are Redis keys (`waf:ban:<client>`), so every gateway
enforces them and the admin panel can lift them.

**AbuseIPDB (free plan).** Set `ABUSEIPDB_API_KEY` (free account at abuseipdb.com). The gateway
then:

- downloads the blacklist (confidence 90+, 10,000 entries) every 6 hours, which uses 4 of the 5
  calls a day the free plan allows;
- checks other clients with the check API in the background (the first request is not delayed;
  later ones use the cached score for 24 hours), within a shared budget of 900 of the 1,000 daily
  checks. A score of 75 or more (`min-score`) flags the client.

**Feeds.** Each feed is downloaded on its own schedule. With several gateways, one downloads and
the others load the copy from Redis, so rate-limited sources are only called once. Every list is
also saved under `WAF_FEED_CACHE_DIR`, so a restart without network still has data. Private and
reserved ranges, and blocks wider than /8 (IPv6 /16), are dropped from every feed, so a broken or
poisoned feed cannot block your own network or the whole internet. Add your own feeds under
`waf.reputation.feeds` (plain text, one address or CIDR per line, or Spamhaus-style JSON lines).

**Geo.** Download a free country and ASN database as `.mmdb` files, either MaxMind GeoLite2 (free
account) or DB-IP Lite (no account, CC BY 4.0), and set `WAF_GEO_COUNTRY_DB` and
`WAF_GEO_ASN_DB`. Lookups are local. Events include the client's country and ASN.

**If Redis is down,** rate limits, bans and AbuseIPDB checks are skipped for a few seconds at a
time (no added latency) and requests go through (`rate-limit.fail-open: true`; set it to `false`
to answer 503 instead). Payload inspection, lists, geo and feeds keep working.

## Bots, authentication, positive security and responses

All of these are set under `waf:` in `gateway/src/main/resources/application.yml`; the bot and
response settings can also be changed live from the panel (Policy → Bots / Response).

**Honeypots** (`waf.bot.honeypot-paths`): paths no real visitor requests, such as `/.env` or
`/wp-login.php`. A client that asks for one is banned at once (at least one hour), on every route.
Requests for paths that no route serves still pass through the WAF, so scanners trip honeypots,
bans and rate limits before they get a 404.

**Empty User-Agent** (`waf.bot.block-empty-user-agent`, on by default): browsers and real API
clients always send one.

**Browser challenge** (`waf.bot.challenge-path-prefixes`, e.g. `/api/v1/login`): a browser
without a pass gets a small page that works out a SHA-256 proof of work (difficulty 16 takes well
under a second) and posts it to `/__waf/challenge`. The answer earns an HttpOnly cookie that is
valid for one hour, and only from the same client address (or IPv6 /64). Scripts that do not run
JavaScript, and API calls without the cookie, get 403. The page uses a strict CSP with a nonce and
no external resources. Passes are signed with `waf.bot.challenge-secret`, or with a key generated
once and shared by all gateways through Redis.

**JWT** (`waf.jwt.<route-id>`): requires a valid bearer token on a route. Give either `jwks-uri`
(RS/PS/ES/EdDSA keys, fetched and cached) or `secret` (HS256/384/512, 32+ characters), and
optionally `issuer`, `audience`, `exclude-paths` and `clock-skew`. `exp` and `sub` are required;
`alg: none` and algorithm switching are refused. The backend receives the verified subject in
`X-Auth-Subject` (and scopes in `X-Auth-Scopes`); clients can never set these headers themselves.
Failures get 401 with `WWW-Authenticate: Bearer`.

**OpenAPI positive security** (`waf.openapi.<route-id>.spec`): give an OpenAPI 3 document (file
path or `classpath:`) and anything it does not describe adds a critical match: unknown paths and
methods, missing or invalid parameters (type, enum, length, pattern, range, format), request
bodies with the wrong content type, and JSON bodies that break the schema (`required`,
`additionalProperties: false`, types, enums, `allOf`/`anyOf`/`oneOf`). It goes through the
normal decision, so DETECT mode logs and BLOCK mode refuses.

**Uploads**: a file whose content does not match its extension (a PE executable named
`photo.jpg`, a script named `.pdf`) is flagged, and executables are flagged whatever their name.

**Response protection** (`waf.response`):
- Adds `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`,
  `Cross-Origin-Opener-Policy` and (on HTTPS) `Strict-Transport-Security` when the backend did not.
- Removes `Server`, `X-Powered-By` and similar headers that reveal the backend's software.
- Scans text responses up to `inspect-max-bytes` for payment card numbers (Luhn-checked), stack
  traces and SQL error messages. `data-leak-action`: `LOG` records an event, `MASK` also replaces
  card numbers with `**** **** **** 1234`, `BLOCK` replaces the response with a 502. Compressed,
  streamed and larger responses pass through unscanned.

### Alerts

The admin panel can post a summary of blocks and bans to Slack, Discord, Microsoft Teams or any
JSON webhook, at most once per interval, so an attack of thousands of requests is one message:

```bash
ADMIN_ALERT_WEBHOOK_URL=https://hooks.slack.com/services/...
ADMIN_ALERT_FORMAT=SLACK          # SLACK | DISCORD | TEAMS | JSON
ADMIN_ALERT_INTERVAL=5m
ADMIN_PUBLIC_URL=https://waf-admin.example.com   # linked from the message
```

## Admin panel (control plane)

The admin service (`admin`, port 28491 on `127.0.0.1`) stores configuration and events in
PostgreSQL and pushes the live config to every gateway through Redis. Put your nginx in front of
it to reach it from the internet (see `deploy/nginx` once Phase 6 lands).

**First sign-in.** On first start, if there are no users, an `admin` account is created with
`ADMIN_INITIAL_PASSWORD` (or a random password printed once in the log). At first sign-in you
must enrol an authenticator app (TOTP) and choose a new password. Two-factor is mandatory for
every account.

**Roles.** `VIEWER` reads everything except users and the audit log. `OPERATOR` can also change
the config, IP lists and bans. `ADMIN` can also manage users and read the audit log.

**Security of the panel itself**
- Passwords: Argon2id, at least 12 characters. 5 failures lock an account for 15 minutes; each
  client IP gets at most 30 sign-in attempts per 15 minutes.
- TOTP secrets are encrypted (AES-256-GCM) with `ADMIN_SECRET_KEY`. If unset, a key is
  generated into `./data/admin-secret.key`: **back it up**, or everyone has to enrol again.
  Each code works once.
- Sessions live in Redis (cookie `__Host-waf_admin`: HttpOnly, Secure, SameSite=Strict), expire
  after 30 minutes idle or 12 hours, and are revoked when a password, role or account changes.
- Every write must come from the panel's own origin, be JSON and carry the `X-CSRF-Token` header.
- Strict CSP and other security headers on every page; API responses are never cached.
- Every change is recorded in the audit log with user, client IP and details.

**Live config.** Every save creates a new numbered version (kept forever, with author and
comment); you can roll back to any of them. Saving on top of an outdated version is refused, so
two operators cannot overwrite each other. Gateways pick up a new version within a second (pub/sub)
or 30 s at most (polling), and keep their last good config if Redis is unreachable.

**Events.** Gateways write events to the Redis stream `waf:events`; the admin copies them into
PostgreSQL (a consumer group, so nothing is lost across restarts) and keeps them
`ADMIN_EVENTS_RETENTION_DAYS` days (30).

### The panel

A React + Vite single-page app in `admin-ui/`, packed into the admin jar by the Gradle build
(needs Node.js 20+ and npm; `-PskipUi` builds without it). Pages:

- **Dashboard**: events by action over time, last-hour activity, top IPs, rules, categories,
  paths and countries (click to drill into events), protection and gateway status.
- **Events**: search by IP, action, category, rule, path, request id and time; each event shows
  which rules matched where. One click bans the IP, adds it to the deny list, or turns a false
  positive into a rule exclusion.
- **Policy**: mode, paranoia, threshold, body limit, rate limits, auto-ban, geo and ASN blocking,
  reputation feeds, honeypots and browser challenge, response protection, per-route overrides,
  exclusions and custom rules. Publishing creates a new version.
- **Rules**: every rule with its pattern; switch rules off; validate custom rules.
- **IP access & bans**: allow and deny lists (with expiry) and active bans.
- **Request tester**: run any request through the live rules without touching the backend.
- **Gateways**, **Config history** (diff and roll back), **Users**, **Audit log**, **Account**.

Light and dark themes follow the system setting. To work on the UI with live reload:

```bash
cd admin-ui && npm install && npm run dev   # http://localhost:5173, API proxied to :28491
```

### API

All under `/api`, JSON. Writes need the CSRF token returned by sign-in.

| Endpoint | Role | |
|---|---|---|
| `POST /auth/login`, `/auth/totp`, `GET+POST /auth/totp/setup`, `POST /auth/password`, `/auth/logout`, `GET /auth/me` | - | Sign-in flow |
| `GET /config`, `/config/history`, `/config/versions/{v}` | VIEWER | Live config and its versions |
| `PUT /config` `{config, baseVersion, comment}` | OPERATOR | Validate and publish |
| `POST /config/rollback/{v}` | OPERATOR | Publish an old version again |
| `POST/DELETE /ip-lists/{allow\|deny}` | OPERATOR | Quick IP list edits |
| `GET/POST/DELETE /bans` | VIEWER / OPERATOR | Active bans |
| `GET /events`, `/events/{id}`, `/stats?hours=`, `/stats/last-hour` | VIEWER | Event search and dashboard data |
| `GET /rules`, `POST /rules/validate`, `POST /tester` | VIEWER | Rule catalogue, custom-rule check, request tester |
| `GET /gateways` | VIEWER | Running gateways and the config version each applied |
| `GET/POST/PUT/DELETE /users…`, `GET /audit` | ADMIN | Users and audit log |

## Testing

```bash
./gradlew build
```

Beyond the unit and integration tests:

- `waf-core/src/test/resources/corpus`: attack and benign requests every rule change is checked
  against (see its README for how they were written).
- `tools/loadtest`: a small Go load generator; `docs/BENCHMARKS.md` has the method and results.
- [GoTestWAF](https://github.com/wallarm/gotestwaf) for independent detection numbers, command
  in `docs/BENCHMARKS.md`.

Tests that need PostgreSQL or Redis use a local server if there is one (Redis on `localhost:28479` or `6379`, PostgreSQL on `28432` or `5432`),
otherwise Testcontainers, and skip automatically when neither is available. Redis tests use
database 15 (gateway) and 14 (admin) and clear them; admin tests use the PostgreSQL database
`waf_test` and drop its contents.

## Roadmap

| Phase | Scope |
|-------|-------|
| **0. Foundation** ✅ | Multi-module layout, test-app source, Docker Compose, config model, client-IP and request-id filter |
| **1. Core WAF** ✅ | Normalization, rule engine with anomaly scoring, SQLi/XSS/traversal/RCE/SSRF/… rules, protocol and header checks, detect/block modes, events |
| **2. Rate limiting and IP** ✅ | Redis rate limiter, IP lists, AbuseIPDB (free tier) and other feeds, automatic bans, geo/ASN blocking |
| **3. Admin backend** ✅ | Login with mandatory TOTP, RBAC, REST API, audit log, hot-reload config push |
| **4. Admin UI** ✅ | React + Vite: dashboard, events, rules, IP lists, policies, routes, request tester |
| **5. Advanced** ✅ | Bot challenges and honeypots, JWT/OpenAPI validation, response protection, alerting |
| **6. Hardening** ✅ | GoTestWAF benchmark and the rule fixes it led to, load tests and an engine speed-up, Docker images, nginx and systemd configs, deployment docs |

## License

[MIT](LICENSE)
