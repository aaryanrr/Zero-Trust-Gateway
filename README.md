# Zero Trust Gateway

A Web Application Firewall (WAF) and API gateway built on Spring Cloud Gateway (WebFlux).
It sits in front of your backend, checks every request, and forwards only the ones that pass.

> **Status:** Phase 0 (foundation) is done: module layout, trusted client-IP resolution,
> request ids and local infrastructure. Attack detection starts in Phase 1. See the [roadmap](#roadmap).

## Architecture

```
Internet ──► nginx ──► Gateway :9090 (data plane) ──► Backend :8080
                │           │  ▲
                │           ▼  │ config push (Redis pub/sub, Phase 3)
                │         Redis ◄────────┐
                │                        │
                └─(admin)─► Admin :9091 (control plane, 127.0.0.1 only)
                                         │
                                    PostgreSQL
```

| Module     | Purpose                                                                          |
|------------|----------------------------------------------------------------------------------|
| `waf-core` | Plain Java library: IP and CIDR parsing, client-IP resolution, request ids, pipeline stage order. Later the rule engine. |
| `gateway`  | Data plane. The WAF pipeline as ordered Spring Cloud Gateway filters.            |
| `admin`    | Control plane. Admin API and (Phase 4) React UI. Owns PostgreSQL.                |
| `test-app` | **Deliberately vulnerable** backend used to exercise the WAF. Never expose it.   |

### Ports

| Port   | Bound to    | What                                         |
|--------|-------------|----------------------------------------------|
| `9090` | all         | Gateway: the only port that faces clients    |
| `9190` | 127.0.0.1   | Gateway actuator (health, metrics, Prometheus) |
| `9091` | 127.0.0.1   | Admin API + UI (publish it through nginx)    |
| `9191` | 127.0.0.1   | Admin actuator                               |
| `8080` | 127.0.0.1   | Test backend                                 |

### Request pipeline

Each stage is a `GlobalFilter` whose order comes from `WafStage` in `waf-core`:

1. **Client identity**: request id and real client IP *(done)*
2. Access lists (allowlist and blocklist)
3. IP reputation (AbuseIPDB and other feeds, bans, geo/ASN)
4. Rate limiting
5. Protocol enforcement
6. Header inspection
7. Normalization
8. Payload inspection (anomaly scoring)
9. Positive security (OpenAPI, JWT, API keys)
10. Decision and event logging
11. Response protection

### Client IP and forwarding headers

Anyone can send `X-Forwarded-For`, so the gateway believes it only when the TCP peer is listed in
`waf.trusted-proxies` (your nginx). It then walks the header from the right and takes the first
hop that is not a trusted proxy. Before forwarding, it strips every client-supplied forwarding
header (`Forwarded`, `X-Forwarded-*`, `X-Real-IP`, `True-Client-IP`, `CF-Connecting-IP`, …) and
writes its own `X-Forwarded-For`, `X-Real-IP`, `X-Forwarded-Proto`, `X-Forwarded-Host` and
`X-Request-Id`.

## Running locally

Requirements: JDK 21 and Docker.

```bash
cp .env.example .env                 # then change the passwords
docker compose up -d                 # Redis + PostgreSQL (loopback only)

./gradlew :test-app:bootRun          # vulnerable backend on 127.0.0.1:8080
./gradlew :gateway:bootRun           # WAF on :9090
./gradlew :admin:bootRun             # admin on 127.0.0.1:9091
```

The apps read the same variables as `.env` from the environment. If you changed any defaults,
export them before `bootRun`, for example `set -a; source .env; set +a`.

Try it:

```bash
curl -i 'http://localhost:9090/api/v1/supplements?search=whey'
curl -i -X POST http://localhost:9090/api/v1/auth/login \
     -H 'Content-Type: application/json' -d '{"username":"admin","password":"password123"}'
curl -s http://127.0.0.1:9190/actuator/health
```

Verbose routing logs (TRACE prints headers, cookies included): `SPRING_PROFILES_ACTIVE=dev`.

### Configuration

| Variable              | Default                | Meaning                                         |
|-----------------------|------------------------|-------------------------------------------------|
| `WAF_UPSTREAM_URI`    | `http://localhost:8080`| Backend that receives requests which pass       |
| `WAF_MODE`            | `DETECT`               | `OFF`, `DETECT` (log only) or `BLOCK`           |
| `WAF_PARANOIA_LEVEL`  | `1`                    | 1 (fewest false positives) to 4 (strictest)     |
| `WAF_ANOMALY_THRESHOLD` | `5`                  | Total rule score at which a request is an attack |
| `WAF_MAX_BODY_BYTES`  | `1048576`              | Largest body inspected; bigger bodies get 413   |
| `WAF_EVENTS_REDIS_ENABLED` | `true`            | Send security events to the `waf:events` Redis stream |
| `WAF_TRUSTED_PROXIES` | `127.0.0.1,::1`        | Peers allowed to set the client IP via `X-Forwarded-For` |
| `WAF_PORT`            | `9090`                 | Gateway port                                    |
| `REDIS_HOST` / `REDIS_PORT` / `REDIS_PASSWORD` | `localhost` / `6379` / dev password | Redis |
| `POSTGRES_HOST` / `POSTGRES_PORT` / `POSTGRES_DB` / `POSTGRES_USER` / `POSTGRES_PASSWORD` | `localhost` / `5432` / `waf` / `waf` / dev password | PostgreSQL (admin only) |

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
   the backend cannot parse something the WAF could not.
3. **Rules.** 80 rules in `waf-core/src/main/resources/waf-rules/*.yml`. Each rule decodes the
   value first (URL, double URL, HTML entities, JavaScript escapes, Unicode, SQL comments,
   shell quoting, path segments) so encoded payloads cannot slip past.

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

## Testing

```bash
./gradlew build
```

Tests that need PostgreSQL use Testcontainers and skip automatically when Docker is not available.

## Roadmap

| Phase | Scope |
|-------|-------|
| **0. Foundation** ✅ | Multi-module layout, test-app source, Docker Compose, config model, client-IP and request-id filter |
| **1. Core WAF** ✅ | Normalization, rule engine with anomaly scoring, SQLi/XSS/traversal/RCE/SSRF/… rules, protocol and header checks, detect/block modes, events |
| 2. Rate limiting and IP | Redis rate limiter, IP lists, AbuseIPDB (free tier) and other feeds, automatic bans, geo/ASN blocking |
| 3. Admin backend | Login with mandatory TOTP, RBAC, REST API, audit log, hot-reload config push |
| 4. Admin UI | React + Vite: dashboard, events, rules, IP lists, policies, routes, request tester |
| 5. Advanced | Bot challenges and honeypots, JWT/OpenAPI validation, response protection, alerting |
| 6. Hardening | Benchmarks (GoTestWAF, go-ftw), load tests, nginx config, deployment docs |

## License

[MIT](LICENSE)
