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
| `WAF_TRUSTED_PROXIES` | `127.0.0.1,::1`        | Peers allowed to set the client IP via `X-Forwarded-For` |
| `WAF_PORT`            | `9090`                 | Gateway port                                    |
| `REDIS_HOST` / `REDIS_PORT` / `REDIS_PASSWORD` | `localhost` / `6379` / dev password | Redis |
| `POSTGRES_HOST` / `POSTGRES_PORT` / `POSTGRES_DB` / `POSTGRES_USER` / `POSTGRES_PASSWORD` | `localhost` / `5432` / `waf` / `waf` / dev password | PostgreSQL (admin only) |

## Testing

```bash
./gradlew build
```

Tests that need PostgreSQL use Testcontainers and skip automatically when Docker is not available.

## Roadmap

| Phase | Scope |
|-------|-------|
| **0. Foundation** ✅ | Multi-module layout, test-app source, Docker Compose, config model, client-IP and request-id filter |
| 1. Core WAF | Normalization, rule engine with anomaly scoring, SQLi/XSS/traversal/RCE/SSRF/… rules, protocol and header checks, detect/block modes, events |
| 2. Rate limiting and IP | Redis rate limiter, IP lists, AbuseIPDB (free tier) and other feeds, automatic bans, geo/ASN blocking |
| 3. Admin backend | Login with mandatory TOTP, RBAC, REST API, audit log, hot-reload config push |
| 4. Admin UI | React + Vite: dashboard, events, rules, IP lists, policies, routes, request tester |
| 5. Advanced | Bot challenges and honeypots, JWT/OpenAPI validation, response protection, alerting |
| 6. Hardening | Benchmarks (GoTestWAF, go-ftw), load tests, nginx config, deployment docs |

## License

[MIT](LICENSE)
