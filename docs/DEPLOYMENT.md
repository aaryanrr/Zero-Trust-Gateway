# Deploying Zero Trust Gateway

The layout this guide sets up:

```
Internet ──► nginx :443 ──► gateway  127.0.0.1:28490 ──► your backend
               │
               └──────────► admin    127.0.0.1:28491   (panel + API)
                                   │
                    Redis 127.0.0.1:28479 · PostgreSQL 127.0.0.1:28432
```

Only nginx listens on a public interface. Everything else is published on `127.0.0.1`.

## 1. With Docker (recommended)

Needs Docker with the compose plugin, and nginx on the host.

```bash
git clone https://github.com/aaryanrr/Zero-Trust-Gateway.git && cd Zero-Trust-Gateway
cp .env.example .env
```

Edit `.env`. At least:

| Variable | Set it to |
|---|---|
| `REDIS_PASSWORD`, `POSTGRES_PASSWORD` | Long random values: `openssl rand -base64 32` |
| `ADMIN_INITIAL_PASSWORD` | The first `admin` password (12+ characters, not containing "admin"). Leave empty to have one generated and printed once in the logs |
| `WAF_UPSTREAM_URI` | Your backend: `http://host.docker.internal:3000` for an app on the host, or a service name on the compose network |
| `WAF_MODE` | `DETECT` to begin with (see step 4) |
| `ABUSEIPDB_API_KEY` | Optional: a free key from abuseipdb.com |
| `ADMIN_PUBLIC_URL` | `https://waf-admin.example.com` (used in alert messages) |

Leave `WAF_TRUSTED_PROXIES` / `ADMIN_TRUSTED_PROXIES` as they are unless nginx runs somewhere
else: `172.28.0.1` is the address nginx on the Docker host connects from.

```bash
docker compose up -d --build                     # gateway, admin, Redis, PostgreSQL
docker compose --profile backend up -d --build   # ...plus the vulnerable test app, for trying it out
docker compose ps                                # all should become "healthy"
docker compose logs admin | grep -i password     # only if ADMIN_INITIAL_PASSWORD was empty
```

The first build takes a few minutes (it builds the admin UI and the jars inside Docker).

## 2. Without Docker

Needs Java 21, Redis 7 and PostgreSQL 14+ (create a database and user for the panel).

```bash
./gradlew :gateway:bootJar :admin:bootJar        # needs npm for the panel UI
```

Then use the systemd units in `deploy/systemd/` (each file explains its install steps). The
variables are the same as in `.env.example`; put them in `/etc/waf/gateway.env` and
`/etc/waf/admin.env` with mode 600. Without Docker, nginx connects from `127.0.0.1`, which is
trusted by default, and `WAF_UPSTREAM_URI` is a normal `http://localhost:PORT`.

## 3. nginx

```bash
sudo cp deploy/nginx/zero-trust-gateway.conf /etc/nginx/conf.d/
sudo mkdir -p /etc/nginx/snippets && sudo cp deploy/nginx/snippets/*.conf /etc/nginx/snippets/
# replace api.example.com / waf-admin.example.com and the certificate paths, then:
sudo certbot certonly --webroot -w /var/www/letsencrypt -d api.example.com -d waf-admin.example.com
sudo nginx -t && sudo systemctl reload nginx
```

What the config does:

- Redirects HTTP to HTTPS and serves ACME challenges for Let's Encrypt.
- Sends `X-Forwarded-For: $remote_addr` (replacing whatever the client sent), `X-Forwarded-Proto`
  and `X-Request-Id`. The request id appears in nginx's log and in the WAF's events, so you can
  follow one request through both.
- Keeps connections to the gateway alive, buffers request bodies so the WAF sees them whole, and
  passes the WAF's 403/429 responses through untouched.
- Rate-limits the panel's login endpoint and has a commented-out IP allowlist for the panel.
  Use it if you can: the panel has its own login with mandatory TOTP, but fewer people able to
  reach it is better.

Firewall: allow only 22, 80 and 443 from outside (`ufw allow 22,80,443/tcp`). Docker publishes
everything else on `127.0.0.1` only.

## 4. First login and going live

1. Open `https://waf-admin.example.com`, sign in as `admin`, scan the QR code with an
   authenticator app (Google Authenticator, 1Password, Aegis, ...) and choose a new password.
2. Create accounts for other people under **Users** (roles: admin, operator, viewer). Everyone
   sets up TOTP at first login.
3. Leave the WAF in `DETECT` mode for a few days of real traffic. Look at **Events**: anything
   that is legitimate traffic is a false positive. Open the event and use **This is a false
   positive…** to stop those rules for that path and those fields only.
4. Switch to `BLOCK` under **Policy → General**. Gateways apply it within seconds; **Config
   history** can roll it back.

Check that the real client address arrives: the IPs on the **Events** page must be your
visitors', not nginx's or `172.28.0.1`. If they are all the same address, the trusted-proxy
setting does not match where nginx connects from.

## 5. Optional data sources

- **AbuseIPDB** (free tier): set `ABUSEIPDB_API_KEY`. The gateway downloads the blacklist every
  6 hours and checks unknown addresses within the daily quota.
- **Country and ASN blocking**: download GeoLite2-Country and GeoLite2-ASN (free MaxMind
  account), put the `.mmdb` files in `./geo`, and set
  `WAF_GEO_COUNTRY_DB=/app/geo/GeoLite2-Country.mmdb` and `WAF_GEO_ASN_DB=/app/geo/GeoLite2-ASN.mmdb`.
- **Alerts**: `ADMIN_ALERT_WEBHOOK_URL` with a Slack, Discord or Teams incoming webhook.
- **JWT and OpenAPI checks** per route: see "Bots, authentication, positive security and
  responses" in the README. These are set in the gateway's configuration, not the panel.

## 6. Operating it

| Task | How |
|---|---|
| Logs | `docker compose logs -f gateway admin` |
| Health | `docker compose ps`; inside the containers `/actuator/health` on 28590 / 28591 (loopback only) |
| Metrics | Prometheus format at `http://127.0.0.1:28590/actuator/prometheus` (from the host, add a port mapping or scrape from a sidecar) |
| Back up | `docker compose exec postgres pg_dump -U waf waf > waf-$(date +%F).sql` (users, config history, audit log, events). Redis holds bans and counters and rebuilds itself |
| Update | `git pull && docker compose up -d --build`. Database migrations run on start |
| Lost TOTP device | Another admin uses **Users → Reset 2FA**. If you are the only admin: `docker compose exec postgres psql -U waf -c "update admin_user set totp_secret = null, totp_last_step = 0 where username = 'admin'"` |
| Unban everyone | **IP access & bans**, or `docker compose exec redis redis-cli -a "$REDIS_PASSWORD" --scan --pattern 'waf:ban:*' \| xargs redis-cli -a "$REDIS_PASSWORD" del` |

## Troubleshooting

| Symptom | Cause |
|---|---|
| Every event shows the same IP (nginx's or `172.28.0.1`) | nginx's address is not in `WAF_TRUSTED_PROXIES` |
| A ban or rate limit hits all visitors at once | The same: every visitor appears as nginx |
| Panel login loops back to the login page | Cookies are `Secure`: open the panel over HTTPS (or set `ADMIN_COOKIE_SECURE=false` for a plain-HTTP test, never in production) |
| "Cross-origin request refused" in the panel | nginx must pass the browser's `Host` (`proxy_set_header Host $host`, as in the snippet) |
| 413 on uploads | Raise both nginx `client_max_body_size` and the WAF's `waf.max-body-bytes` / route `maxBodyBytes` |
| Gateway shows "behind" on **Gateways** | It cannot read Redis; check `REDIS_PASSWORD` and `docker compose logs gateway` |
| Feeds show errors | The server cannot reach the feed hosts (outbound HTTPS to raw.githubusercontent.com, spamhaus.org, emergingthreats.net, torproject.org) |
