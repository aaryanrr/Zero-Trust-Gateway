import { ReactNode, useState } from "react";
import { Card, ErrorBox, Field, Loading, Notice, Page } from "../components/ui";
import { SaveBar } from "../components/SaveBar";
import { useConfig } from "../components/useConfig";
import { bytes, lines } from "../format";
import type { LiveConfig, Mode, RateLimitRule } from "../types";

const TABS = ["General", "Rate limits", "Auto-ban", "Geo & reputation", "Bots", "Response", "Routes", "Exclusions", "Custom rules"] as const;
type Tab = (typeof TABS)[number];

export default function Policy() {
  const cfg = useConfig();
  const [tab, setTab] = useState<Tab>("General");
  const d = cfg.draft;

  return (
    <Page title="Policy">
      <ErrorBox error={cfg.error} />
      {cfg.message && <div className="alert ok">{cfg.message}</div>}
      <Notice>
        Settings left empty use the gateway's own configuration (<code>application.yml</code>). Changes take effect on every
        gateway within seconds of publishing, and every version is kept under Config history.
      </Notice>
      <div className="tabs" role="tablist">
        {TABS.map((t) => <button key={t} role="tab" aria-selected={tab === t} className={tab === t ? "active" : ""} onClick={() => setTab(t)}>{t}</button>)}
      </div>
      {!d ? <Loading /> : (
        <>
          {tab === "General" && <General d={d} update={cfg.update} />}
          {tab === "Rate limits" && <RateLimits d={d} update={cfg.update} />}
          {tab === "Auto-ban" && <AutoBan d={d} update={cfg.update} />}
          {tab === "Geo & reputation" && <Geo d={d} update={cfg.update} />}
          {tab === "Bots" && <Bots d={d} update={cfg.update} />}
          {tab === "Response" && <Response d={d} update={cfg.update} />}
          {tab === "Routes" && <Routes d={d} update={cfg.update} />}
          {tab === "Exclusions" && <Exclusions d={d} update={cfg.update} />}
          {tab === "Custom rules" && <CustomRules d={d} update={cfg.update} />}
        </>
      )}
      <SaveBar dirty={cfg.dirty} busy={cfg.busy} onPublish={cfg.publish} onDiscard={cfg.discard} />
    </Page>
  );
}

type Props = { d: LiveConfig; update: (fn: (c: LiveConfig) => void) => void };

function numOrNull(v: string): number | null {
  if (v.trim() === "") return null;
  const n = Number(v);
  return Number.isFinite(n) ? n : null;
}

function NumberInput({ value, onChange, min, max, placeholder }: { value?: number | null; onChange: (v: number | null) => void; min?: number; max?: number; placeholder?: string }) {
  return <input type="number" min={min} max={max} placeholder={placeholder ?? "default"} value={value ?? ""} onChange={(e) => onChange(numOrNull(e.target.value))} />;
}

function TriState({ value, onChange, label }: { value?: boolean | null; onChange: (v: boolean | null) => void; label: string }) {
  return (
    <Field label={label}>
      <select value={value === null || value === undefined ? "" : String(value)} onChange={(e) => onChange(e.target.value === "" ? null : e.target.value === "true")}>
        <option value="">default</option><option value="true">on</option><option value="false">off</option>
      </select>
    </Field>
  );
}

function ListInput({ value, onChange, placeholder, rows }: { value?: (string | number)[] | null; onChange: (v: string[] | null) => void; placeholder?: string; rows?: number }) {
  const [text, setText] = useState((value ?? []).join("\n"));
  return <textarea rows={rows ?? 4} placeholder={placeholder} value={text} onChange={(e) => { setText(e.target.value); const l = lines(e.target.value); onChange(l.length ? l : null); }} />;
}

function Section({ title, children, hint }: { title: string; children: ReactNode; hint?: ReactNode }) {
  return <Card title={title}>{hint && <p className="hint" style={{ marginTop: -4 }}>{hint}</p>}{children}</Card>;
}

function ModeSelect({ value, onChange }: { value?: Mode | null; onChange: (m: Mode | null) => void }) {
  return (
    <select value={value ?? ""} onChange={(e) => onChange((e.target.value || null) as Mode | null)}>
      <option value="">default</option>
      <option value="BLOCK">BLOCK – reject attacks</option>
      <option value="DETECT">DETECT – log only</option>
      <option value="OFF">OFF – no inspection</option>
    </select>
  );
}

function General({ d, update }: Props) {
  return (
    <div className="grid-2">
      <Section title="Inspection" hint="Start in DETECT with real traffic, tune false positives, then switch to BLOCK.">
        <Field label="Mode"><ModeSelect value={d.mode} onChange={(m) => update((c) => void (c.mode = m))} /></Field>
        <Field label="Paranoia level" hint="1 = few false positives; 4 = strictest, expect tuning.">
          <select value={d.paranoiaLevel ?? ""} onChange={(e) => update((c) => void (c.paranoiaLevel = numOrNull(e.target.value)))}>
            <option value="">default</option>{[1, 2, 3, 4].map((n) => <option key={n} value={n}>{n}</option>)}
          </select>
        </Field>
        <Field label="Anomaly threshold" hint="Total score that makes a request an attack. Critical = 5, error = 4, warning = 3, notice = 2.">
          <NumberInput value={d.anomalyThreshold} min={1} max={1000} onChange={(v) => update((c) => void (c.anomalyThreshold = v))} />
        </Field>
        <Field label="Max body size (bytes)" hint={d.maxBodyBytes ? bytes(d.maxBodyBytes) : "Larger bodies get 413. Keep it small where big uploads are not needed."}>
          <NumberInput value={d.maxBodyBytes} min={0} onChange={(v) => update((c) => void (c.maxBodyBytes = v))} />
        </Field>
      </Section>
      <Section title="Disabled rules" hint="Rule ids switched off everywhere. You can also toggle rules on the Rules page.">
        <ListInput value={d.disabledRuleIds} placeholder="one rule id per line" onChange={(v) => update((c) => void (c.disabledRuleIds = v ? v.map(Number).filter(Number.isFinite) : null))} />
      </Section>
    </div>
  );
}

function RateLimits({ d, update }: Props) {
  const rules = d.rateLimits;
  const set = (fn: (r: RateLimitRule[]) => void) => update((c) => { const list = c.rateLimits ?? []; fn(list); c.rateLimits = list; });
  return (
    <Section title="Rate limits" hint={<>Sliding window per client. Key <code>IP</code>, <code>IP_PATH</code> or <code>HEADER:X-Api-Key</code>. Action BAN also bans the client. {rules === null || rules === undefined ? "Currently using the gateway's built-in rules; adding one here replaces them." : ""}</>}>
      {rules && rules.length > 0 && (
        <div className="table-wrap" style={{ marginBottom: 12 }}>
          <table>
            <thead><tr><th>Id</th><th>Path prefix</th><th>Methods</th><th>Key</th><th className="num">Limit</th><th className="num">Window (s)</th><th>Action</th><th className="num">Ban (s)</th><th /></tr></thead>
            <tbody>
              {rules.map((r, i) => (
                <tr key={i}>
                  <td><input value={r.id} onChange={(e) => set((l) => void (l[i].id = e.target.value))} style={{ width: 110 }} /></td>
                  <td><input value={r.pathPrefix ?? ""} placeholder="all paths" onChange={(e) => set((l) => void (l[i].pathPrefix = e.target.value || null))} style={{ width: 170 }} /></td>
                  <td><input value={r.methods.join(",")} placeholder="all" onChange={(e) => set((l) => void (l[i].methods = lines(e.target.value.toUpperCase())))} style={{ width: 90 }} /></td>
                  <td><input value={r.key} onChange={(e) => set((l) => void (l[i].key = e.target.value))} style={{ width: 120 }} /></td>
                  <td><input type="number" min={1} value={r.limit} onChange={(e) => set((l) => void (l[i].limit = Number(e.target.value)))} style={{ width: 80 }} /></td>
                  <td><input type="number" min={1} value={r.windowSeconds} onChange={(e) => set((l) => void (l[i].windowSeconds = Number(e.target.value)))} style={{ width: 80 }} /></td>
                  <td><select value={r.action} onChange={(e) => set((l) => void (l[i].action = e.target.value as "REJECT" | "BAN"))}><option>REJECT</option><option>BAN</option></select></td>
                  <td><input type="number" min={1} value={r.banSeconds} disabled={r.action !== "BAN"} onChange={(e) => set((l) => void (l[i].banSeconds = Number(e.target.value)))} style={{ width: 80 }} /></td>
                  <td><button className="ghost small" onClick={() => set((l) => void l.splice(i, 1))}>Remove</button></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <div className="row">
        <button onClick={() => set((l) => void l.push({ id: `rule-${l.length + 1}`, pathPrefix: null, methods: [], key: "IP", limit: 100, windowSeconds: 60, action: "REJECT", banSeconds: 900 }))}>Add rule</button>
        <button onClick={() => set((l) => void l.push({ id: "login", pathPrefix: "/api/v1/auth/login", methods: ["POST"], key: "IP", limit: 10, windowSeconds: 60, action: "BAN", banSeconds: 900 }))}>Add login brute-force rule</button>
        {rules && <button className="ghost" onClick={() => update((c) => void (c.rateLimits = null))}>Use gateway defaults</button>}
      </div>
    </Section>
  );
}

function AutoBan({ d, update }: Props) {
  const a = d.autoBan ?? {};
  const set = (fn: (x: NonNullable<LiveConfig["autoBan"]>) => void) => update((c) => { const x = c.autoBan ?? {}; fn(x); c.autoBan = x; });
  return (
    <Section title="Automatic bans" hint="Clients that are blocked repeatedly are banned. Each further ban lasts twice as long, up to the maximum.">
      <div className="grid-2">
        <TriState label="Enabled" value={a.enabled} onChange={(v) => set((x) => void (x.enabled = v))} />
        <Field label="Blocks before a ban"><NumberInput value={a.strikeThreshold} min={1} onChange={(v) => set((x) => void (x.strikeThreshold = v))} /></Field>
        <Field label="Counting window (seconds)"><NumberInput value={a.strikeWindowSeconds} min={1} onChange={(v) => set((x) => void (x.strikeWindowSeconds = v))} /></Field>
        <Field label="First ban (seconds)"><NumberInput value={a.banSeconds} min={1} onChange={(v) => set((x) => void (x.banSeconds = v))} /></Field>
        <Field label="Longest ban (seconds)"><NumberInput value={a.maxBanSeconds} min={1} onChange={(v) => set((x) => void (x.maxBanSeconds = v))} /></Field>
      </div>
    </Section>
  );
}

function Geo({ d, update }: Props) {
  const g = d.geo ?? {};
  const r = d.reputation ?? {};
  const setG = (fn: (x: NonNullable<LiveConfig["geo"]>) => void) => update((c) => { const x = c.geo ?? {}; fn(x); c.geo = x; });
  const setR = (fn: (x: NonNullable<LiveConfig["reputation"]>) => void) => update((c) => { const x = c.reputation ?? {}; fn(x); c.reputation = x; });
  return (
    <div className="grid-2">
      <Section title="Geo blocking" hint="Needs the country / ASN databases on the gateway (see README). Two-letter ISO codes.">
        <Field label="Blocked countries"><ListInput value={g.blockedCountries} placeholder="e.g. KP" onChange={(v) => setG((x) => void (x.blockedCountries = v && v.map((s) => s.toUpperCase())))} /></Field>
        <Field label="Allowed countries only" hint="If set, every other country is blocked."><ListInput value={g.allowedCountries} onChange={(v) => setG((x) => void (x.allowedCountries = v && v.map((s) => s.toUpperCase())))} /></Field>
        <Field label="Blocked ASNs" hint="Networks, e.g. hosting providers that only send bots."><ListInput value={g.blockedAsns} placeholder="e.g. 14061" onChange={(v) => setG((x) => void (x.blockedAsns = v && v.map(Number).filter(Number.isFinite)))} /></Field>
      </Section>
      <Section title="IP reputation" hint="Free feeds (FireHOL level 1, Spamhaus DROP, ET compromised, optional Tor exits) and the AbuseIPDB free blacklist, refreshed automatically.">
        <Field label="Disabled feeds" hint="Feed names as shown on the Gateways page."><ListInput value={r.disabledFeeds} rows={3} onChange={(v) => setR((x) => void (x.disabledFeeds = v))} /></Field>
        <Field label="AbuseIPDB minimum confidence score (0-100)" hint="IPs scoring at least this much are treated as malicious."><NumberInput value={r.abuseIpDbMinScore} min={0} max={100} onChange={(v) => setR((x) => void (x.abuseIpDbMinScore = v))} /></Field>
      </Section>
    </div>
  );
}

function Bots({ d, update }: Props) {
  const b = d.bot ?? {};
  const set = (fn: (x: NonNullable<LiveConfig["bot"]>) => void) => update((c) => { const x = c.bot ?? {}; fn(x); c.bot = x; });
  return (
    <div className="grid-2">
      <Section title="Honeypots" hint="Paths no real user visits (e.g. /wp-login.php, /.env). Any client requesting one is banned at once.">
        <ListInput value={b.honeypotPaths} placeholder="/wp-login.php" onChange={(v) => set((x) => void (x.honeypotPaths = v))} />
      </Section>
      <Section title="Browser challenge" hint="Visitors to these paths must solve a short proof-of-work in JavaScript before they get through. Stops simple bots and scripted floods.">
        <Field label="Challenged path prefixes"><ListInput value={b.challengePathPrefixes} placeholder="/login" onChange={(v) => set((x) => void (x.challengePathPrefixes = v))} /></Field>
        <Field label="Difficulty (bits, 1-28)" hint="16 takes well under a second on a phone; each +1 doubles the work."><NumberInput value={b.challengeDifficulty} min={1} max={28} onChange={(v) => set((x) => void (x.challengeDifficulty = v))} /></Field>
        <TriState label="Block requests without a User-Agent" value={b.blockEmptyUserAgent} onChange={(v) => set((x) => void (x.blockEmptyUserAgent = v))} />
      </Section>
    </div>
  );
}

function Response({ d, update }: Props) {
  const r = d.response ?? {};
  const set = (fn: (x: NonNullable<LiveConfig["response"]>) => void) => update((c) => { const x = c.response ?? {}; fn(x); c.response = x; });
  return (
    <Section title="Response protection" hint="Applied to what the backend sends back.">
      <div className="grid-2">
        <div>
          <TriState label="Add security headers" value={r.securityHeaders} onChange={(v) => set((x) => void (x.securityHeaders = v))} />
          <Field label="Data-leak protection" hint="Looks for card numbers and stack traces in responses. MASK replaces card digits; BLOCK replaces the whole response.">
            <select value={r.dataLeakAction ?? ""} onChange={(e) => set((x) => void (x.dataLeakAction = e.target.value || null))}>
              <option value="">default</option><option value="OFF">OFF</option><option value="LOG">LOG</option><option value="MASK">MASK</option><option value="BLOCK">BLOCK</option>
            </select>
          </Field>
        </div>
        <Field label="Headers to remove" hint="Hide what the backend runs on."><ListInput value={r.removeHeaders} placeholder="Server" onChange={(v) => set((x) => void (x.removeHeaders = v))} /></Field>
      </div>
    </Section>
  );
}

function Routes({ d, update }: Props) {
  const [id, setId] = useState("");
  const routes = d.routes ?? {};
  return (
    <Section title="Per-route overrides" hint="Route ids come from the gateway's spring.cloud.gateway routes (the test setup uses protected-api). JWT validation (waf.jwt.<route>) and OpenAPI positive security (waf.openapi.<route>) are set in the gateway's application.yml, because they reference keys and files on the gateway host.">
      {Object.keys(routes).length > 0 && (
        <div className="table-wrap" style={{ marginBottom: 12 }}>
          <table>
            <thead><tr><th>Route</th><th>Mode</th><th>Paranoia</th><th>Threshold</th><th>Max body</th><th /></tr></thead>
            <tbody>
              {Object.entries(routes).map(([rid, r]) => (
                <tr key={rid}>
                  <td className="mono">{rid}</td>
                  <td><ModeSelect value={r.mode} onChange={(m) => update((c) => void (c.routes![rid].mode = m))} /></td>
                  <td><NumberInput value={r.paranoiaLevel} min={1} max={4} onChange={(v) => update((c) => void (c.routes![rid].paranoiaLevel = v))} /></td>
                  <td><NumberInput value={r.anomalyThreshold} min={1} onChange={(v) => update((c) => void (c.routes![rid].anomalyThreshold = v))} /></td>
                  <td><NumberInput value={r.maxBodyBytes} min={0} onChange={(v) => update((c) => void (c.routes![rid].maxBodyBytes = v))} /></td>
                  <td><button className="ghost small" onClick={() => update((c) => { delete c.routes![rid]; if (!Object.keys(c.routes!).length) c.routes = null; })}>Remove</button></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <div className="row">
        <input placeholder="route id" value={id} onChange={(e) => setId(e.target.value)} />
        <button disabled={!id.trim()} onClick={() => { update((c) => { c.routes = { ...(c.routes ?? {}), [id.trim()]: {} }; }); setId(""); }}>Add override</button>
      </div>
    </Section>
  );
}

function Exclusions({ d, update }: Props) {
  const list = d.exclusions ?? [];
  const set = (fn: (l: NonNullable<LiveConfig["exclusions"]>) => void) => update((c) => { const l = c.exclusions ?? []; fn(l); c.exclusions = l.length ? l : null; });
  return (
    <Section title="Rule exclusions" hint={<>Stop specific rules from firing for a path and/or fields, to fix false positives without weakening the rest. Targets look like <code>ARGS:comment</code> or <code>HEADERS:referer</code>; empty means all.</>}>
      {list.length > 0 && (
        <div className="table-wrap" style={{ marginBottom: 12 }}>
          <table>
            <thead><tr><th>Rule ids</th><th>Path prefix</th><th>Targets</th><th>Note</th><th /></tr></thead>
            <tbody>
              {list.map((e, i) => (
                <tr key={i}>
                  <td><input value={e.ruleIds.join(",")} onChange={(ev) => set((l) => void (l[i].ruleIds = lines(ev.target.value).map(Number).filter(Number.isFinite)))} style={{ width: 140 }} /></td>
                  <td><input value={e.pathPrefix ?? ""} placeholder="all paths" onChange={(ev) => set((l) => void (l[i].pathPrefix = ev.target.value || null))} /></td>
                  <td><input value={(e.targets ?? []).join(",")} placeholder="all fields" onChange={(ev) => set((l) => void (l[i].targets = lines(ev.target.value)))} /></td>
                  <td><input value={e.note ?? ""} onChange={(ev) => set((l) => void (l[i].note = ev.target.value || null))} /></td>
                  <td><button className="ghost small" onClick={() => set((l) => void l.splice(i, 1))}>Remove</button></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <button onClick={() => set((l) => void l.push({ ruleIds: [], pathPrefix: null, targets: [], note: null }))}>Add exclusion</button>
    </Section>
  );
}

function CustomRules({ d, update }: Props) {
  return (
    <Section title="Custom rules (YAML)" hint={<>Same format as the built-in rules in <code>waf-core/src/main/resources/waf-rules</code>. Use ids from 900000 up. Check them with Rules → Validate before publishing.</>}>
      <textarea rows={22} spellCheck={false} value={d.customRules ?? ""} placeholder={EXAMPLE}
        onChange={(e) => update((c) => void (c.customRules = e.target.value.trim() ? e.target.value : null))} />
    </Section>
  );
}

const EXAMPLE = `rules:
  - id: 900100
    name: Block internal admin path
    category: ACCESS
    severity: CRITICAL
    targets: [PATH]
    transforms: [urlDecodeUni, lowercase]
    regex: '^/internal/'
`;
