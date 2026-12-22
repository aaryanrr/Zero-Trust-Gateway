import { FormEvent, useEffect, useState } from "react";
import { useNavigate, useParams, useSearchParams } from "react-router-dom";
import { api, qs } from "../api";
import { useAuth } from "../auth";
import { ActionBadge, Badge, Card, Empty, ErrorBox, Field, Loading, Modal, Page, SeverityBadge, useAction } from "../components/ui";
import { time } from "../format";
import type { EventRow } from "../types";

const FILTERS = ["ip", "action", "ruleId", "category", "path", "routeId", "requestId", "from", "to"] as const;
const CATEGORIES = ["SQLI", "XSS", "PATH_TRAVERSAL", "RFI", "RCE", "SSRF", "NOSQLI", "LDAPI", "XXE", "SSTI", "JAVA",
  "HEADER_INJECTION", "PROTOCOL", "PROTOTYPE_POLLUTION", "FILE_UPLOAD", "SCANNER", "ACCESS", "REPUTATION", "RATE_LIMIT", "GEO",
  "BOT", "POSITIVE_SECURITY", "RESPONSE", "ENGINE"];

export default function Events() {
  const [params, setParams] = useSearchParams();
  const { id } = useParams();
  const navigate = useNavigate();
  const [rows, setRows] = useState<EventRow[] | null>(null);
  const [more, setMore] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [draft, setDraft] = useState<Record<string, string>>({});

  const filters = Object.fromEntries(FILTERS.map((f) => [f, params.get(f) ?? ""]));
  const key = params.toString();

  useEffect(() => {
    setDraft(Object.fromEntries(FILTERS.map((f) => [f, params.get(f) ?? ""])));
    setRows(null);
    load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key]);

  async function load(beforeId?: number) {
    try {
      const page = await api.get<EventRow[]>("/events" + qs({ ...toApi(filters), beforeId, limit: 100 }));
      setRows((r) => (beforeId && r ? [...r, ...page] : page));
      setMore(page.length === 100);
      setError(null);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }

  function apply(e: FormEvent) {
    e.preventDefault();
    const next = new URLSearchParams();
    for (const [k, v] of Object.entries(draft)) if (v.trim()) next.set(k, v.trim());
    setParams(next);
  }

  const active = FILTERS.filter((f) => filters[f]);

  return (
    <Page title="Events" actions={<button onClick={() => { setRows(null); load(); }}>Refresh</button>}>
      <Card>
        <form className="filters" onSubmit={apply}>
          <Field label="Client IP"><input value={draft.ip ?? ""} onChange={(e) => setDraft({ ...draft, ip: e.target.value })} placeholder="203.0.113.7" /></Field>
          <Field label="Action">
            <select value={draft.action ?? ""} onChange={(e) => setDraft({ ...draft, action: e.target.value })}>
              <option value="">any</option>
              {["BLOCKED", "DETECTED", "BANNED", "CHALLENGED", "LOGGED"].map((a) => <option key={a}>{a}</option>)}
            </select>
          </Field>
          <Field label="Category">
            <select value={draft.category ?? ""} onChange={(e) => setDraft({ ...draft, category: e.target.value })}>
              <option value="">any</option>
              {CATEGORIES.map((c) => <option key={c}>{c}</option>)}
            </select>
          </Field>
          <Field label="Rule id"><input value={draft.ruleId ?? ""} onChange={(e) => setDraft({ ...draft, ruleId: e.target.value })} inputMode="numeric" /></Field>
          <Field label="Path contains"><input value={draft.path ?? ""} onChange={(e) => setDraft({ ...draft, path: e.target.value })} /></Field>
          <Field label="Request id"><input value={draft.requestId ?? ""} onChange={(e) => setDraft({ ...draft, requestId: e.target.value })} /></Field>
          <Field label="From"><input type="datetime-local" value={local(draft.from)} onChange={(e) => setDraft({ ...draft, from: iso(e.target.value) })} /></Field>
          <Field label="To"><input type="datetime-local" value={local(draft.to)} onChange={(e) => setDraft({ ...draft, to: iso(e.target.value) })} /></Field>
          <button className="primary">Search</button>
          {active.length > 0 && <button type="button" className="ghost" onClick={() => setParams(new URLSearchParams())}>Clear</button>}
        </form>
        <ErrorBox error={error} />
        {rows === null ? <Loading /> : rows.length === 0 ? <Empty>No events match.</Empty> : (
          <>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr><th>Time</th><th>Action</th><th>Client</th><th>Request</th><th>Rules</th><th className="num">Score</th></tr>
                </thead>
                <tbody>
                  {rows.map((r) => (
                    <tr key={r.id} className="clickable" onClick={() => navigate(`/events/${r.id}?${key}`)}>
                      <td className="muted" style={{ whiteSpace: "nowrap" }}>{time(r.at)}</td>
                      <td><ActionBadge action={r.action} /></td>
                      <td className="mono" style={{ whiteSpace: "nowrap" }}>{r.clientIp}{r.country && <span className="muted"> {r.country}</span>}</td>
                      <td className="truncate"><span className="mono">{r.method} {r.path}</span></td>
                      <td className="truncate">{r.matches.slice(0, 3).map((m) => m.name).join(", ")}{r.matches.length > 3 && ` +${r.matches.length - 3}`}</td>
                      <td className="num">{r.score}/{r.threshold}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            {more && <p style={{ textAlign: "center" }}><button onClick={() => load(rows[rows.length - 1].id)}>Load older</button></p>}
          </>
        )}
      </Card>
      {id && <EventDetail id={Number(id)} onClose={() => navigate(`/events?${key}`)} />}
    </Page>
  );
}

function EventDetail({ id, onClose }: { id: number; onClose: () => void }) {
  const { can } = useAuth();
  const [event, setEvent] = useState<EventRow | null>(null);
  const [done, setDone] = useState<string | null>(null);
  const { run, busy, error } = useAction();

  useEffect(() => {
    run(() => api.get<EventRow>(`/events/${id}`).then(setEvent));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [id]);

  async function deny() {
    if (!event || !confirm(`Add ${event.clientIp} to the deny list?`)) return;
    if (await run(() => api.post(`/ip-lists/deny`, { cidr: event.clientIp, note: `From event ${event.id}` }))) setDone(`${event.clientIp} is now on the deny list.`);
  }
  async function ban() {
    if (!event) return;
    if (await run(() => api.post(`/bans`, { subject: event.clientIp, seconds: 86400, reason: `From event ${event.id}` }))) setDone(`${event.clientIp} is banned for 24 hours.`);
  }
  async function exclude() {
    if (!event) return;
    if (!confirm("Add an exclusion so these rules no longer fire for this path and these fields? Only do this for a false positive.")) return;
    const ruleIds = [...new Set(event.matches.map((m) => m.ruleId))];
    const targets = [...new Set(event.matches.map((m) => m.target).filter((t): t is string => !!t && !t.startsWith("REQUEST") && t !== "PATH"))];
    const result = await run(async () => {
      const cfg = await api.get<import("../types").LiveConfig>("/config");
      const exclusions = [...(cfg.exclusions ?? []), { ruleIds, pathPrefix: event.path, targets, note: `False positive from event ${event.id}` }];
      return api.put("/config", { config: { ...cfg, exclusions }, baseVersion: cfg.version, comment: `Exclusion for event ${event.id}` });
    });
    if (result) setDone("Exclusion added. Review it under Policy → Exclusions.");
  }

  return (
    <Modal title={`Event ${id}`} onClose={onClose} wide>
      <ErrorBox error={error} />
      {done && <div className="alert ok">{done}</div>}
      {!event ? <Loading /> : (
        <div className="stack">
          <div className="grid-2">
            <dl className="kv">
              <dt>Time</dt><dd>{time(event.at)}</dd>
              <dt>Action</dt><dd><ActionBadge action={event.action} /> <span className="muted">HTTP {event.status} · mode {event.mode}</span></dd>
              <dt>Score</dt><dd>{event.score} (threshold {event.threshold})</dd>
              <dt>Request id</dt><dd className="mono">{event.requestId}</dd>
              <dt>Route</dt><dd>{event.routeId}</dd>
            </dl>
            <dl className="kv">
              <dt>Client IP</dt><dd className="mono">{event.clientIp}</dd>
              <dt>Country / ASN</dt><dd>{event.country ?? "?"} / {event.asn ?? "?"}</dd>
              <dt>Request</dt><dd className="mono">{event.method} {event.host}{event.path}</dd>
              <dt>User agent</dt><dd className="mono">{event.userAgent}</dd>
            </dl>
          </div>
          {can("OPERATOR") && (
            <div className="row">
              <button onClick={ban} disabled={busy}>Ban IP for 24 h</button>
              <button onClick={deny} disabled={busy}>Add IP to deny list</button>
              {event.matches.length > 0 && <button onClick={exclude} disabled={busy}>This is a false positive…</button>}
            </div>
          )}
          <div className="table-wrap">
            <table>
              <thead><tr><th>Rule</th><th>Severity</th><th>Category</th><th>Where</th><th>Matched</th></tr></thead>
              <tbody>
                {event.matches.map((m, i) => (
                  <tr key={i}>
                    <td><strong>{m.ruleId}</strong> {m.name}</td>
                    <td><SeverityBadge severity={m.severity} /></td>
                    <td><Badge>{m.category}</Badge></td>
                    <td className="mono">{m.target}</td>
                    <td><code>{m.matched}</code></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </Modal>
  );
}

function toApi(f: Record<string, string>) {
  return f;
}

function local(isoValue?: string): string {
  if (!isoValue) return "";
  const d = new Date(isoValue);
  if (isNaN(d.getTime())) return "";
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

function iso(localValue: string): string {
  return localValue ? new Date(localValue).toISOString() : "";
}
