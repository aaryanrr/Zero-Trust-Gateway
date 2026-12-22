import { FormEvent, useState } from "react";
import { api } from "../api";
import { useAuth } from "../auth";
import { Card, Empty, ErrorBox, Field, Loading, Page, useAction, useLoad } from "../components/ui";
import { duration, time } from "../format";
import type { Ban, IpEntry, LiveConfig } from "../types";

export default function Access() {
  const config = useLoad(() => api.get<LiveConfig>("/config"), []);
  const bans = useLoad(() => api.get<Ban[]>("/bans"), [], 15_000);
  return (
    <Page title="IP access & bans">
      <ErrorBox error={config.error ?? bans.error} />
      <div className="grid-2">
        <IpList title="Deny list" list="deny" entries={config.data?.denyList} onChange={(c) => config.setData(c)}
          hint="Always blocked, in every mode. Addresses or CIDR ranges." />
        <IpList title="Allow list" list="allow" entries={config.data?.allowList} onChange={(c) => config.setData(c)}
          hint="Skips every check (rules, rate limits, reputation). Use only for your own trusted systems." />
      </div>
      <div style={{ marginTop: 16 }}><Bans bans={bans.data} reload={bans.reload} /></div>
    </Page>
  );
}

function IpList({ title, list, entries, onChange, hint }: { title: string; list: "allow" | "deny"; entries?: IpEntry[] | null; onChange: (c: LiveConfig) => void; hint: string }) {
  const { can } = useAuth();
  const [cidr, setCidr] = useState("");
  const [note, setNote] = useState("");
  const [expires, setExpires] = useState("");
  const { run, busy, error } = useAction();

  async function add(e: FormEvent) {
    e.preventDefault();
    const c = await run(() => api.post<LiveConfig>(`/ip-lists/${list}`, { cidr, note, expiresAt: expires ? new Date(expires).toISOString() : null }));
    if (c) { onChange(c); setCidr(""); setNote(""); setExpires(""); }
  }
  async function remove(value: string) {
    if (!confirm(`Remove ${value} from the ${list} list?`)) return;
    const c = await run(() => api.del<LiveConfig>(`/ip-lists/${list}?cidr=${encodeURIComponent(value)}`));
    if (c) onChange(c);
  }

  return (
    <Card title={title}>
      <p className="hint" style={{ marginTop: -4 }}>{hint} Entries added here are on top of the gateway's own lists.</p>
      <ErrorBox error={error} />
      {can("OPERATOR") && (
        <form className="filters" onSubmit={add}>
          <Field label="Address or range"><input value={cidr} onChange={(e) => setCidr(e.target.value)} placeholder="203.0.113.0/24" required /></Field>
          <Field label="Note"><input value={note} onChange={(e) => setNote(e.target.value)} /></Field>
          <Field label="Expires (optional)"><input type="datetime-local" value={expires} onChange={(e) => setExpires(e.target.value)} /></Field>
          <button className="primary" disabled={busy}>Add</button>
        </form>
      )}
      {entries === undefined ? <Loading /> : !entries?.length ? <Empty>No entries.</Empty> : (
        <div className="table-wrap short">
          <table>
            <thead><tr><th>Address</th><th>Note</th><th>Expires</th><th>By</th><th /></tr></thead>
            <tbody>
              {entries.map((e) => (
                <tr key={e.cidr}>
                  <td className="mono">{e.cidr}</td>
                  <td>{e.note}</td>
                  <td className="muted">{e.expiresAt ? (new Date(e.expiresAt) < new Date() ? "expired" : time(e.expiresAt)) : "never"}</td>
                  <td className="muted">{e.addedBy}</td>
                  <td>{can("OPERATOR") && <button className="ghost small" disabled={busy} onClick={() => remove(e.cidr)}>Remove</button>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Card>
  );
}

function Bans({ bans, reload }: { bans: Ban[] | null; reload: () => void }) {
  const { can } = useAuth();
  const [subject, setSubject] = useState("");
  const [hours, setHours] = useState("24");
  const [reason, setReason] = useState("");
  const [filter, setFilter] = useState("");
  const { run, busy, error } = useAction();

  async function add(e: FormEvent) {
    e.preventDefault();
    if (await run(() => api.post("/bans", { subject, seconds: Math.round(Number(hours) * 3600), reason }))) { setSubject(""); setReason(""); reload(); }
  }
  async function lift(s: string) {
    if (await run(() => api.del(`/bans?subject=${encodeURIComponent(s)}`))) reload();
  }
  const shown = (bans ?? []).filter((b) => !filter || b.subject.includes(filter) || (b.reason ?? "").toLowerCase().includes(filter.toLowerCase()));

  return (
    <Card title={`Active bans${bans ? ` (${bans.length})` : ""}`} actions={<input placeholder="Filter" value={filter} onChange={(e) => setFilter(e.target.value)} />}>
      <p className="hint" style={{ marginTop: -4 }}>Bans come from rate limits, honeypots, repeated blocks or operators, and expire on their own. IPv6 clients are banned by /64.</p>
      <ErrorBox error={error} />
      {can("OPERATOR") && (
        <form className="filters" onSubmit={add}>
          <Field label="IP address"><input value={subject} onChange={(e) => setSubject(e.target.value)} required /></Field>
          <Field label="Hours"><input type="number" min="0.01" step="any" value={hours} onChange={(e) => setHours(e.target.value)} style={{ width: 90 }} /></Field>
          <Field label="Reason"><input value={reason} onChange={(e) => setReason(e.target.value)} /></Field>
          <button className="primary" disabled={busy}>Ban</button>
        </form>
      )}
      {bans === null ? <Loading /> : shown.length === 0 ? <Empty>No active bans.</Empty> : (
        <div className="table-wrap" style={{ maxHeight: 420 }}>
          <table>
            <thead><tr><th>Client</th><th>Reason</th><th>By</th><th>Since</th><th className="num">Time left</th><th /></tr></thead>
            <tbody>
              {shown.map((b) => (
                <tr key={b.subject}>
                  <td className="mono">{b.subject}</td>
                  <td>{b.reason}</td>
                  <td className="muted">{b.by ?? "gateway"}</td>
                  <td className="muted">{time(b.createdAt)}</td>
                  <td className="num">{duration(b.secondsLeft)}</td>
                  <td>{can("OPERATOR") && <button className="ghost small" disabled={busy} onClick={() => lift(b.subject)}>Lift</button>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Card>
  );
}
