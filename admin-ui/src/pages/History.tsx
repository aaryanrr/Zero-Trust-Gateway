import { useState } from "react";
import { api } from "../api";
import { useAuth } from "../auth";
import { Card, ErrorBox, Loading, Modal, Page, useAction, useLoad } from "../components/ui";
import { time } from "../format";
import type { LiveConfig, Version } from "../types";

export default function History() {
  const { can } = useAuth();
  const versions = useLoad(() => api.get<Version[]>("/config/history?limit=200"), []);
  const [view, setView] = useState<{ v: number; config: LiveConfig; previous?: LiveConfig } | null>(null);
  const { run, busy, error } = useAction();
  const latest = versions.data?.[0]?.version;

  async function open(v: number) {
    await run(async () => {
      const config = await api.get<LiveConfig>(`/config/versions/${v}`);
      const previous = v > 1 ? await api.get<LiveConfig>(`/config/versions/${v - 1}`).catch(() => undefined) : undefined;
      setView({ v, config, previous });
    });
  }
  async function rollback(v: number) {
    if (!confirm(`Publish version ${v} again as a new version?`)) return;
    if (await run(() => api.post(`/config/rollback/${v}`))) { setView(null); versions.reload(); }
  }

  return (
    <Page title="Config history">
      <ErrorBox error={versions.error ?? error} />
      <Card>
        {!versions.data ? <Loading /> : versions.data.length === 0 ? <div className="empty">Nothing published yet: gateways use their own configuration.</div> : (
          <div className="table-wrap">
            <table>
              <thead><tr><th className="num">Version</th><th>Published</th><th>By</th><th>Comment</th><th /></tr></thead>
              <tbody>
                {versions.data.map((v) => (
                  <tr key={v.version}>
                    <td className="num"><strong>{v.version}</strong>{v.version === latest && <span className="muted"> (live)</span>}</td>
                    <td>{time(v.createdAt)}</td>
                    <td>{v.createdBy}</td>
                    <td>{v.comment}</td>
                    <td className="row">
                      <button className="small" onClick={() => open(v.version)} disabled={busy}>View changes</button>
                      {can("OPERATOR") && v.version !== latest && <button className="small" onClick={() => rollback(v.version)} disabled={busy}>Roll back to this</button>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
      {view && (
        <Modal title={`Version ${view.v}`} onClose={() => setView(null)} wide>
          <h3>Changes from version {view.v - 1}</h3>
          <Diff before={view.previous} after={view.config} />
          <h3>Full config</h3>
          <pre>{JSON.stringify(strip(view.config), null, 2)}</pre>
        </Modal>
      )}
    </Page>
  );
}

function strip(c: LiveConfig) {
  const { version: _v, updatedAt: _a, updatedBy: _b, ...rest } = c;
  void _v; void _a; void _b;
  return Object.fromEntries(Object.entries(rest).filter(([, v]) => v !== null && v !== undefined));
}

function Diff({ before, after }: { before?: LiveConfig; after: LiveConfig }) {
  const a = strip(after) as Record<string, unknown>;
  const b = before ? (strip(before) as Record<string, unknown>) : {};
  const keys = [...new Set([...Object.keys(a), ...Object.keys(b)])].filter((k) => JSON.stringify(a[k]) !== JSON.stringify(b[k]));
  if (keys.length === 0) return <div className="empty">No differences.</div>;
  return (
    <div className="table-wrap">
      <table>
        <thead><tr><th>Setting</th><th>Before</th><th>After</th></tr></thead>
        <tbody>{keys.map((k) => (
          <tr key={k}><td className="mono">{k}</td><td><pre>{b[k] === undefined ? "default" : JSON.stringify(b[k], null, 1)}</pre></td><td><pre>{a[k] === undefined ? "default" : JSON.stringify(a[k], null, 1)}</pre></td></tr>
        ))}</tbody>
      </table>
    </div>
  );
}
