import { useEffect, useState } from "react";
import { api, qs } from "../api";
import { Card, ErrorBox, Loading, Page } from "../components/ui";
import { time } from "../format";
import type { AuditEntry } from "../types";

export default function Audit() {
  const [rows, setRows] = useState<AuditEntry[] | null>(null);
  const [more, setMore] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [filter, setFilter] = useState("");

  async function load(beforeId?: number) {
    try {
      const page = await api.get<AuditEntry[]>("/audit" + qs({ limit: 200, beforeId }));
      setRows((r) => (beforeId && r ? [...r, ...page] : page));
      setMore(page.length === 200);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }
  useEffect(() => { load(); }, []);

  const f = filter.toLowerCase();
  const shown = (rows ?? []).filter((r) => !f || [r.username, r.clientIp, r.action, r.target].some((v) => v?.toLowerCase().includes(f)));

  return (
    <Page title="Audit log" actions={<input placeholder="Filter user, IP, action" value={filter} onChange={(e) => setFilter(e.target.value)} />}>
      <ErrorBox error={error} />
      <Card>
        {!rows ? <Loading /> : (
          <>
            <div className="table-wrap" style={{ maxHeight: "72vh" }}>
              <table>
                <thead><tr><th>Time</th><th>User</th><th>Client IP</th><th>Action</th><th>Target</th><th>Details</th></tr></thead>
                <tbody>
                  {shown.map((r) => (
                    <tr key={r.id}>
                      <td className="muted" style={{ whiteSpace: "nowrap" }}>{time(r.at)}</td>
                      <td>{r.username}</td>
                      <td className="mono">{r.clientIp}</td>
                      <td><code>{r.action}</code></td>
                      <td>{r.target}</td>
                      <td className="truncate mono">{r.details ? JSON.stringify(r.details) : ""}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            {more && <p style={{ textAlign: "center" }}><button onClick={() => load(rows[rows.length - 1].id)}>Load older</button></p>}
          </>
        )}
      </Card>
    </Page>
  );
}
