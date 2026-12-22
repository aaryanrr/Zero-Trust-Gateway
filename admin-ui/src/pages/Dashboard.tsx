import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { api } from "../api";
import { BarList, Sparkline, Timeline } from "../components/charts";
import { Card, ErrorBox, Loading, ModeBadge, Page, useLoad } from "../components/ui";
import { ago, num } from "../format";
import type { Gateway, LiveConfig, Stats } from "../types";

const RANGES = [
  { hours: 1, label: "1 hour" },
  { hours: 24, label: "24 hours" },
  { hours: 168, label: "7 days" },
  { hours: 720, label: "30 days" },
];

export default function Dashboard() {
  const [hours, setHours] = useState(24);
  const navigate = useNavigate();
  const stats = useLoad(() => api.get<Stats>(`/stats?hours=${hours}`), [hours], 30_000);
  const minute = useLoad(() => api.get<{ perMinute: number[] }>("/stats/last-hour"), [], 15_000);
  const config = useLoad(() => api.get<LiveConfig>("/config"), []);
  const gateways = useLoad(() => api.get<Gateway[]>("/gateways"), [], 15_000);

  const s = stats.data;
  const total = s?.actions.reduce((a, c) => a + c.count, 0) ?? 0;
  const byAction = (a: string) => s?.actions.find((c) => c.key === a)?.count ?? 0;
  const lastMinute = minute.data?.perMinute.at(-1) ?? 0;
  const lastHour = minute.data?.perMinute.reduce((a, b) => a + b, 0) ?? 0;
  const gw = gateways.data?.[0];
  const go = (params: Record<string, string>) => navigate("/events?" + new URLSearchParams(params).toString());

  return (
    <Page
      title="Dashboard"
      actions={
        <div className="row" role="group" aria-label="Time range">
          {RANGES.map((r) => (
            <button key={r.hours} className={r.hours === hours ? "primary small" : "small"} onClick={() => setHours(r.hours)}>{r.label}</button>
          ))}
        </div>
      }
    >
      <ErrorBox error={stats.error} />
      <div className="grid-4" style={{ marginBottom: 16 }}>
        <Card><div className="stat"><span className="label">Security events ({RANGES.find((r) => r.hours === hours)?.label})</span><span className="value">{num(total)}</span></div></Card>
        <Card><div className="stat"><span className="label">Blocked</span><span className="value">{num(byAction("BLOCKED"))}</span><span className="label">{num(byAction("BANNED"))} bans · {num(byAction("CHALLENGED"))} challenged</span></div></Card>
        <Card><div className="stat"><span className="label">Detected only (not blocked)</span><span className="value">{num(byAction("DETECTED"))}</span></div></Card>
        <Card>
          <div className="stat">
            <span className="label">Last hour · {num(lastMinute)} this minute</span>
            <span className="value">{num(lastHour)}</span>
            {minute.data && <Sparkline values={minute.data.perMinute} />}
          </div>
        </Card>
      </div>

      <div className="grid-3" style={{ marginBottom: 16 }}>
        <Card title="Protection">
          {config.data ? (
            <dl className="kv">
              {/* Unset values fall back to the gateway's own settings, which its heartbeat reports. */}
              <dt>Mode</dt><dd><ModeBadge mode={config.data.mode ?? gw?.mode} /></dd>
              <dt>Paranoia level</dt><dd>{config.data.paranoiaLevel ?? gw?.paranoiaLevel ?? "gateway default"}</dd>
              <dt>Anomaly threshold</dt><dd>{config.data.anomalyThreshold ?? gw?.anomalyThreshold ?? "gateway default"}</dd>
              <dt>Config version</dt><dd>{config.data.version} {config.data.updatedBy && <span className="muted">by {config.data.updatedBy} {ago(config.data.updatedAt)}</span>}</dd>
            </dl>
          ) : <Loading />}
        </Card>
        <Card title="Gateways" actions={<a href="/gateways" onClick={(e) => { e.preventDefault(); navigate("/gateways"); }}>Details</a>}>
          {gateways.data ? (
            gateways.data.length === 0 ? <div className="alert error">No gateway has reported in the last 35 seconds.</div> : (
              <dl className="kv">
                <dt>Running</dt><dd>{gateways.data.length}</dd>
                <dt>On latest config</dt><dd>{gateways.data.filter((g) => g.configVersion === config.data?.version).length} of {gateways.data.length}</dd>
                <dt>Errors</dt><dd>{gateways.data.filter((g) => g.configError).length || "none"}</dd>
              </dl>
            )
          ) : <Loading />}
        </Card>
        <Card title="Top countries">
          {s ? <BarList rows={s.countries.slice(0, 6)} format={(k) => (k === "??" ? "unknown" : k)} /> : <Loading />}
        </Card>
      </div>

      <Card title="Events over time" className="" >
        {s ? <Timeline points={s.timeline} hours={hours} /> : <Loading />}
      </Card>

      <div className="grid-2" style={{ marginTop: 16 }}>
        <Card title="Top attacking IPs">{s ? <BarList rows={s.ips.map((i) => ({ key: i.ip, label: i.country ? `${i.ip} (${i.country})` : i.ip, count: i.count }))} onPick={(ip) => go({ ip })} /> : <Loading />}</Card>
        <Card title="Attack categories">{s ? <BarList rows={s.categories} onPick={(category) => go({ category })} format={(k) => k.toLowerCase().replace(/_/g, " ")} /> : <Loading />}</Card>
        <Card title="Top rules">{s ? <BarList rows={s.rules} onPick={(ruleId) => go({ ruleId })} /> : <Loading />}</Card>
        <Card title="Top targeted paths">{s ? <BarList rows={s.paths} onPick={(path) => go({ path })} /> : <Loading />}</Card>
      </div>
    </Page>
  );
}
