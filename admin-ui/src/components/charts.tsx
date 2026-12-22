import { useMemo, useState } from "react";
import { num } from "../format";

// Fixed action → categorical slot, so a filter never repaints a series (see styles.css --series-*).
export const ACTION_ORDER = ["BLOCKED", "DETECTED", "BANNED", "CHALLENGED", "LOGGED"] as const;
const ACTION_SLOT: Record<string, number> = { BLOCKED: 1, DETECTED: 2, BANNED: 3, CHALLENGED: 4, LOGGED: 5 };

interface Point { hour: string; action: string; count: number }

/** Events per hour, stacked by action. Hover a column for its breakdown; toggle a table view. */
export function Timeline({ points, hours }: { points: Point[]; hours: number }) {
  const [hover, setHover] = useState<number | null>(null);
  const [asTable, setAsTable] = useState(false);

  const { buckets, actions, max } = useMemo(() => {
    const end = new Date();
    end.setMinutes(0, 0, 0);
    const count = Math.min(hours, 24 * 14);
    const step = hours > 24 * 14 ? Math.ceil(hours / (24 * 14)) : 1;
    const list: { start: Date; values: Record<string, number>; total: number }[] = [];
    for (let i = count - 1; i >= 0; i--) {
      list.push({ start: new Date(end.getTime() - i * step * 3600_000), values: {}, total: 0 });
    }
    const first = list[0].start.getTime();
    for (const p of points) {
      const idx = Math.floor((new Date(p.hour).getTime() - first) / (step * 3600_000));
      const b = list[Math.max(0, Math.min(list.length - 1, idx))];
      b.values[p.action] = (b.values[p.action] ?? 0) + p.count;
      b.total += p.count;
    }
    const present = ACTION_ORDER.filter((a) => points.some((p) => p.action === a));
    return { buckets: list, actions: present, max: Math.max(1, ...list.map((b) => b.total)) };
  }, [points, hours]);

  const width = 720;
  const height = 200;
  const pad = { l: 36, r: 8, t: 8, b: 22 };
  const plotW = width - pad.l - pad.r;
  const plotH = height - pad.t - pad.b;
  const slot = plotW / buckets.length;
  const barW = Math.max(2, Math.min(28, slot - 2));
  const ticks = niceTicks(max);
  const label = (d: Date) =>
    hours <= 48 ? d.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" }) : d.toLocaleDateString(undefined, { month: "short", day: "numeric" });

  if (points.length === 0) return <div className="empty">No events in this period.</div>;

  return (
    <div className="viz">
      <div className="viz-bar">
        <ul className="legend" aria-label="Legend">
          {actions.map((a) => (
            <li key={a}><span className="swatch" style={{ background: `var(--series-${ACTION_SLOT[a]})` }} />{a.toLowerCase()}</li>
          ))}
        </ul>
        <button className="ghost small" onClick={() => setAsTable(!asTable)}>{asTable ? "Chart" : "Table"}</button>
      </div>
      {asTable ? (
        <div className="table-wrap short">
          <table>
            <thead><tr><th>Hour</th>{actions.map((a) => <th key={a} className="num">{a.toLowerCase()}</th>)}<th className="num">total</th></tr></thead>
            <tbody>
              {buckets.filter((b) => b.total > 0).reverse().map((b) => (
                <tr key={b.start.toISOString()}>
                  <td>{b.start.toLocaleString()}</td>
                  {actions.map((a) => <td key={a} className="num">{num(b.values[a] ?? 0)}</td>)}
                  <td className="num">{num(b.total)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <div className="chart-box">
          <svg viewBox={`0 0 ${width} ${height}`} role="img" aria-label="Security events per hour by action" onMouseLeave={() => setHover(null)}>
            {ticks.map((t) => {
              const y = pad.t + plotH - (t / ticks[ticks.length - 1]) * plotH;
              return (
                <g key={t}>
                  <line x1={pad.l} x2={width - pad.r} y1={y} y2={y} className={t === 0 ? "axis" : "grid"} />
                  <text x={pad.l - 6} y={y + 3} className="tick" textAnchor="end">{compact(t)}</text>
                </g>
              );
            })}
            {buckets.map((b, i) => {
              const x = pad.l + i * slot + (slot - barW) / 2;
              let y = pad.t + plotH;
              const top = ticks[ticks.length - 1];
              const segs = actions.filter((a) => b.values[a]).map((a) => {
                const h = (b.values[a] / top) * plotH;
                y -= h;
                return { a, y, h };
              });
              return (
                <g key={i}>
                  {segs.map((s, j) => (
                    // 2px surface gap between stacked segments; rounded top on the last one only.
                    <rect key={s.a} x={x} y={s.y + (j > 0 ? 0 : 0)} width={barW} height={Math.max(1, s.h - (j < segs.length - 1 ? 2 : 0))}
                      rx={j === segs.length - 1 ? Math.min(4, barW / 2) : 0} style={{ fill: `var(--series-${ACTION_SLOT[s.a]})` }}
                      opacity={hover === null || hover === i ? 1 : 0.45} />
                  ))}
                  <rect x={pad.l + i * slot} y={pad.t} width={slot} height={plotH} fill="transparent" onMouseEnter={() => setHover(i)} />
                </g>
              );
            })}
            {[0, Math.floor(buckets.length / 2), buckets.length - 1].map((i) => (
              <text key={i} x={pad.l + i * slot + slot / 2} y={height - 6} className="tick"
                textAnchor={i === 0 ? "start" : i === buckets.length - 1 ? "end" : "middle"}>{label(buckets[i].start)}</text>
            ))}
          </svg>
          {hover !== null && buckets[hover] && (
            <div className="tooltip" style={{ left: `${((pad.l + hover * slot + slot / 2) / width) * 100}%` }}>
              <strong>{buckets[hover].start.toLocaleString()}</strong>
              {actions.map((a) => (
                <div key={a} className="tt-row"><span className="swatch" style={{ background: `var(--series-${ACTION_SLOT[a]})` }} />{a.toLowerCase()}<span className="num">{num(buckets[hover].values[a] ?? 0)}</span></div>
              ))}
              <div className="tt-row total">total<span className="num">{num(buckets[hover].total)}</span></div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

/** A ranked list with proportional bars (one series, so no legend). */
export function BarList({ rows, onPick, format }: { rows: { key: string; label?: string; count: number }[]; onPick?: (key: string) => void; format?: (key: string) => string }) {
  if (rows.length === 0) return <div className="empty">Nothing yet.</div>;
  const max = Math.max(...rows.map((r) => r.count));
  return (
    <ul className="barlist">
      {rows.map((r) => (
        <li key={r.key} title={`${r.label ?? r.key}: ${num(r.count)}`}>
          <button className="barlist-row" onClick={onPick ? () => onPick(r.key) : undefined} disabled={!onPick}>
            <span className="barlist-fill" style={{ width: `${Math.max(2, (r.count / max) * 100)}%` }} />
            <span className="barlist-label">{format ? format(r.key) : (r.label ?? r.key)}</span>
            <span className="barlist-value">{num(r.count)}</span>
          </button>
        </li>
      ))}
    </ul>
  );
}

/** Events per minute for the last hour. */
export function Sparkline({ values }: { values: number[] }) {
  const [hover, setHover] = useState<number | null>(null);
  const w = 240, h = 48;
  const max = Math.max(1, ...values);
  const pts = values.map((v, i) => [(i / (values.length - 1)) * (w - 4) + 2, h - 3 - (v / max) * (h - 8)]);
  const d = pts.map((p, i) => (i ? "L" : "M") + p[0].toFixed(1) + " " + p[1].toFixed(1)).join(" ");
  return (
    <div className="chart-box spark">
      <svg viewBox={`0 0 ${w} ${h}`} role="img" aria-label="Events per minute, last hour"
        onMouseMove={(e) => {
          const r = (e.currentTarget as SVGSVGElement).getBoundingClientRect();
          setHover(Math.round(((e.clientX - r.left) / r.width) * (values.length - 1)));
        }}
        onMouseLeave={() => setHover(null)}>
        <path d={d} className="spark-line" />
        {hover !== null && pts[hover] && (
          <>
            <line x1={pts[hover][0]} x2={pts[hover][0]} y1={0} y2={h} className="grid" />
            <circle cx={pts[hover][0]} cy={pts[hover][1]} r={4} className="spark-dot" />
          </>
        )}
      </svg>
      {hover !== null && values[hover] !== undefined && (
        <div className="tooltip" style={{ left: `${(pts[hover][0] / w) * 100}%` }}>
          {values.length - 1 - hover === 0 ? "this minute" : `${values.length - 1 - hover} min ago`}: <strong>{num(values[hover])}</strong>
        </div>
      )}
    </div>
  );
}

function niceTicks(max: number): number[] {
  const rough = max / 4;
  const mag = Math.pow(10, Math.floor(Math.log10(rough || 1)));
  const step = Math.max(1, [1, 2, 5, 10].map((m) => m * mag).find((s) => s >= rough) ?? mag * 10);
  const top = Math.max(step, Math.ceil(max / step) * step);
  const ticks: number[] = [];
  for (let t = 0; t <= top + 1e-9; t += step) ticks.push(Math.round(t));
  return ticks;
}

function compact(n: number): string {
  if (n >= 1_000_000) return (n / 1_000_000).toFixed(1).replace(/\.0$/, "") + "M";
  if (n >= 1000) return (n / 1000).toFixed(1).replace(/\.0$/, "") + "k";
  return String(n);
}
