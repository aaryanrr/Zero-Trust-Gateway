import { api } from "../api";
import { Badge, Card, Empty, ErrorBox, Loading, ModeBadge, Page, useLoad } from "../components/ui";
import { ago, num, time } from "../format";
import type { Gateway, LiveConfig } from "../types";

export default function Gateways() {
  const gateways = useLoad(() => api.get<Gateway[]>("/gateways"), [], 10_000);
  const config = useLoad(() => api.get<LiveConfig>("/config"), [], 10_000);
  return (
    <Page title="Gateways">
      <ErrorBox error={gateways.error} />
      {!gateways.data ? <Loading /> : gateways.data.length === 0 ? (
        <Card><Empty>No gateway has reported in the last 35 seconds. Check that the gateway is running and uses the same Redis.</Empty></Card>
      ) : (
        <div className="stack">
          {gateways.data.map((g) => (
            <Card key={g.instanceId} title={<span className="mono">{g.instanceId}</span>}
              actions={g.configError ? <Badge tone="critical">config error</Badge> : g.configVersion === config.data?.version ? <Badge tone="good">up to date</Badge> : <Badge tone="warning">behind</Badge>}>
              {g.configError && <div className="alert error">Last config could not be applied (still running the previous one): {g.configError}</div>}
              <div className="grid-3">
                <dl className="kv">
                  <dt>Started</dt><dd>{time(g.startedAt)}</dd>
                  <dt>Last heartbeat</dt><dd>{ago(g.heartbeatAt)}</dd>
                  <dt>Config version</dt><dd>{g.configVersion}{g.configAppliedAt && <span className="muted"> · applied {ago(g.configAppliedAt)}</span>}</dd>
                </dl>
                <dl className="kv">
                  <dt>Mode</dt><dd><ModeBadge mode={g.mode} /></dd>
                  <dt>Paranoia / threshold</dt><dd>{g.paranoiaLevel} / {g.anomalyThreshold}</dd>
                  <dt>Rules loaded</dt><dd>{num(g.rules)}</dd>
                </dl>
                <dl className="kv">
                  <dt>Country database</dt><dd>{g.geoCountry ? "loaded" : <span className="muted">not configured</span>}</dd>
                  <dt>ASN database</dt><dd>{g.geoAsn ? "loaded" : <span className="muted">not configured</span>}</dd>
                  <dt>AbuseIPDB</dt><dd>{g.abuseIpDb ? "API key set" : <span className="muted">no API key</span>}</dd>
                </dl>
              </div>
              {g.feeds && g.feeds.length > 0 && (
                <>
                  <h3>Reputation feeds</h3>
                  <div className="table-wrap">
                    <table>
                      <thead><tr><th>Feed</th><th className="num">Entries</th><th>Updated</th><th>Status</th></tr></thead>
                      <tbody>
                        {g.feeds.map((f) => (
                          <tr key={f.name}>
                            <td className="mono">{f.name}</td>
                            <td className="num">{num(f.entries)}</td>
                            <td className="muted">{ago(f.fetchedAt)}</td>
                            <td>{f.lastError ? <><Badge tone="warning">error</Badge> <span className="muted">{f.lastError.slice(0, 100)}</span></> : <Badge tone="good">ok</Badge>}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </>
              )}
            </Card>
          ))}
        </div>
      )}
    </Page>
  );
}
