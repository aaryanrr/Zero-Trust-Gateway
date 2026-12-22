import { useMemo, useState } from "react";
import { api } from "../api";
import { useAuth } from "../auth";
import { Badge, Card, ErrorBox, Loading, Modal, Page, SeverityBadge, useLoad } from "../components/ui";
import { SaveBar } from "../components/SaveBar";
import { useConfig } from "../components/useConfig";
import type { RuleView } from "../types";

export default function Rules() {
  const { can } = useAuth();
  const rules = useLoad(() => api.get<RuleView[]>("/rules"), []);
  const cfg = useConfig();
  const [q, setQ] = useState("");
  const [category, setCategory] = useState("");
  const [paranoia, setParanoia] = useState("");
  const [open, setOpen] = useState<RuleView | null>(null);
  const [validate, setValidate] = useState(false);

  const disabled = new Set(cfg.draft?.disabledRuleIds ?? []);
  const categories = useMemo(() => [...new Set((rules.data ?? []).map((r) => r.category))].sort(), [rules.data]);
  const shown = (rules.data ?? []).filter((r) =>
    (!category || r.category === category) && (!paranoia || r.paranoia === Number(paranoia)) &&
    (!q || `${r.id} ${r.name} ${r.tags.join(" ")}`.toLowerCase().includes(q.toLowerCase())));

  function toggle(id: number) {
    cfg.update((c) => {
      const set = new Set(c.disabledRuleIds ?? []);
      if (set.has(id)) set.delete(id); else set.add(id);
      c.disabledRuleIds = set.size ? [...set].sort((a, b) => a - b) : null;
    });
  }

  return (
    <Page title="Rules" actions={<button onClick={() => setValidate(true)}>Validate custom rules…</button>}>
      <ErrorBox error={rules.error ?? cfg.error} />
      {cfg.message && <div className="alert ok">{cfg.message}</div>}
      <Card>
        <div className="filters">
          <input placeholder="Search id, name, tag" value={q} onChange={(e) => setQ(e.target.value)} />
          <select value={category} onChange={(e) => setCategory(e.target.value)}><option value="">all categories</option>{categories.map((c) => <option key={c}>{c}</option>)}</select>
          <select value={paranoia} onChange={(e) => setParanoia(e.target.value)}><option value="">all paranoia levels</option>{[1, 2, 3, 4].map((n) => <option key={n} value={n}>paranoia {n}</option>)}</select>
          <span className="muted">{shown.length} of {rules.data?.length ?? 0} rules · {disabled.size} disabled</span>
        </div>
        {!rules.data ? <Loading /> : (
          <div className="table-wrap" style={{ maxHeight: "70vh" }}>
            <table>
              <thead><tr><th>On</th><th>Id</th><th>Name</th><th>Category</th><th>Severity</th><th className="num">PL</th><th>Source</th></tr></thead>
              <tbody>
                {shown.map((r) => (
                  <tr key={r.id + r.source} className="clickable" onClick={() => setOpen(r)}>
                    <td onClick={(e) => e.stopPropagation()}>
                      {r.source === "engine" ? <span className="muted" title="Engine checks are always on">—</span> :
                        <input type="checkbox" aria-label={`Rule ${r.id} enabled`} checked={!disabled.has(r.id)} disabled={!can("OPERATOR")} onChange={() => toggle(r.id)} />}
                    </td>
                    <td className="mono">{r.id}</td>
                    <td>{r.name}</td>
                    <td><Badge>{r.category}</Badge></td>
                    <td><SeverityBadge severity={r.severity} /></td>
                    <td className="num">{r.paranoia || ""}</td>
                    <td className="muted">{r.source}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
      <SaveBar dirty={cfg.dirty} busy={cfg.busy} onPublish={async (c) => { const ok = await cfg.publish(c); if (ok) rules.reload(); return ok; }} onDiscard={cfg.discard} />
      {open && (
        <Modal title={`Rule ${open.id}`} onClose={() => setOpen(null)} wide>
          <dl className="kv">
            <dt>Name</dt><dd>{open.name}</dd>
            <dt>Category</dt><dd>{open.category}</dd>
            <dt>Severity</dt><dd><SeverityBadge severity={open.severity} /></dd>
            <dt>Paranoia level</dt><dd>{open.paranoia || "engine check"}</dd>
            {open.targets.length > 0 && <><dt>Inspects</dt><dd className="mono">{open.targets.join(", ")}</dd></>}
            {open.transforms.length > 0 && <><dt>Transforms</dt><dd className="mono">{open.transforms.join(" → ")}</dd></>}
            {open.tags.length > 0 && <><dt>Tags</dt><dd>{open.tags.join(", ")}</dd></>}
          </dl>
          {open.pattern && <><h3>Pattern</h3><pre>{open.pattern}</pre></>}
        </Modal>
      )}
      {validate && <Validate initial={cfg.saved?.customRules ?? ""} onClose={() => setValidate(false)} />}
    </Page>
  );
}

function Validate({ initial, onClose }: { initial: string; onClose: () => void }) {
  const [yaml, setYaml] = useState(initial);
  const [result, setResult] = useState<{ valid: boolean; error?: string; rules?: RuleView[] } | null>(null);
  return (
    <Modal title="Validate custom rules" onClose={onClose} wide>
      <textarea rows={16} spellCheck={false} value={yaml} onChange={(e) => setYaml(e.target.value)} />
      <div className="row" style={{ margin: "10px 0" }}>
        <button className="primary" onClick={async () => setResult(await api.post("/rules/validate", { yaml }))}>Validate</button>
        <span className="hint">Nothing is saved here; edit and publish under Policy → Custom rules.</span>
      </div>
      {result && (result.valid
        ? <div className="alert ok">Valid: {result.rules?.length ?? 0} rule(s){result.rules?.length ? ": " + result.rules.map((r) => r.id).join(", ") : ""}.</div>
        : <div className="alert error">{result.error}</div>)}
    </Modal>
  );
}
