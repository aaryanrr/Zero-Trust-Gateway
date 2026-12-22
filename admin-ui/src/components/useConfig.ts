import { useEffect, useState } from "react";
import { api } from "../api";
import type { LiveConfig } from "../types";

/** The live config plus an editable draft; publish() saves the draft as the next version. */
export function useConfig() {
  const [saved, setSaved] = useState<LiveConfig | null>(null);
  const [draft, setDraft] = useState<LiveConfig | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<string | null>(null);

  async function reload() {
    try {
      const c = await api.get<LiveConfig>("/config");
      setSaved(c);
      setDraft(structuredClone(c));
      setError(null);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }

  useEffect(() => {
    reload();
  }, []);

  const dirty = !!saved && !!draft && JSON.stringify(saved) !== JSON.stringify(draft);

  async function publish(comment: string, override?: LiveConfig) {
    const config = override ?? draft;
    if (!config || !saved) return false;
    setBusy(true);
    setError(null);
    setMessage(null);
    try {
      const c = await api.put<LiveConfig>("/config", { config, baseVersion: saved.version, comment: comment || null });
      setSaved(c);
      setDraft(structuredClone(c));
      setMessage(`Published version ${c.version}. Gateways apply it within seconds.`);
      return true;
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
      return false;
    } finally {
      setBusy(false);
    }
  }

  function update(change: (c: LiveConfig) => void) {
    setDraft((d) => {
      if (!d) return d;
      const next = structuredClone(d);
      change(next);
      return next;
    });
  }

  return { saved, draft, update, dirty, publish, reload, discard: () => saved && setDraft(structuredClone(saved)), error, busy, message };
}
