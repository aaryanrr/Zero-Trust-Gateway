import { FormEvent, useState } from "react";
import { api } from "../api";
import { useAuth } from "../auth";
import { Card, ErrorBox, Field, Page, useAction } from "../components/ui";
import type { Me } from "../types";

export default function Account() {
  const { me, refresh } = useAuth();
  const [current, setCurrent] = useState("");
  const [next1, setNext1] = useState("");
  const [next2, setNext2] = useState("");
  const [done, setDone] = useState(false);
  const { run, busy, error, setError } = useAction();

  async function submit(e: FormEvent) {
    e.preventDefault();
    setDone(false);
    if (next1 !== next2) { setError("The new passwords do not match"); return; }
    const m = await run(() => api.post<Me>("/auth/password", { currentPassword: current, newPassword: next1 }));
    if (m) { refresh(m); setDone(true); setCurrent(""); setNext1(""); setNext2(""); }
  }

  return (
    <Page title="Account">
      <div className="grid-2">
        <Card title="Profile">
          <dl className="kv"><dt>Username</dt><dd>{me.username}</dd><dt>Role</dt><dd>{me.role}</dd><dt>Two-factor</dt><dd>enabled</dd></dl>
          <p className="hint">Lost your authenticator? Ask an admin to reset two-factor for your account.</p>
        </Card>
        <Card title="Change password">
          <form onSubmit={submit}>
            <ErrorBox error={error} />
            {done && <div className="alert ok">Password changed. Your other sessions were signed out.</div>}
            <Field label="Current password"><input type="password" autoComplete="current-password" value={current} onChange={(e) => setCurrent(e.target.value)} required /></Field>
            <Field label="New password" hint="At least 12 characters."><input type="password" autoComplete="new-password" minLength={12} value={next1} onChange={(e) => setNext1(e.target.value)} required /></Field>
            <Field label="Repeat new password"><input type="password" autoComplete="new-password" minLength={12} value={next2} onChange={(e) => setNext2(e.target.value)} required /></Field>
            <button className="primary" disabled={busy}>Change password</button>
          </form>
        </Card>
      </div>
    </Page>
  );
}
