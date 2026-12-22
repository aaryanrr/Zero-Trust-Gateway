import { FormEvent, useState } from "react";
import { api } from "../api";
import { useAuth } from "../auth";
import { Badge, Card, ErrorBox, Field, Loading, Modal, Page, useAction, useLoad } from "../components/ui";
import { ago } from "../format";
import type { Role, UserView } from "../types";

const ROLES: { role: Role; text: string }[] = [
  { role: "VIEWER", text: "read everything except users and audit" },
  { role: "OPERATOR", text: "also change policy, IP lists and bans" },
  { role: "ADMIN", text: "also manage users and read the audit log" },
];

export default function Users() {
  const { me } = useAuth();
  const users = useLoad(() => api.get<UserView[]>("/users"), []);
  const [adding, setAdding] = useState(false);
  const [resetFor, setResetFor] = useState<UserView | null>(null);
  const { run, busy, error } = useAction();

  async function act(fn: () => Promise<unknown>) {
    if (await run(fn)) users.reload();
  }

  return (
    <Page title="Users" actions={<button className="primary" onClick={() => setAdding(true)}>Add user</button>}>
      <ErrorBox error={users.error ?? error} />
      <Card>
        {!users.data ? <Loading /> : (
          <div className="table-wrap">
            <table>
              <thead><tr><th>User</th><th>Role</th><th>Status</th><th>Two-factor</th><th>Last sign-in</th><th /></tr></thead>
              <tbody>
                {users.data.map((u) => (
                  <tr key={u.id}>
                    <td><strong>{u.username}</strong>{u.username === me.username && <span className="muted"> (you)</span>}</td>
                    <td>
                      <select value={u.role} disabled={busy || u.username === me.username} aria-label={`Role of ${u.username}`}
                        onChange={(e) => act(() => api.put(`/users/${u.id}`, { role: e.target.value }))}>
                        {ROLES.map((r) => <option key={r.role}>{r.role}</option>)}
                      </select>
                    </td>
                    <td>
                      {!u.enabled ? <Badge tone="critical">disabled</Badge> : u.locked ? <Badge tone="warning">locked</Badge> : <Badge tone="good">active</Badge>}
                      {u.mustChangePassword && <> <Badge>must change password</Badge></>}
                    </td>
                    <td>{u.totpEnrolled ? "enrolled" : <span className="muted">at next sign-in</span>}</td>
                    <td className="muted">{ago(u.lastLoginAt)}</td>
                    <td className="row">
                      {u.username !== me.username && (
                        <>
                          <button className="small" disabled={busy} onClick={() => act(() => api.put(`/users/${u.id}`, { enabled: !u.enabled }))}>{u.enabled ? "Disable" : "Enable"}</button>
                          <button className="small" disabled={busy} onClick={() => setResetFor(u)}>Reset password</button>
                          <button className="small" disabled={busy || !u.totpEnrolled} onClick={() => confirm(`Reset two-factor for ${u.username}? They will enrol again at next sign-in.`) && act(() => api.post(`/users/${u.id}/reset-totp`))}>Reset 2FA</button>
                          <button className="small danger" disabled={busy} onClick={() => confirm(`Delete ${u.username}?`) && act(() => api.del(`/users/${u.id}`))}>Delete</button>
                        </>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
      <p className="hint">Changing a user's role, status or password signs them out everywhere.</p>
      {adding && <AddUser onClose={() => setAdding(false)} onDone={() => { setAdding(false); users.reload(); }} />}
      {resetFor && <ResetPassword user={resetFor} onClose={() => setResetFor(null)} />}
    </Page>
  );
}

function AddUser({ onClose, onDone }: { onClose: () => void; onDone: () => void }) {
  const [username, setUsername] = useState("");
  const [role, setRole] = useState<Role>("VIEWER");
  const [password, setPassword] = useState("");
  const { run, busy, error } = useAction();
  async function submit(e: FormEvent) {
    e.preventDefault();
    if (await run(() => api.post("/users", { username, role, password }))) onDone();
  }
  return (
    <Modal title="Add user" onClose={onClose}>
      <form onSubmit={submit}>
        <ErrorBox error={error} />
        <Field label="Username"><input value={username} onChange={(e) => setUsername(e.target.value)} required autoFocus /></Field>
        <Field label="Role">
          <select value={role} onChange={(e) => setRole(e.target.value as Role)}>{ROLES.map((r) => <option key={r.role} value={r.role}>{r.role} – {r.text}</option>)}</select>
        </Field>
        <Field label="Temporary password" hint="At least 12 characters. They must change it and set up two-factor at first sign-in.">
          <input type="text" value={password} onChange={(e) => setPassword(e.target.value)} minLength={12} required autoComplete="off" />
        </Field>
        <button className="primary" disabled={busy}>Create</button>
      </form>
    </Modal>
  );
}

function ResetPassword({ user, onClose }: { user: UserView; onClose: () => void }) {
  const [password, setPassword] = useState("");
  const [done, setDone] = useState(false);
  const { run, busy, error } = useAction();
  async function submit(e: FormEvent) {
    e.preventDefault();
    if (await run(() => api.post(`/users/${user.id}/reset-password`, { password }))) setDone(true);
  }
  return (
    <Modal title={`Reset password for ${user.username}`} onClose={onClose}>
      {done ? <><div className="alert ok">Password reset. {user.username} must change it at next sign-in.</div><button onClick={onClose}>Close</button></> : (
        <form onSubmit={submit}>
          <ErrorBox error={error} />
          <Field label="Temporary password" hint="Share it over a safe channel."><input type="text" value={password} onChange={(e) => setPassword(e.target.value)} minLength={12} required autoFocus autoComplete="off" /></Field>
          <button className="primary" disabled={busy}>Reset</button>
        </form>
      )}
    </Modal>
  );
}
