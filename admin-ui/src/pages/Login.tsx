import { FormEvent, useEffect, useState } from "react";
import QRCode from "qrcode";
import { api, setCsrf } from "../api";
import { ErrorBox, Field, useAction } from "../components/ui";
import type { Me } from "../types";

type Step = "password" | "totp" | "setup" | "change";

/** Password → TOTP (or enrolment on first sign-in) → forced password change if required. */
export default function Login({ onSignedIn, forcePasswordChange }: { onSignedIn: (me: Me) => void; forcePasswordChange?: boolean }) {
  const [step, setStep] = useState<Step>(forcePasswordChange ? "change" : "password");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [setup, setSetup] = useState<{ secret: string; svg: string } | null>(null);
  const [next1, setNext1] = useState("");
  const [next2, setNext2] = useState("");
  const { run, busy, error, setError } = useAction();

  useEffect(() => {
    if (step !== "setup" || setup) return;
    run(async () => {
      const s = await api.get<{ secret: string; otpauthUri: string }>("/auth/totp/setup");
      // Rendered locally: the secret never leaves the browser.
      const svg = await QRCode.toString(s.otpauthUri, { type: "svg", margin: 1, errorCorrectionLevel: "M" });
      setSetup({ secret: s.secret, svg });
    });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [step]);

  function finish(me: Me) {
    if (me.mustChangePassword) {
      // First sign-in: the password typed above is the current one.
      setStep("change");
      setError(null);
      return;
    }
    onSignedIn(me);
  }

  async function submit(e: FormEvent) {
    e.preventDefault();
    if (step === "password") {
      const r = await run(() => api.post<{ next: string; csrfToken: string }>("/auth/login", { username, password }));
      if (r) {
        setCsrf(r.csrfToken);
        setStep(r.next === "TOTP_SETUP" ? "setup" : "totp");
      }
    } else if (step === "totp" || step === "setup") {
      const path = step === "setup" ? "/auth/totp/setup" : "/auth/totp";
      const me = await run(() => api.post<Me>(path, { code: code.replace(/\s/g, "") }));
      if (me) finish(me);
      else setCode("");
    } else {
      if (next1 !== next2) {
        setError("The new passwords do not match");
        return;
      }
      const me = await run(() => api.post<Me>("/auth/password", { currentPassword: password, newPassword: next1 }));
      if (me) onSignedIn(me);
    }
  }

  return (
    <div className="login">
      <form className="card" onSubmit={submit}>
        <div className="brand"><img src="/favicon.svg" alt="" />Zero Trust Gateway</div>
        <ErrorBox error={error} />
        {step === "password" && (
          <>
            <Field label="Username">
              <input autoFocus autoComplete="username" value={username} onChange={(e) => setUsername(e.target.value)} required />
            </Field>
            <Field label="Password">
              <input type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} required />
            </Field>
            <button className="primary" disabled={busy} style={{ width: "100%" }}>Continue</button>
          </>
        )}
        {step === "totp" && (
          <>
            <p className="muted">Enter the 6-digit code from your authenticator app.</p>
            <Field label="Code">
              <input className="code-input" autoFocus inputMode="numeric" autoComplete="one-time-code" maxLength={7}
                value={code} onChange={(e) => setCode(e.target.value)} required />
            </Field>
            <button className="primary" disabled={busy} style={{ width: "100%" }}>Sign in</button>
          </>
        )}
        {step === "setup" && (
          <>
            <p className="muted">Two-factor authentication is required. Scan this code with an authenticator app
              (Google Authenticator, 1Password, Aegis…), then enter the code it shows.</p>
            {setup ? (
              <>
                <div className="qr" dangerouslySetInnerHTML={{ __html: setup.svg }} />
                <p className="hint secret">Or enter this key: <code>{setup.secret.match(/.{1,4}/g)?.join(" ")}</code></p>
              </>
            ) : <div className="empty">Generating…</div>}
            <Field label="Code">
              <input className="code-input" inputMode="numeric" autoComplete="one-time-code" maxLength={7}
                value={code} onChange={(e) => setCode(e.target.value)} required />
            </Field>
            <button className="primary" disabled={busy || !setup} style={{ width: "100%" }}>Enable and sign in</button>
          </>
        )}
        {step === "change" && (
          <>
            <p className="muted">Choose a new password (at least 12 characters, not containing your username).</p>
            {forcePasswordChange && (
              <Field label="Current password">
                <input type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} required />
              </Field>
            )}
            <Field label="New password">
              <input type="password" autoComplete="new-password" minLength={12} value={next1} onChange={(e) => setNext1(e.target.value)} required autoFocus={!forcePasswordChange} />
            </Field>
            <Field label="Repeat new password">
              <input type="password" autoComplete="new-password" minLength={12} value={next2} onChange={(e) => setNext2(e.target.value)} required />
            </Field>
            <button className="primary" disabled={busy} style={{ width: "100%" }}>Change password</button>
          </>
        )}
        {step !== "password" && step !== "change" && (
          <p style={{ textAlign: "center", marginBottom: 0 }}>
            <button type="button" className="ghost small" onClick={() => { api.post("/auth/logout").catch(() => {}); setStep("password"); setCode(""); setSetup(null); }}>Start over</button>
          </p>
        )}
      </form>
    </div>
  );
}
