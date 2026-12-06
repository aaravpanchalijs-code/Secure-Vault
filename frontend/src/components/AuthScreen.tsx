import { useState, type FormEvent } from "react";
import { request } from "../api";
import type { AccountSession } from "../types";

interface Props { onAuthenticated: (session: AccountSession) => void; }

export function AuthScreen({ onAuthenticated }: Props) {
  const [mode, setMode] = useState<"login" | "signup">("login");
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setMessage("");
    setBusy(true);
    const values = Object.fromEntries(new FormData(event.currentTarget));
    try {
      const session = await request<AccountSession>(`/auth/${mode}`, { method: "POST", body: JSON.stringify(values) });
      onAuthenticated(session);
    } catch (error) {
      setMessage(error instanceof Error ? error.message : "Could not sign in. Try again.");
    } finally { setBusy(false); }
  }

  return <section className="auth-layout">
    <aside className="auth-story">
      <a className="brand" href="/" aria-label="SecureVault home"><span className="brand-mark">S</span><span>securevault</span></a>
      <div className="story-copy">
        <p className="eyebrow">YOUR DIGITAL LIFE, IN ORDER</p>
        <h1>A quieter place for your most important logins.</h1>
        <p className="story-description">Your vault is encrypted in this browser. Your passphrase stays on your device.</p>
        <div className="trust-note"><span className="trust-icon">✳</span><span><strong>Private by design</strong><br />Vault contents are encrypted before they leave your device.</span></div>
      </div>
      <p className="story-footer">A thoughtful home for your credentials.</p>
    </aside>
    <section className="auth-panel">
      <div className="auth-card">
        <p className="eyebrow">{mode === "login" ? "WELCOME BACK" : "GET STARTED"}</p>
        <h2>{mode === "login" ? "Sign in to SecureVault" : "Create your account"}</h2>
        <p className="auth-subtitle">{mode === "login" ? "Use your account password to continue." : "Choose the password you’ll use to sign in."}</p>
        {message && <p className="form-message" role="alert">{message}</p>}
        <form className="stack-form" onSubmit={submit}>
          {mode === "signup" && <label className="field"><span>Username</span><input name="username" autoComplete="username" required minLength={3} maxLength={32} placeholder="Your name" /></label>}
          <label className="field"><span>Email address</span><input name="email" type="email" autoComplete="email" required maxLength={254} placeholder="you@example.com" /></label>
          <label className="field"><span>Account password</span><input name="password" type="password" autoComplete={mode === "login" ? "current-password" : "new-password"} required minLength={mode === "signup" ? 12 : 1} maxLength={1024} placeholder={mode === "signup" ? "At least 12 characters" : "Your account password"} /></label>
          <button className="button button-primary button-full" type="submit" disabled={busy}>{busy ? "Please wait…" : mode === "login" ? "Sign in" : "Create account"}<span aria-hidden="true">→</span></button>
        </form>
        <p className="auth-switch">{mode === "login" ? "New to SecureVault?" : "Already have an account?"} <button className="link-button" type="button" onClick={() => { setMode(mode === "login" ? "signup" : "login"); setMessage(""); }}>{mode === "login" ? "Create an account" : "Sign in"}</button></p>
        <div className="auth-footnote"><span className="mini-lock">▣</span> Your account password and vault passphrase are separate.</div>
      </div>
    </section>
  </section>;
}
