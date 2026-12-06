import { useState, type FormEvent } from "react";
import { request } from "../api";
import { importVaultKey, makeKeyCheck, verifyKeyCheck } from "../crypto";
import type { AccountSession } from "../types";

interface Props {
  account: AccountSession;
  onUnlocked: (key: CryptoKey, initialized: boolean) => void;
  onSignOut: () => void;
}

export function UnlockScreen({ account, onUnlocked, onSignOut }: Props) {
  const setup = !account.vault_initialized;
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setMessage("");
    setBusy(true);
    const form = event.currentTarget;
    const values = Object.fromEntries(new FormData(form));
    if (typeof values.passphrase !== "string" || values.passphrase.length < 12) {
      setMessage("Use a passphrase with at least 12 characters."); setBusy(false); return;
    }
    if (setup && values.passphrase !== values.confirm) {
      setMessage("Those passphrases don’t match."); setBusy(false); return;
    }
    try {
      const key = await importVaultKey(values.passphrase, account.vault_salt, account.kdf_version);
      form.reset();
      let initialized = account.vault_initialized;
      if (setup) {
        await request("/vault/key-check", { method: "PUT", body: JSON.stringify({ ...await makeKeyCheck(key), crypto_version: 1 }) });
        initialized = true;
      } else {
        const check = await request<{ ciphertext: string; nonce: string }>("/vault/key-check");
        if (!await verifyKeyCheck(key, { ...check, id: "key-check", crypto_version: 1 })) throw new Error("That passphrase didn’t unlock this vault.");
      }
      onUnlocked(key, initialized);
    } catch (error) {
      form.reset();
      setMessage(setup && account.vault_initialized ? "Your vault is set up. Enter your passphrase to unlock it." : setup ? (error instanceof Error ? error.message : "Could not set up your vault.") : "That passphrase didn’t unlock this vault. Try again.");
    } finally { setBusy(false); }
  }

  return <section className="unlock-layout">
    <a className="brand brand-dark" href="/" aria-label="SecureVault home"><span className="brand-mark">S</span><span>securevault</span></a>
    <div className="unlock-card">
      <div className="vault-emblem">{setup ? "✳" : "⌑"}</div>
      <p className="eyebrow">{setup ? "ONE LAST STEP" : `WELCOME BACK, ${account.user.username.toUpperCase()}`}</p>
      <h1>{setup ? "Set up your private vault" : "Unlock your vault"}</h1>
      <p className="unlock-description">{setup ? "Create a vault passphrase. It encrypts your items in this browser and is never sent to SecureVault." : "Enter your vault passphrase to decrypt your items on this device."}</p>
      <form className="stack-form" onSubmit={submit}>
        <label className="field"><span>Vault passphrase</span><input name="passphrase" type="password" autoComplete={setup ? "new-password" : "current-password"} minLength={12} maxLength={1024} required placeholder="At least 12 characters" /></label>
        {setup && <label className="field"><span>Confirm passphrase</span><input name="confirm" type="password" autoComplete="new-password" minLength={12} maxLength={1024} required placeholder="Enter it once more" /></label>}
        {message && <p className="form-error" role="alert">{message}</p>}
        <button className="button button-primary button-full" type="submit" disabled={busy}>{busy ? "Preparing your vault…" : setup ? "Create private vault" : "Unlock vault"}<span aria-hidden="true">→</span></button>
      </form>
      <p className="privacy-callout"><span>◈</span> SecureVault cannot reset or recover this passphrase. Keep it somewhere safe.</p>
      <button className="link-button signout-link" type="button" onClick={onSignOut}>Use a different account</button>
    </div>
    <p className="unlock-footer">Encrypted on your device · Stored as ciphertext</p>
  </section>;
}
