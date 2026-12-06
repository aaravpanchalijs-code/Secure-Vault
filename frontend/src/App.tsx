import { useCallback, useEffect, useState } from "react";
import { request } from "./api";
import { AuthScreen } from "./components/AuthScreen";
import { UnlockScreen } from "./components/UnlockScreen";
import { VaultScreen } from "./components/VaultScreen";
import type { AccountSession } from "./types";

export function App() {
  const [account, setAccount] = useState<AccountSession | null>(null);
  const [vaultKey, setVaultKey] = useState<CryptoKey | null>(null);
  const [toast, setToast] = useState<{ message: string; error: boolean } | null>(null);

  useEffect(() => {
    let active = true;
    void request<AccountSession>("/auth/session").then((session) => {
      if (active) setAccount(session);
    }).catch(() => {
      if (active) setAccount(null);
    });
    return () => { active = false; };
  }, []);

  const notify = useCallback((message: string, error = false) => setToast({ message, error }), []);

  useEffect(() => {
    if (!toast) return;
    const timer = setTimeout(() => setToast(null), 3200);
    return () => clearTimeout(timer);
  }, [toast]);

  useEffect(() => {
    if (!vaultKey) return;
    let idle: ReturnType<typeof setTimeout>;
    const reset = () => {
      clearTimeout(idle);
      idle = setTimeout(() => setVaultKey(null), 15 * 60 * 1000);
    };
    for (const eventName of ["pointerdown", "keydown", "touchstart"]) document.addEventListener(eventName, reset, { passive: true });
    reset();
    return () => {
      clearTimeout(idle);
      for (const eventName of ["pointerdown", "keydown", "touchstart"]) document.removeEventListener(eventName, reset);
    };
  }, [vaultKey]);

  async function signOut() {
    setVaultKey(null);
    await request("/auth/logout", { method: "POST" }).catch(() => {});
    setAccount(null);
  }

  function unlocked(key: CryptoKey, initialized: boolean) {
    setVaultKey(key);
    if (account) setAccount({ ...account, vault_initialized: initialized });
  }

  return <>
    {account === null ? <AuthScreen onAuthenticated={setAccount} /> : vaultKey === null ? <UnlockScreen account={account} onUnlocked={unlocked} onSignOut={() => void signOut()} /> : <VaultScreen username={account.user.username} email={account.user.email} keyMaterial={vaultKey} onLock={() => setVaultKey(null)} onSignOut={() => void signOut()} notify={notify} />}
    {toast && <div className={`toast toast-visible${toast.error ? " toast-error" : ""}`} role="status">{toast.message}<button type="button" aria-label="Dismiss notification" onClick={() => setToast(null)}>×</button></div>}
  </>;
}
