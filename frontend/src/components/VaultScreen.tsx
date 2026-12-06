import { useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import { request } from "../api";
import { decryptItem, encryptItem } from "../crypto";
import type { EncryptedItem, VaultItem } from "../types";

interface Props {
  username: string;
  email: string;
  keyMaterial: CryptoKey;
  onLock: () => void;
  onSignOut: () => void;
  notify: (message: string, error?: boolean) => void;
}

interface Draft { title: string; website: string; username: string; password: string; notes: string; }
const emptyDraft: Draft = { title: "", website: "", username: "", password: "", notes: "" };

export function VaultScreen({ username, email, keyMaterial, onLock, onSignOut, notify }: Props) {
  const [items, setItems] = useState<VaultItem[]>([]);
  const [query, setQuery] = useState("");
  const [revealed, setRevealed] = useState<Set<string>>(() => new Set());
  const [dialogOpen, setDialogOpen] = useState(false);
  const [draft, setDraft] = useState<Draft>(emptyDraft);
  const [editingID, setEditingID] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState("");
  const dialogRef = useRef<HTMLDialogElement>(null);

  useEffect(() => {
    let active = true;
    void request<EncryptedItem[]>("/vault/items").then(async (encryptedItems) => {
      const values = await Promise.all(encryptedItems.map(async (item) => {
        try { return await decryptItem(keyMaterial, item); }
        catch { return { id: item.id, title: "", website: "", username: "", password: "", notes: "", corrupted: true, updated_at: item.updated_at }; }
      }));
      if (active) { setItems(values); setLoadError(""); setLoading(false); }
    }).catch((error: unknown) => {
      if (active) { setLoadError(error instanceof Error ? error.message : "Could not load your vault."); setLoading(false); }
    });
    return () => { active = false; };
  }, [keyMaterial]);

  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;
    if (dialogOpen && !dialog.open) dialog.showModal();
    else if (!dialogOpen && dialog.open) dialog.close();
  }, [dialogOpen]);

  const visibleItems = useMemo(() => {
    const normalized = query.trim().toLowerCase();
    if (!normalized) return items;
    return items.filter((item) => item.corrupted || [item.title, item.website, item.username].some((value) => value.toLowerCase().includes(normalized)));
  }, [items, query]);

  function openNewItem() {
    setEditingID(null);
    setDraft({ ...emptyDraft });
    setDialogOpen(true);
  }

  function editItem(item: VaultItem) {
    setEditingID(item.id);
    setDraft({ title: item.title, website: item.website, username: item.username, password: item.password, notes: item.notes });
    setDialogOpen(true);
  }

  function closeDialog() {
    setDialogOpen(false);
    setDraft({ ...emptyDraft });
  }

  async function saveItem(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);
    const wasEditing = editingID !== null;
    const id = editingID || crypto.randomUUID();
    try {
      const payload = await encryptItem(keyMaterial, { ...draft, id });
      await request(wasEditing ? `/vault/items/${id}` : "/vault/items", {
        method: wasEditing ? "PUT" : "POST", body: JSON.stringify(payload),
      });
      const encryptedItems = await request<EncryptedItem[]>("/vault/items");
      const updated = await Promise.all(encryptedItems.map(async (item) => {
        try { return await decryptItem(keyMaterial, item); }
        catch { return { id: item.id, title: "", website: "", username: "", password: "", notes: "", corrupted: true, updated_at: item.updated_at }; }
      }));
      setItems(updated);
      closeDialog();
      notify(wasEditing ? "Login updated." : "Login saved to your vault.");
    } catch (error) {
      notify(error instanceof Error ? error.message : "Could not save this login.", true);
    } finally { setBusy(false); }
  }

  async function deleteItem(id: string) {
    if (!window.confirm("Delete this login from your vault? This cannot be undone.")) return;
    try {
      await request(`/vault/items/${id}`, { method: "DELETE" });
      setItems((current) => current.filter((item) => item.id !== id));
      notify("Login deleted.");
    } catch (error) { notify(error instanceof Error ? error.message : "Could not delete this login.", true); }
  }

  function toggleReveal(id: string) {
    setRevealed((current) => {
      const next = new Set(current);
      if (next.has(id)) next.delete(id); else next.add(id);
      return next;
    });
  }

  async function copyPassword(password: string) {
    try { await navigator.clipboard.writeText(password); notify("Password copied. Clear your clipboard when you’re done."); }
    catch { notify("Clipboard access is unavailable in this browser.", true); }
  }

  return <div className="app-shell">
    <aside className="sidebar">
      <a className="brand" href="/" aria-label="SecureVault home"><span className="brand-mark">S</span><span>securevault</span></a>
      <p className="sidebar-label">WORKSPACE</p>
      <div className="nav-item nav-item-active"><span className="nav-icon">▦</span>All items<span className="nav-count">{items.length}</span></div>
      <div className="sidebar-bottom">
        <div className="sidebar-encryption"><span>◈</span><div><strong>Vault encrypted</strong><small>Unlocked on this device</small></div></div>
        <button className="sidebar-link" type="button" onClick={onLock}>Lock vault</button>
        <button className="sidebar-link" type="button" onClick={onSignOut}>Sign out</button>
      </div>
    </aside>
    <main className="workspace">
      <header className="topbar">
        <div className="mobile-brand"><span className="brand-mark">S</span><span>securevault</span></div>
        <div className="topbar-right"><span className="secure-indicator"><i />Private session</span><button className="avatar" type="button" onClick={() => notify(`Signed in as ${email}`)} aria-label={`Signed in as ${username}`}>{username.slice(0, 1).toUpperCase()}</button></div>
      </header>
      <section className="content-wrap">
        <div className="page-heading"><div><p className="eyebrow">YOUR PERSONAL SPACE</p><h1>Your vault</h1><p className="page-subtitle">A clear view of the logins you’ve saved.</p></div><button className="button button-primary" type="button" onClick={openNewItem}><span className="plus">＋</span> Add login</button></div>
        <section className="vault-summary"><div className="summary-icon">◈</div><div><strong>{items.length} {items.length === 1 ? "login" : "logins"} saved</strong><p>Encrypted in your browser before storage</p></div><div className="summary-right"><span className="summary-dot" /> AES-256-GCM</div></section>
        <div className="list-toolbar"><div><h2>Saved logins</h2><p>Only you can read the details inside.</p></div><label className="search-field"><span aria-hidden="true">⌕</span><input type="search" value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Search your vault" aria-label="Search your vault" /><kbd>⌘ K</kbd></label></div>
        {loadError && <p className="form-message" role="alert">{loadError} <button className="link-button" type="button" onClick={onSignOut}>Sign in again</button></p>}
        <div className="item-list">
          {loading ? <div className="no-results">Unlocking your saved logins…</div> : null}
          {!loading && items.length === 0 && !loadError ? <section className="empty-state"><div className="empty-icon">◈</div><h3>Your vault is ready</h3><p>Add your first login to keep it private and close at hand.</p><button className="button button-primary" type="button" onClick={openNewItem}>Add your first login</button></section> : null}
          {!loading && items.length > 0 && visibleItems.length === 0 ? <div className="no-results">No logins match that search.</div> : null}
          {visibleItems.map((item) => item.corrupted ? <article className="item-card item-card-warning" key={item.id}><div className="item-monogram item-monogram-warning">!</div><div className="item-details"><h3>Could not decrypt this item</h3><p className="item-secondary">Its contents may be damaged or use an older encryption format.</p></div><button className="text-button text-danger" type="button" onClick={() => void deleteItem(item.id)}>Delete</button></article> : <article className="item-card" key={item.id}>
            <div className="item-monogram">{(item.title || item.website || "?").trim().charAt(0).toUpperCase() || "?"}</div>
            <div className="item-details"><h3>{item.title || "Untitled login"}</h3><p className="item-secondary">{safeHost(item.website) || "No website added"}</p><p className="item-username">{item.username || "No username added"}</p><div className="item-password-row"><span className="item-secret">{revealed.has(item.id) ? item.password : "••••••••••••"}</span><button className="text-button" type="button" onClick={() => toggleReveal(item.id)}>{revealed.has(item.id) ? "Hide" : "Show"}</button></div>{item.notes && <p className="item-notes">{item.notes}</p>}</div>
            <div className="item-actions"><button className="icon-action" type="button" onClick={() => void copyPassword(item.password)}>Copy</button><button className="icon-action" type="button" onClick={() => editItem(item)}>Edit</button><button className="icon-action icon-action-danger" type="button" onClick={() => void deleteItem(item.id)}>Delete</button></div>
          </article>)}
        </div>
        <footer className="workspace-footer"><span>Client-side encrypted vault</span><span>Vault passphrase is never sent to the server</span></footer>
      </section>
    </main>

    <dialog className="dialog" ref={dialogRef} onCancel={(event) => { event.preventDefault(); closeDialog(); }} onClose={closeDialog} onClick={(event) => { if (event.target === dialogRef.current) closeDialog(); }}>
      <form className="dialog-card" onSubmit={(event) => void saveItem(event)}>
        <div className="dialog-heading"><div><p className="eyebrow">VAULT ITEM</p><h2>{editingID ? "Edit login" : "Add a login"}</h2></div><button className="icon-button" type="button" onClick={closeDialog} aria-label="Close dialog">×</button></div>
        <label className="field"><span>Title</span><input value={draft.title} onChange={(event) => setDraft({ ...draft, title: event.target.value })} autoComplete="off" maxLength={120} required placeholder="Personal email" /></label>
        <label className="field"><span>Website</span><input value={draft.website} onChange={(event) => setDraft({ ...draft, website: event.target.value })} autoComplete="url" maxLength={2048} placeholder="https://example.com" /></label>
        <label className="field"><span>Username or email</span><input value={draft.username} onChange={(event) => setDraft({ ...draft, username: event.target.value })} autoComplete="off" maxLength={320} placeholder="you@example.com" /></label>
        <label className="field"><span>Password</span><div className="password-input"><input value={draft.password} onChange={(event) => setDraft({ ...draft, password: event.target.value })} autoComplete="new-password" maxLength={2048} required /><button className="text-button" type="button" onClick={() => setDraft({ ...draft, password: generatePassword() })}>Generate</button></div></label>
        <label className="field"><span>Notes <small>Optional</small></span><textarea value={draft.notes} onChange={(event) => setDraft({ ...draft, notes: event.target.value })} rows={3} maxLength={10000} placeholder="Anything you want to remember" /></label>
        <div className="dialog-actions"><button className="button button-quiet" type="button" onClick={closeDialog}>Cancel</button><button className="button button-primary" type="submit" disabled={busy}>{busy ? "Encrypting…" : editingID ? "Save changes" : "Save item"}</button></div>
      </form>
    </dialog>
  </div>;
}

function safeHost(value: string) {
  if (!value) return "";
  try { return new URL(value.includes("://") ? value : `https://${value}`).hostname; }
  catch { return value; }
}

function generatePassword(length = 24) {
  const chars = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*()-_=+";
  const limit = Math.floor(256 / chars.length) * chars.length;
  let result = "";
  while (result.length < length) {
    for (const value of crypto.getRandomValues(new Uint8Array(length))) {
      if (value < limit) result += chars[value % chars.length];
      if (result.length === length) break;
    }
  }
  return result;
}
