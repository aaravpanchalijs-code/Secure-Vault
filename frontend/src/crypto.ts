import type { EncryptedItem, VaultItem } from "./types";

const encoder = new TextEncoder();

export function deriveKey(passphrase: string, salt: string, version: number): Promise<Uint8Array> {
  if (version !== 1) return Promise.reject(new Error("This vault uses an unsupported key format."));
  return new Promise((resolve, reject) => {
    const worker = new Worker("/argon2-worker.js");
    const id = crypto.randomUUID();
    worker.onmessage = ({ data }: MessageEvent<{ id: string; key?: string; error?: string }>) => {
      worker.terminate();
      if (data.id !== id) return reject(new Error("Could not derive the vault key."));
      if (data.error || !data.key) return reject(new Error(data.error || "Could not unlock the vault."));
      resolve(decodeBase64URL(data.key));
    };
    worker.onerror = () => {
      worker.terminate();
      reject(new Error("Could not initialize private vault encryption."));
    };
    worker.postMessage({ id, passphrase, salt });
  });
}

export async function importVaultKey(passphrase: string, salt: string, version: number): Promise<CryptoKey> {
  const rawKey = await deriveKey(passphrase, salt, version);
  try {
    return await crypto.subtle.importKey("raw", rawKey.buffer as ArrayBuffer, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
  } finally {
    rawKey.fill(0);
  }
}

export async function encryptText(key: CryptoKey, value: string, additionalData: string) {
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: encoder.encode(additionalData), tagLength: 128 }, key, encoder.encode(value));
  return { ciphertext: encodeBase64(new Uint8Array(ciphertext)), nonce: encodeBase64(nonce) };
}

export async function decryptText(key: CryptoKey, item: Pick<EncryptedItem, "ciphertext" | "nonce">, additionalData: string) {
  const plaintext = await crypto.subtle.decrypt({ name: "AES-GCM", iv: decodeBase64(item.nonce), additionalData: encoder.encode(additionalData), tagLength: 128 }, key, decodeBase64(item.ciphertext));
  return new TextDecoder().decode(plaintext);
}

export async function encryptItem(key: CryptoKey, item: Omit<VaultItem, "corrupted" | "updated_at">): Promise<EncryptedItem> {
  const encrypted = await encryptText(key, JSON.stringify({
    title: item.title,
    website: item.website,
    username: item.username,
    password: item.password,
    notes: item.notes,
  }), `securevault:item:v1:${item.id}`);
  return { id: item.id, ...encrypted, crypto_version: 1 };
}

export async function decryptItem(key: CryptoKey, item: EncryptedItem): Promise<VaultItem> {
  if (item.crypto_version !== 1) throw new Error("Unsupported item version.");
  const value = JSON.parse(await decryptText(key, item, `securevault:item:v1:${item.id}`)) as Omit<VaultItem, "id">;
  return { ...value, id: item.id, updated_at: item.updated_at };
}

export async function makeKeyCheck(key: CryptoKey) {
  return encryptText(key, "securevault-vault-check-v1", "securevault:key-check:v1");
}

export async function verifyKeyCheck(key: CryptoKey, check: EncryptedItem) {
  return (await decryptText(key, check, "securevault:key-check:v1")) === "securevault-vault-check-v1";
}

function encodeBase64(value: Uint8Array) {
  let binary = "";
  for (const byte of value) binary += String.fromCharCode(byte);
  return btoa(binary);
}

function decodeBase64(value: string) {
  return Uint8Array.from(atob(value), (character) => character.charCodeAt(0));
}

function decodeBase64URL(value: string) {
  const padded = value.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(value.length / 4) * 4, "=");
  return decodeBase64(padded);
}
