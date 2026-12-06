importScripts("/wasm_exec.js");

let runtimePromise;

async function startRuntime() {
  const go = new Go();
  const response = await fetch("/argon2.wasm");
  if (!response.ok) throw new Error("Could not load the vault key derivation module.");
  const bytes = await response.arrayBuffer();
  const module = await WebAssembly.instantiate(bytes, go.importObject);
  go.run(module.instance).catch(() => {});
  await new Promise((resolve, reject) => {
    const started = Date.now();
    const timer = setInterval(() => {
      if (typeof self.deriveVaultKey === "function") {
        clearInterval(timer);
        resolve();
      } else if (Date.now() - started > 10000) {
        clearInterval(timer);
        reject(new Error("Could not initialize the vault key derivation module."));
      }
    }, 10);
  });
}

self.onmessage = async ({ data }) => {
  try {
    runtimePromise ??= startRuntime();
    await runtimePromise;
    const key = self.deriveVaultKey(data.passphrase, data.salt);
    if (!key) throw new Error("The vault passphrase could not be processed.");
    self.postMessage({ id: data.id, key });
  } catch (error) {
    self.postMessage({ id: data.id, error: error.message || "Could not unlock the vault." });
  }
};
