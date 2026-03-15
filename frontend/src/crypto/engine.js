const enc = new TextEncoder();
const dec = new TextDecoder();

export const bufToB64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)));
export const b64ToBuf = (b64) => Uint8Array.from(atob(b64), c => c.charCodeAt(0));

const PBKDF2_ITERATIONS = 600000;
const PBKDF2_HASH = "SHA-256";
const HKDF_HASH = "SHA-256";
const EMPTY_HKDF_SALT = new Uint8Array();

async function deriveRootSecret(password, saltBuf) {
  const baseKey = await window.crypto.subtle.importKey(
    "raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]
  );

  return window.crypto.subtle.deriveBits(
    { name: "PBKDF2", salt: saltBuf, iterations: PBKDF2_ITERATIONS, hash: PBKDF2_HASH },
    baseKey,
    256
  );
}

async function deriveScopedKeyMaterial(rootSecret, infoLabel, usage) {
  const rootKey = await window.crypto.subtle.importKey(
    "raw",
    rootSecret,
    "HKDF",
    false,
    usage === "bits" ? ["deriveBits"] : ["deriveKey"]
  );

  const params = {
    name: "HKDF",
    hash: HKDF_HASH,
    salt: EMPTY_HKDF_SALT,
    info: enc.encode(infoLabel),
  };

  if (usage === "bits") {
    return window.crypto.subtle.deriveBits(params, rootKey, 256);
  }

  return window.crypto.subtle.deriveKey(
    params,
    rootKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

// Derive the Storage Key from password + salt
export async function deriveStorageKey(password, saltBuf) {
  const rootSecret = await deriveRootSecret(password, saltBuf);
  return deriveScopedKeyMaterial(rootSecret, "storage-v1", "key");
}

// Encrypt any data (JSON or Key) with a given CryptoKey
export async function encryptData(dataBuf, key) {
  const iv = window.crypto.getRandomValues(new Uint8Array(12));
  const encrypted = await window.crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, dataBuf);
  const combined = new Uint8Array(iv.length + encrypted.byteLength);
  combined.set(iv);
  combined.set(new Uint8Array(encrypted), iv.length);
  return bufToB64(combined);
}

// Decrypt a B64 string with a given CryptoKey
export async function decryptData(b64Data, key) {
  const combined = b64ToBuf(b64Data);
  const iv = combined.slice(0, 12);
  const ciphertext = combined.slice(12);
  const decryptedBuf = await window.crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, ciphertext);
  return decryptedBuf;
}

/**
 * Derives the "Auth Hash" sent to the backend. 
 * This ensures the server never sees the raw password.
 */
export async function deriveAuthHash(password, saltBuf) {
  const rootSecret = await deriveRootSecret(password, saltBuf);
  const authDerivedBits = await deriveScopedKeyMaterial(rootSecret, "auth-v1", "bits");

  return bufToB64(new Uint8Array(authDerivedBits));
}

/**
 * Generates a new random Master Key and wraps (encrypts) it 
 * using the provided Storage Key.
 */
export async function generateAndWrapMasterKey(storageKey) {
  // 1. Generate a new random 256-bit Master Key
  const masterKeyRaw = window.crypto.getRandomValues(new Uint8Array(32));

  // 2. Encrypt (Wrap) the Master Key using the Storage Key
  const iv = window.crypto.getRandomValues(new Uint8Array(12));
  const encryptedMasterKey = await window.crypto.subtle.encrypt(
    { name: "AES-GCM", iv: iv },
    storageKey,
    masterKeyRaw
  );

  // 3. Combine IV and Ciphertext for storage
  const combined = new Uint8Array(iv.length + encryptedMasterKey.byteLength);
  combined.set(iv);
  combined.set(new Uint8Array(encryptedMasterKey), iv.length);

  return {
    masterKeyRaw, // To be used immediately to encrypt the empty initial vault
    encryptedKeyB64: bufToB64(combined) // To be sent to the backend
  };
}


export async function rewrapMasterKey(masterKeyRaw, newStorageKey) {
  const iv = window.crypto.getRandomValues(new Uint8Array(12));

  const encryptedMasterKey = await window.crypto.subtle.encrypt(
    { name: "AES-GCM", iv: iv },
    newStorageKey,
    masterKeyRaw
  );

  const combined = new Uint8Array(iv.length + encryptedMasterKey.byteLength);
  combined.set(iv);
  combined.set(new Uint8Array(encryptedMasterKey), iv.length);

  return bufToB64(combined);
}


/**
 * 1. Generates a brand new Master Key.
 * 2. Re-encrypts existing data with the new Master Key.
 * 3. Wraps the new Master Key with the new Storage Key.
 */
export async function rotateAndEncryptAll(oldDataRaw, newStorageKey) {
  // 1. Generate new 256-bit Master Key
  const newMasterKeyRaw = window.crypto.getRandomValues(new Uint8Array(32));
  const newMasterKey = await window.crypto.subtle.importKey(
    "raw", newMasterKeyRaw, "AES-GCM", true, ["encrypt", "decrypt"]
  );

  // 2. Re-encrypt the user's data with the NEW Master Key
  // Note: oldDataRaw should be the ALREADY DECRYPTED vault (the JSON string)
  const newEncryptedData = await encryptData(new TextEncoder().encode(oldDataRaw), newMasterKey);

  // 3. Wrap the new Master Key with the NEW Storage Key
  const newEncryptedKeyB64 = await rewrapMasterKey(newMasterKeyRaw, newStorageKey);

  return {
    newEncryptedKey: newEncryptedKeyB64,
    newEncryptedData: newEncryptedData
  };
}
