const enc = new TextEncoder();
const dec = new TextDecoder();

export const bufToB64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)));
export const b64ToBuf = (b64) => Uint8Array.from(atob(b64), c => c.charCodeAt(0));

// Derive the Storage Key from password + salt
export async function deriveStorageKey(password, saltBuf) {
    const baseKey = await window.crypto.subtle.importKey(
        "raw", enc.encode(password), "PBKDF2", false, ["deriveKey"]
    );
    return window.crypto.subtle.deriveKey(
        { name: "PBKDF2", salt: saltBuf, iterations: 600000, hash: "SHA-256" },
        baseKey,
        { name: "AES-GCM", length: 256 },
        false,
        ["encrypt", "decrypt"]
    );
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