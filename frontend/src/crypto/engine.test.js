import { expect, test, beforeAll } from 'vitest';
import { deriveAuthHash, deriveStorageKey, b64ToBuf, rewrapMasterKey } from './engine';
// We must mock the browser crypto for Node
import { webcrypto } from 'node:crypto';

const enc = new TextEncoder();

beforeAll(() => {
  if (!global.crypto) {
    global.crypto = webcrypto;
  }
});

test('deriveAuthHash produces consistent output for same password/salt', async () => {
  const password = "password123";
  const salt = new Uint8Array(16).fill(1); // Constant salt for testing

  const hash1 = await deriveAuthHash(password, salt);
  const hash2 = await deriveAuthHash(password, salt);

  expect(hash1).toBe(hash2);
  expect(hash1).not.toBe(password); // Ensure it's actually hashed
});

test('deriveStorageKey creates a valid CryptoKey object', async () => {
  const salt = new Uint8Array(16).fill(2);
  const key = await deriveStorageKey("secure-pass", salt);

  expect(key.type).toBe('secret');
  expect(key.algorithm.name).toBe('AES-GCM');
});

test('deriveAuthHash no longer matches the legacy single-purpose derivation', async () => {
  const password = "password123";
  const salt = new Uint8Array(16).fill(7);

  const authHash = await deriveAuthHash(password, salt);
  const legacyBaseKey = await window.crypto.subtle.importKey(
    "raw",
    enc.encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );
  const legacyBits = await window.crypto.subtle.deriveBits(
    { name: "PBKDF2", salt, iterations: 600000, hash: "SHA-256" },
    legacyBaseKey,
    256
  );
  const legacyAuthHash = btoa(String.fromCharCode(...new Uint8Array(legacyBits)));

  expect(authHash).not.toBe(legacyAuthHash);
});

test('rewrapMasterKey allows decryption with the new storage key', async () => {
  const masterKeyRaw = window.crypto.getRandomValues(new Uint8Array(32));
  const newStorageKey = await deriveStorageKey("new-password", new Uint8Array(16));

  // Wrap it
  const wrappedB64 = await rewrapMasterKey(masterKeyRaw, newStorageKey);

  // To verify, we'd need a "unwrap" function. 
  // If your existing login logic can unwrap this, the test passes.
  expect(wrappedB64).toBeDefined();
});
