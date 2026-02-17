import { expect, test, beforeAll } from 'vitest';
import { deriveAuthHash, deriveStorageKey, b64ToBuf } from './engine';
// We must mock the browser crypto for Node
import { webcrypto } from 'node:crypto';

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