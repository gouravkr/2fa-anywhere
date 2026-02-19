import { afterEach, expect, test, vi } from 'vitest';
import { saveSessionKey } from './session';

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
});

test('saveSessionKey writes masterKey to IndexedDB when timeout is greater than zero', async () => {
  vi.stubEnv('VITE_SESSION_TIMEOUT_MINUTES', '15');

  const putSpy = vi.fn();
  const transaction = {
    objectStore: vi.fn(() => ({ put: putSpy })),
    oncomplete: null,
    onerror: null,
    error: null,
  };

  const db = {
    transaction: vi.fn(() => transaction),
    createObjectStore: vi.fn(),
  };

  const request = {
    result: db,
    onupgradeneeded: null,
    onsuccess: null,
    onerror: null,
    error: null,
  };

  globalThis.indexedDB = {
    open: vi.fn(() => request),
  };

  const key = { type: 'secret' };
  const savePromise = saveSessionKey(key);

  request.onsuccess();
  await Promise.resolve();
  transaction.oncomplete();

  await savePromise;

  expect(globalThis.indexedDB.open).toHaveBeenCalledWith('ZeroPassDB', 1);
  expect(db.transaction).toHaveBeenCalledWith('session', 'readwrite');
  expect(transaction.objectStore).toHaveBeenCalledWith('session');
  expect(putSpy).toHaveBeenCalledWith(key, 'masterKey');
});
