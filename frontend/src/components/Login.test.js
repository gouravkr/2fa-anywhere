import { flushPromises, mount } from '@vue/test-utils';
import { afterEach, expect, test, vi } from 'vitest';

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
  vi.resetModules();
  localStorage.clear();
});

test('logs in successfully and emits the hydrated session payload', async () => {
  vi.stubEnv('VITE_API_BASE_URL', 'http://localhost:8081/api/v1');

  const saltBuffer = Uint8Array.from([1, 2, 3, 4]).buffer;
  const combinedKeyBuffer = Uint8Array.from([
    11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 91, 92, 93,
  ]).buffer;
  const serverSaltBuffer = Uint8Array.from([7, 8, 9]).buffer;
  const masterKey = { type: 'master-key' };

  const axiosGetMock = vi.fn().mockResolvedValue({
    data: {
      kdf_salt: 'salt-b64',
    },
  });
  const axiosPostMock = vi.fn().mockResolvedValue({
    data: {
      encrypted_key: 'combined-key-b64',
      encrypted_data: 'encrypted-vault',
      user_id: 42,
      salt: 'server-salt-b64',
      token: 'jwt-token',
      is_admin: true,
    },
  });
  const saveSessionKeyMock = vi.fn().mockResolvedValue(undefined);
  const deriveStorageKeyMock = vi.fn().mockResolvedValue('storage-key');
  const deriveAuthHashMock = vi.fn().mockResolvedValue('auth-hash');
  const b64ToBufMock = vi.fn((value) => {
    if (value === 'salt-b64') return saltBuffer;
    if (value === 'combined-key-b64') return combinedKeyBuffer;
    if (value === 'server-salt-b64') return serverSaltBuffer;
    throw new Error(`Unexpected b64 value: ${value}`);
  });

  vi.doMock('axios', () => ({
    default: {
      get: axiosGetMock,
      post: axiosPostMock,
    },
  }));
  vi.doMock('../crypto/session', () => ({
    saveSessionKey: saveSessionKeyMock,
  }));
  vi.doMock('../crypto/engine', () => ({
    deriveStorageKey: deriveStorageKeyMock,
    deriveAuthHash: deriveAuthHashMock,
    b64ToBuf: b64ToBufMock,
  }));

  const decryptSpy = vi
    .spyOn(window.crypto.subtle, 'decrypt')
    .mockResolvedValue(Uint8Array.from([55, 66, 77]).buffer);
  const importKeySpy = vi.spyOn(window.crypto.subtle, 'importKey').mockResolvedValue(masterKey);

  const { default: Login } = await import('./Login.vue');

  const wrapper = mount(Login);

  await wrapper.get('input[type="email"]').setValue('admin@example.com');
  await wrapper.get('input[type="password"]').setValue('correct horse battery staple');
  await wrapper.get('form').trigger('submit.prevent');
  await flushPromises();

  expect(axiosGetMock).toHaveBeenCalledWith(
    'http://localhost:8081/api/v1/salt?email=admin@example.com',
  );
  expect(deriveStorageKeyMock).toHaveBeenCalledWith('correct horse battery staple', saltBuffer);
  expect(deriveAuthHashMock).toHaveBeenCalledWith('correct horse battery staple', saltBuffer);
  expect(axiosPostMock).toHaveBeenCalledWith('http://localhost:8081/api/v1/login', {
    email: 'admin@example.com',
    password_hash: 'auth-hash',
  });
  expect(decryptSpy).toHaveBeenCalledWith(
    { name: 'AES-GCM', iv: combinedKeyBuffer.slice(0, 12) },
    'storage-key',
    combinedKeyBuffer.slice(12),
  );
  expect(importKeySpy).toHaveBeenCalled();
  expect(saveSessionKeyMock).toHaveBeenCalledWith(masterKey);

  const [[payload]] = wrapper.emitted('login-success');
  expect(payload.userId).toBe(42);
  expect(payload.email).toBe('admin@example.com');
  expect(payload.masterKey).toBe(masterKey);
  expect(payload.encryptedData).toBe('encrypted-vault');
  expect(payload.token).toBe('jwt-token');
  expect(payload.isAdmin).toBe(true);
  expect(payload.salt).toBe(serverSaltBuffer);
  expect(payload.saltB64).toBe('server-salt-b64');
});
