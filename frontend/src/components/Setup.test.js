import { flushPromises, mount } from '@vue/test-utils';
import { afterEach, expect, test, vi } from 'vitest';

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
  vi.resetModules();
  localStorage.clear();
});

test('creates the initial admin account with the setup key', async () => {
  vi.stubEnv('VITE_API_BASE_URL', 'http://localhost:8081/api/v1');

  const importKeyMock = vi.fn().mockResolvedValue({ type: 'master-key' });
  const axiosPostMock = vi.fn().mockResolvedValue({ data: { message: 'ok' } });
  const deriveStorageKeyMock = vi.fn().mockResolvedValue('storage-key');
  const deriveAuthHashMock = vi.fn().mockResolvedValue('auth-hash');
  const generateAndWrapMasterKeyMock = vi.fn().mockResolvedValue({
    masterKeyRaw: Uint8Array.from([9, 8, 7]).buffer,
    encryptedKeyB64: 'wrapped-admin-key-b64',
  });
  const encryptDataMock = vi.fn().mockResolvedValue('encrypted-admin-vault');
  const bufToB64Mock = vi.fn().mockReturnValue('salt-b64');

  vi.doMock('axios', () => ({
    default: {
      post: axiosPostMock,
    },
  }));
  vi.doMock('../crypto/engine', () => ({
    deriveStorageKey: deriveStorageKeyMock,
    deriveAuthHash: deriveAuthHashMock,
    generateAndWrapMasterKey: generateAndWrapMasterKeyMock,
    bufToB64: bufToB64Mock,
    encryptData: encryptDataMock,
  }));

  vi.spyOn(window.crypto, 'getRandomValues').mockImplementation((array) => {
    array.set(Uint8Array.from({ length: array.length }, (_, index) => 100 + index));
    return array;
  });
  vi.spyOn(window.crypto.subtle, 'importKey').mockImplementation(importKeyMock);

  const { default: Setup } = await import('./Setup.vue');

  const wrapper = mount(Setup);

  const inputs = wrapper.findAll('input');
  await inputs[0].setValue('admin@example.com');
  await inputs[1].setValue('admin-password');
  await inputs[2].setValue('super-secret-setup-key');
  await wrapper.get('form').trigger('submit.prevent');
  await flushPromises();

  expect(deriveStorageKeyMock).toHaveBeenCalled();
  expect(deriveAuthHashMock).toHaveBeenCalled();
  expect(generateAndWrapMasterKeyMock).toHaveBeenCalledWith('storage-key');
  expect(importKeyMock).toHaveBeenCalled();
  expect(encryptDataMock).toHaveBeenCalled();
  expect(axiosPostMock).toHaveBeenCalledWith('http://localhost:8081/api/v1/admin-signup', {
    email: 'admin@example.com',
    password_hash: 'auth-hash',
    kdf_salt: 'salt-b64',
    encrypted_key: 'wrapped-admin-key-b64',
    encrypted_data: 'encrypted-admin-vault',
    setup_key: 'super-secret-setup-key',
  });
  expect(wrapper.emitted('success')).toHaveLength(1);
  expect(wrapper.text()).toContain('Account created successfully!');
});
