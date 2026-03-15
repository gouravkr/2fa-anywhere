import { flushPromises, mount } from '@vue/test-utils';
import { afterEach, expect, test, vi } from 'vitest';

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
  vi.resetModules();
  localStorage.clear();
});

test('checks signup availability and creates an account when allowed', async () => {
  vi.stubEnv('VITE_API_BASE_URL', 'http://localhost:8081/api/v1');

  const importKeyMock = vi.fn().mockResolvedValue({ type: 'master-key' });
  const axiosGetMock = vi.fn().mockResolvedValue({
    data: {
      setup_required: false,
      signup_allowed: true,
    },
  });
  const axiosPostMock = vi.fn().mockResolvedValue({ data: { message: 'ok' } });
  const deriveStorageKeyMock = vi.fn().mockResolvedValue('storage-key');
  const deriveAuthHashMock = vi.fn().mockResolvedValue('auth-hash');
  const generateAndWrapMasterKeyMock = vi.fn().mockResolvedValue({
    masterKeyRaw: Uint8Array.from([1, 2, 3]).buffer,
    encryptedKeyB64: 'wrapped-key-b64',
  });
  const encryptDataMock = vi.fn().mockResolvedValue('encrypted-empty-vault');
  const bufToB64Mock = vi.fn().mockReturnValue('salt-b64');

  vi.doMock('axios', () => ({
    default: {
      get: axiosGetMock,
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
    array.set(Uint8Array.from({ length: array.length }, (_, index) => index + 1));
    return array;
  });
  vi.spyOn(window.crypto.subtle, 'importKey').mockImplementation(importKeyMock);

  const { default: Signup } = await import('./Signup.vue');

  const wrapper = mount(Signup);
  await flushPromises();

  expect(axiosGetMock).toHaveBeenCalledWith('http://localhost:8081/api/v1/check-setup');
  expect(wrapper.get('button[type="submit"]').text()).toBe('Create Account');
  expect(wrapper.get('button[type="submit"]').attributes('disabled')).toBeUndefined();

  await wrapper.get('input[type="email"]').setValue('user@example.com');
  await wrapper.get('input[type="password"]').setValue('new-password');
  await wrapper.get('form').trigger('submit.prevent');
  await flushPromises();

  expect(deriveStorageKeyMock).toHaveBeenCalled();
  expect(deriveAuthHashMock).toHaveBeenCalled();
  expect(generateAndWrapMasterKeyMock).toHaveBeenCalledWith('storage-key');
  expect(importKeyMock).toHaveBeenCalled();
  expect(encryptDataMock).toHaveBeenCalled();
  expect(axiosPostMock).toHaveBeenCalledWith('http://localhost:8081/api/v1/signup', {
    email: 'user@example.com',
    password_hash: 'auth-hash',
    kdf_salt: 'salt-b64',
    encrypted_key: 'wrapped-key-b64',
    encrypted_data: 'encrypted-empty-vault',
  });
  expect(wrapper.emitted('success')).toHaveLength(1);
  expect(wrapper.text()).toContain('Account created successfully!');
});

test('shows an explanatory message when signup is blocked before initial setup', async () => {
  vi.stubEnv('VITE_API_BASE_URL', 'http://localhost:8081/api/v1');

  const axiosGetMock = vi.fn().mockResolvedValue({
    data: {
      setup_required: true,
      signup_allowed: false,
    },
  });

  vi.doMock('axios', () => ({
    default: {
      get: axiosGetMock,
      post: vi.fn(),
    },
  }));
  vi.doMock('../crypto/engine', () => ({
    deriveStorageKey: vi.fn(),
    deriveAuthHash: vi.fn(),
    generateAndWrapMasterKey: vi.fn(),
    bufToB64: vi.fn(),
    encryptData: vi.fn(),
  }));

  const { default: Signup } = await import('./Signup.vue');

  const wrapper = mount(Signup);
  await flushPromises();

  expect(wrapper.text()).toContain(
    'Signup is unavailable until an administrator completes initial setup.',
  );
  expect(wrapper.get('button[type="submit"]').attributes('disabled')).toBeDefined();
});
