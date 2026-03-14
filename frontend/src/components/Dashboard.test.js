import { flushPromises, shallowMount } from '@vue/test-utils';
import { afterEach, expect, test, vi } from 'vitest';

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
  vi.resetModules();
  sessionStorage.clear();
});


test('adds a single token and syncs the updated vault', async () => {
  vi.stubEnv('VITE_API_BASE_URL', 'http://localhost:8081/api/v1');
  vi.stubEnv('VITE_SESSION_TIMEOUT_MINUTES', '15');

  const decryptDataMock = vi
    .fn()
    .mockResolvedValue(new TextEncoder().encode(JSON.stringify([])));
  const encryptDataMock = vi.fn().mockResolvedValue('encrypted-blob');
  const axiosPostMock = vi.fn().mockResolvedValue({ data: { message: 'ok' } });
  const sessionSetItemSpy = vi.spyOn(Storage.prototype, 'setItem');

  vi.doMock('../crypto/engine', () => ({
    decryptData: decryptDataMock,
    encryptData: encryptDataMock,
  }));
  vi.doMock('axios', () => ({
    default: {
      post: axiosPostMock,
    },
  }));

  const randomUuidSpy = vi.spyOn(globalThis.crypto, 'randomUUID').mockReturnValue('uuid-123');
  const dateNowSpy = vi.spyOn(Date, 'now').mockReturnValue(1700000000000);

  const { default: Dashboard } = await import('./Dashboard.vue');

  const wrapper = shallowMount(Dashboard, {
    props: {
      session: {
        userId: 123,
        masterKey: { type: 'secret' },
        encryptedData: 'vault-blob',
        token: 'jwt-token',
      },
      onLogout: vi.fn(),
    },
    global: {
      stubs: {
        AddTokenModal: true,
        AppSettingsPanel: true,
        SecuritySettings: true,
        BulkImport: true,
        AdminSettings: true,
      },
    },
  });

  await flushPromises();

  expect(decryptDataMock).toHaveBeenCalledWith('vault-blob', { type: 'secret' });
  expect(wrapper.vm.tokens).toEqual([]);

  wrapper.vm.openAddModal();
  wrapper.vm.newSecret = {
    sitename: 'GitHub',
    username: 'dev@example.com',
    secret: 'ABCDEF123456',
    tags: 'work, devops',
    category: 'Work',
    customIconDataUrl: '',
  };

  await wrapper.vm.saveSecret();
  await flushPromises();

  expect(randomUuidSpy).toHaveBeenCalled();
  expect(dateNowSpy).toHaveBeenCalled();
  expect(encryptDataMock).toHaveBeenCalledTimes(1);

  const expectedToken = {
    sitename: 'GitHub',
    username: 'dev@example.com',
    secret: 'ABCDEF123456',
    category: 'Work',
    customIconDataUrl: '',
    tags: ['work', 'devops'],
    id: 'uuid-123',
    createdAt: 1700000000000,
  };

  expect(JSON.parse(new TextDecoder().decode(encryptDataMock.mock.calls[0][0]))).toEqual([
    expectedToken,
  ]);
  expect(encryptDataMock.mock.calls[0][1]).toEqual({ type: 'secret' });

  expect(axiosPostMock).toHaveBeenCalledWith(
    'http://localhost:8081/api/v1/sync',
    {
      user_id: 123,
      encrypted_data: 'encrypted-blob',
    },
    {
      headers: {
        Authorization: 'Bearer jwt-token',
      },
    },
  );
  expect(sessionSetItemSpy).toHaveBeenCalledWith('enc_data', 'encrypted-blob');

  expect(wrapper.vm.tokens).toEqual([expectedToken]);
  expect(wrapper.vm.showAddModal).toBe(false);
  expect(wrapper.vm.editingTokenId).toBe(null);
  expect(wrapper.vm.otpUri).toBe('');
  expect(wrapper.vm.newSecret).toEqual({
    sitename: '',
    username: '',
    secret: '',
    tags: '',
    category: 'Other',
    customIconDataUrl: '',
  });
});

test('imports bulk tokens and syncs the updated vault', async () => {
  vi.stubEnv('VITE_API_BASE_URL', 'http://localhost:8081/api/v1');
  vi.stubEnv('VITE_SESSION_TIMEOUT_MINUTES', '0');

  const existingToken = {
    id: 'existing-1',
    sitename: 'Google',
    username: 'user@example.com',
    secret: 'EXISTINGSECRET',
    category: 'Personal',
    tags: ['email'],
    customIconDataUrl: '',
    createdAt: 1600000000000,
  };

  const decryptDataMock = vi
    .fn()
    .mockResolvedValue(new TextEncoder().encode(JSON.stringify([existingToken])));
  const encryptDataMock = vi.fn().mockResolvedValue('encrypted-import-blob');
  const axiosPostMock = vi.fn().mockResolvedValue({ data: { message: 'ok' } });
  const sessionSetItemSpy = vi.spyOn(Storage.prototype, 'setItem');

  vi.doMock('../crypto/engine', () => ({
    decryptData: decryptDataMock,
    encryptData: encryptDataMock,
  }));
  vi.doMock('axios', () => ({
    default: {
      post: axiosPostMock,
    },
  }));

  const { default: Dashboard } = await import('./Dashboard.vue');

  const wrapper = shallowMount(Dashboard, {
    props: {
      session: {
        userId: 123,
        masterKey: { type: 'secret' },
        encryptedData: 'vault-blob',
        token: 'jwt-token',
      },
      onLogout: vi.fn(),
    },
    global: {
      stubs: {
        AddTokenModal: true,
        AppSettingsPanel: true,
        SecuritySettings: true,
        BulkImport: true,
        AdminSettings: true,
      },
    },
  });

  await flushPromises();

  const importedToken = {
    id: 'import-1',
    rawUri: 'otpauth://totp/GitHub:dev@example.com?secret=ABCDEF123456',
    sitename: 'GitHub',
    username: 'dev@example.com',
    secret: 'ABCDEF123456',
    category: 'Work',
    tags: ['work', 'devops'],
    customIconDataUrl: '',
    createdAt: 1700000000000,
  };

  await wrapper.vm.importTokens([importedToken]);
  await flushPromises();

  const expectedImportedToken = {
    id: 'import-1',
    sitename: 'GitHub',
    username: 'dev@example.com',
    secret: 'ABCDEF123456',
    category: 'Work',
    tags: ['work', 'devops'],
    customIconDataUrl: '',
    createdAt: 1700000000000,
  };
  const expectedTokens = [expectedImportedToken, existingToken];
  expect(JSON.parse(new TextDecoder().decode(encryptDataMock.mock.calls[0][0]))).toEqual(
    expectedTokens,
  );
  expect(axiosPostMock).toHaveBeenCalledWith(
    'http://localhost:8081/api/v1/sync',
    {
      user_id: 123,
      encrypted_data: 'encrypted-import-blob',
    },
    {
      headers: {
        Authorization: 'Bearer jwt-token',
      },
    },
  );
  expect(sessionSetItemSpy).not.toHaveBeenCalledWith('enc_data', 'encrypted-import-blob');
  expect(wrapper.vm.tokens).toEqual(expectedTokens);
  expect(wrapper.vm.showImportModal).toBe(false);
});
