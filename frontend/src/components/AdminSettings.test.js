import { flushPromises, mount } from '@vue/test-utils';
import { afterEach, expect, test, vi } from 'vitest';

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
  vi.resetModules();
});

test('loads users and signup settings for an admin session', async () => {
  vi.stubEnv('VITE_API_BASE_URL', 'http://localhost:8081/api/v1');

  const axiosGetMock = vi
    .fn()
    .mockResolvedValueOnce({
      data: {
        users: [
          { id: 1, email: 'admin@test.com', is_admin: true },
          { id: 2, email: 'admin2@test.com', is_admin: true },
          { id: 3, email: 'user@test.com', is_admin: false },
        ],
      },
    })
    .mockResolvedValueOnce({
      data: {
        signup_enabled: false,
        signup_setting: {
          key: 'signup_enabled',
          updated_by: 1,
          updated_on: '2026-03-15 10:00:00',
        },
      },
    });

  vi.doMock('axios', () => ({
    default: {
      get: axiosGetMock,
      post: vi.fn(),
      put: vi.fn(),
    },
  }));

  const { default: AdminSettings } = await import('./AdminSettings.vue');

  const wrapper = mount(AdminSettings, {
    props: {
      session: {
        userId: 1,
        token: 'jwt-token',
      },
    },
  });

  await flushPromises();

  expect(axiosGetMock).toHaveBeenNthCalledWith(
    1,
    'http://localhost:8081/api/v1/users',
    {
      headers: {
        Authorization: 'Bearer jwt-token',
      },
    },
  );
  expect(axiosGetMock).toHaveBeenNthCalledWith(
    2,
    'http://localhost:8081/api/v1/settings',
    {
      headers: {
        Authorization: 'Bearer jwt-token',
      },
    },
  );
  expect(wrapper.text()).toContain('admin@test.com');
  expect(wrapper.text()).toContain('user@test.com');
  expect(wrapper.text()).toContain('Signup is disabled');
  expect(wrapper.text()).toContain('Elevate to Admin');
  expect(wrapper.text()).toContain('Demote to User');
  expect(wrapper.text()).toContain('Superadmin, cannot be demoted');
});

test('elevates a user and refreshes admin data', async () => {
  vi.stubEnv('VITE_API_BASE_URL', 'http://localhost:8081/api/v1');

  const axiosGetMock = vi
    .fn()
    .mockResolvedValueOnce({
      data: {
        users: [
          { id: 1, email: 'admin@test.com', is_admin: true },
          { id: 2, email: 'user@test.com', is_admin: false },
        ],
      },
    })
    .mockResolvedValueOnce({
      data: {
        signup_enabled: true,
        signup_setting: {
          key: 'signup_enabled',
          updated_by: 1,
          updated_on: '2026-03-15 10:00:00',
        },
      },
    })
    .mockResolvedValueOnce({
      data: {
        users: [
          { id: 1, email: 'admin@test.com', is_admin: true },
          { id: 2, email: 'user@test.com', is_admin: true },
        ],
      },
    })
    .mockResolvedValueOnce({
      data: {
        signup_enabled: true,
        signup_setting: {
          key: 'signup_enabled',
          updated_by: 1,
          updated_on: '2026-03-15 10:00:00',
        },
      },
    });
  const axiosPostMock = vi.fn().mockResolvedValue({ data: { message: 'ok' } });

  vi.doMock('axios', () => ({
    default: {
      get: axiosGetMock,
      post: axiosPostMock,
      put: vi.fn(),
    },
  }));

  const { default: AdminSettings } = await import('./AdminSettings.vue');

  const wrapper = mount(AdminSettings, {
    props: {
      session: {
        userId: 1,
        token: 'jwt-token',
      },
    },
  });

  await flushPromises();
  await wrapper.get('.elevate-btn').trigger('click');
  await flushPromises();

  expect(axiosPostMock).toHaveBeenCalledWith(
    'http://localhost:8081/api/v1/users/elevate',
    { user_id: 2 },
    {
      headers: {
        Authorization: 'Bearer jwt-token',
      },
    },
  );
  expect(axiosGetMock).toHaveBeenCalledTimes(4);
  expect(wrapper.text()).toContain('Demote to User');
});

test('demotes another admin and refreshes admin data', async () => {
  vi.stubEnv('VITE_API_BASE_URL', 'http://localhost:8081/api/v1');

  const axiosGetMock = vi
    .fn()
    .mockResolvedValueOnce({
      data: {
        users: [
          { id: 1, email: 'super@test.com', is_admin: true },
          { id: 2, email: 'admin@test.com', is_admin: true },
        ],
      },
    })
    .mockResolvedValueOnce({
      data: {
        signup_enabled: true,
        signup_setting: {
          key: 'signup_enabled',
          updated_by: 1,
          updated_on: '2026-03-15 10:00:00',
        },
      },
    })
    .mockResolvedValueOnce({
      data: {
        users: [
          { id: 1, email: 'super@test.com', is_admin: true },
          { id: 2, email: 'admin@test.com', is_admin: false },
        ],
      },
    })
    .mockResolvedValueOnce({
      data: {
        signup_enabled: true,
        signup_setting: {
          key: 'signup_enabled',
          updated_by: 1,
          updated_on: '2026-03-15 10:00:00',
        },
      },
    });
  const axiosPostMock = vi.fn().mockResolvedValue({ data: { message: 'ok' } });

  vi.doMock('axios', () => ({
    default: {
      get: axiosGetMock,
      post: axiosPostMock,
      put: vi.fn(),
    },
  }));

  const { default: AdminSettings } = await import('./AdminSettings.vue');

  const wrapper = mount(AdminSettings, {
    props: {
      session: {
        userId: 1,
        token: 'jwt-token',
      },
    },
  });

  await flushPromises();
  await wrapper.get('.demote-btn').trigger('click');
  await flushPromises();

  expect(axiosPostMock).toHaveBeenCalledWith(
    'http://localhost:8081/api/v1/users/demote',
    { user_id: 2 },
    {
      headers: {
        Authorization: 'Bearer jwt-token',
      },
    },
  );
  expect(axiosGetMock).toHaveBeenCalledTimes(4);
  expect(wrapper.text()).toContain('Elevate to Admin');
});

test('toggles signup access and shows the updated state', async () => {
  vi.stubEnv('VITE_API_BASE_URL', 'http://localhost:8081/api/v1');

  const axiosGetMock = vi
    .fn()
    .mockResolvedValueOnce({
      data: {
        users: [
          { id: 1, email: 'admin@test.com', is_admin: true },
        ],
      },
    })
    .mockResolvedValueOnce({
      data: {
        signup_enabled: true,
        signup_setting: {
          key: 'signup_enabled',
          updated_by: 1,
          updated_on: '2026-03-15 10:00:00',
        },
      },
    });
  const axiosPutMock = vi.fn().mockResolvedValue({
    data: {
      signup_enabled: false,
      signup_setting: {
        key: 'signup_enabled',
        updated_by: 1,
        updated_on: '2026-03-15 11:00:00',
      },
    },
  });

  vi.doMock('axios', () => ({
    default: {
      get: axiosGetMock,
      post: vi.fn(),
      put: axiosPutMock,
    },
  }));

  const { default: AdminSettings } = await import('./AdminSettings.vue');

  const wrapper = mount(AdminSettings, {
    props: {
      session: {
        userId: 1,
        token: 'jwt-token',
      },
    },
  });

  await flushPromises();
  await wrapper.get('.toggle-switch').trigger('click');
  await flushPromises();

  expect(axiosPutMock).toHaveBeenCalledWith(
    'http://localhost:8081/api/v1/settings/signup',
    { signup_enabled: false },
    {
      headers: {
        Authorization: 'Bearer jwt-token',
      },
    },
  );
  expect(wrapper.text()).toContain('Signup is disabled');
});
