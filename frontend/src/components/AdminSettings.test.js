import { flushPromises, mount } from '@vue/test-utils';
import { afterEach, expect, test, vi } from 'vitest';

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
  vi.resetModules();
});

test('loads and renders users for an admin session', async () => {
  vi.stubEnv('VITE_API_BASE_URL', 'http://localhost:8081/api/v1');

  const axiosGetMock = vi.fn().mockResolvedValue({
    data: {
      users: [
        { id: 1, email: 'admin@test.com', is_admin: true },
        { id: 2, email: 'admin2@test.com', is_admin: true },
        { id: 3, email: 'user@test.com', is_admin: false },
      ],
    },
  });

  vi.doMock('axios', () => ({
    default: {
      get: axiosGetMock,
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

  expect(axiosGetMock).toHaveBeenCalledWith(
    'http://localhost:8081/api/v1/users',
    {
      headers: {
        Authorization: 'Bearer jwt-token',
      },
    },
  );
  expect(wrapper.text()).toContain('admin@test.com');
  expect(wrapper.text()).toContain('user@test.com');
  expect(wrapper.text()).toContain('Elevate to Admin');
  expect(wrapper.text()).toContain('Demote to User');
  expect(wrapper.text()).toContain('Superadmin, cannot be demoted');
});

test('elevates a user and refreshes the user list', async () => {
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
        users: [
          { id: 1, email: 'admin@test.com', is_admin: true },
          { id: 2, email: 'user@test.com', is_admin: true },
        ],
      },
    });
  const axiosPostMock = vi.fn().mockResolvedValue({ data: { message: 'ok' } });

  vi.doMock('axios', () => ({
    default: {
      get: axiosGetMock,
      post: axiosPostMock,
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
  expect(axiosGetMock).toHaveBeenCalledTimes(2);
  expect(wrapper.text()).toContain('Demote to User');
});

test('demotes another admin and refreshes the user list', async () => {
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
        users: [
          { id: 1, email: 'super@test.com', is_admin: true },
          { id: 2, email: 'admin@test.com', is_admin: false },
        ],
      },
    });
  const axiosPostMock = vi.fn().mockResolvedValue({ data: { message: 'ok' } });

  vi.doMock('axios', () => ({
    default: {
      get: axiosGetMock,
      post: axiosPostMock,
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
  expect(axiosGetMock).toHaveBeenCalledTimes(2);
  expect(wrapper.text()).toContain('Elevate to Admin');
});
