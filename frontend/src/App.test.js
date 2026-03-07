import { flushPromises, shallowMount } from '@vue/test-utils';
import { afterEach, expect, test, vi } from 'vitest';

afterEach(() => {
    vi.restoreAllMocks();
    vi.unstubAllEnvs();
    vi.resetModules();
    sessionStorage.clear();
});

test('App re-hydrates session if valid data exists in storage', async () => {
    vi.stubEnv('VITE_SESSION_TIMEOUT_MINUTES', '15');

    const getSessionKeyMock = vi.fn().mockResolvedValue({ type: 'secret', extractable: false });
    const clearSessionMock = vi.fn().mockResolvedValue(undefined);
    const axiosGetMock = vi.fn().mockResolvedValue({ data: { setup_required: false } });

    vi.doMock('./crypto/session', () => ({
        getSessionKey: getSessionKeyMock,
        clearSession: clearSessionMock,
    }));
    vi.doMock('axios', () => ({
        default: {
            get: axiosGetMock,
        },
    }));

    const { default: App } = await import('./App.vue');

    sessionStorage.setItem('auth_expiry', String(Date.now() + 100_000));
    sessionStorage.setItem('user_id', '123');
    sessionStorage.setItem('enc_data', '');
    sessionStorage.setItem('auth_token', 'jwt-token');
    sessionStorage.setItem('is_admin', 'true');

    const wrapper = shallowMount(App);
    await flushPromises();

    expect(wrapper.vm.currentView).toBe('dashboard');
    expect(wrapper.vm.userSession).toEqual({
        userId: 123,
        email: '',
        masterKey: { type: 'secret', extractable: false },
        encryptedData: '',
        token: 'jwt-token',
        isAdmin: true,
        salt: null,
    });
    expect(axiosGetMock).toHaveBeenCalled();
});

test('Persists auth session in sessionStorage when timeout is greater than zero', async () => {
    vi.stubEnv('VITE_SESSION_TIMEOUT_MINUTES', '15');
    const axiosGetMock = vi.fn().mockResolvedValue({ data: { setup_required: false } });

    vi.doMock('./crypto/session', () => ({
        getSessionKey: vi.fn().mockResolvedValue(null),
        clearSession: vi.fn().mockResolvedValue(undefined),
    }));
    vi.doMock('axios', () => ({
        default: {
            get: axiosGetMock,
        },
    }));

    const { default: App } = await import('./App.vue');
    const setItemSpy = vi.spyOn(Storage.prototype, 'setItem');


    const wrapper = shallowMount(App);
    await flushPromises();

    wrapper.vm.$.exposed.handleLoginSuccess({
        userId: '123',
        masterKey: { type: 'secret' },
        encryptedData: '',
        token: 'jwt-token',
        isAdmin: true,
    });

    expect(setItemSpy).toHaveBeenCalledWith('user_id', '123');
    expect(setItemSpy).toHaveBeenCalledWith('enc_data', '');
    expect(setItemSpy).toHaveBeenCalledWith('auth_token', 'jwt-token');
    expect(setItemSpy).toHaveBeenCalledWith('is_admin', 'true');
    expect(sessionStorage.getItem('user_id')).toBe('123');
    expect(sessionStorage.getItem('enc_data')).toBe('');
    expect(sessionStorage.getItem('auth_token')).toBe('jwt-token');
    expect(sessionStorage.getItem('is_admin')).toBe('true');
    expect(sessionStorage.getItem('auth_expiry')).not.toBeNull();
    expect(wrapper.vm.currentView).toBe('dashboard');
    expect(wrapper.vm.userSession).toEqual({
        userId: 123,
        masterKey: { type: 'secret' },
        encryptedData: '',
        token: 'jwt-token',
        isAdmin: true,
    });
    expect(axiosGetMock).toHaveBeenCalled();
});

test('Uses memory session and avoids storage writes when timeout is zero', async () => {
    vi.stubEnv('VITE_SESSION_TIMEOUT_MINUTES', '0');
    const axiosGetMock = vi.fn().mockResolvedValue({ data: { setup_required: false } });

    vi.doMock('./crypto/session', () => ({
        getSessionKey: vi.fn(),
        clearSession: vi.fn().mockResolvedValue(undefined),
    }));
    vi.doMock('axios', () => ({
        default: {
            get: axiosGetMock,
        },
    }));

    const { default: App } = await import('./App.vue');
    const setItemSpy = vi.spyOn(sessionStorage, 'setItem');

    const wrapper = shallowMount(App);
    await flushPromises();

    wrapper.vm.$.exposed.handleLoginSuccess({
        userId: '123',
        masterKey: { type: 'secret' },
        encryptedData: '',
        token: 'jwt-token',
        isAdmin: true,
    });

    expect(setItemSpy).not.toHaveBeenCalled();
    expect(wrapper.vm.currentView).toBe('dashboard');
    expect(wrapper.vm.userSession).toEqual({
        userId: 123,
        masterKey: { type: 'secret' },
        encryptedData: '',
        token: 'jwt-token',
        isAdmin: true,
    });
    expect(axiosGetMock).toHaveBeenCalled();
});
