import { mount } from '@vue/test-utils';
import App from './App.vue';
import { vi } from 'vitest';

test('App re-hydrates session if valid data exists in storage', async () => {
    // Mock sessionStorage
    const storageMock = {
        'auth_expiry': (Date.now() + 100000).toString(),
        'user_id': '123',
        'enc_data': 'some-blob'
    };
    vi.stubGlobal('sessionStorage', {
        getItem: (key) => storageMock[key],
        setItem: vi.fn(),
    });

    // Mock our IndexedDB session helper
    vi.mock('./crypto/session', () => ({
        getSessionKey: vi.fn().mockResolvedValue({ type: 'secret', extractable: false }),
        clearSession: vi.fn()
    }));

    const wrapper = mount(App);

    // Wait for the async checkSession() to finish
    await new Promise(resolve => setTimeout(resolve, 0));

    // The view should have switched to Dashboard automatically
    expect(wrapper.vm.currentView).toBe('dashboard');
});