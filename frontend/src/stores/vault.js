import { defineStore } from 'pinia';
import { OTPAuth } from 'otpauth';

export const useVaultStore = defineStore('vault', {
    state: () => ({
        tokens: [], // List of decrypted { label, secret, category }
        masterKey: null,
        isAuthenticated: false,
    }),
    actions: {
        generateCode(secret) {
            let totp = new OTPAuth.TOTP({ secret });
            return totp.generate();
        }
    }
});