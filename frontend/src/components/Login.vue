<script setup>
import { ref, onMounted } from 'vue';
import axios from 'axios';
import { saveSessionKey } from '../crypto/session';
import { deriveAuthHash, deriveStorageKey, b64ToBuf } from '../crypto/engine';

const email = ref('');
const password = ref('');
const message = ref('');
const isDarkMode = ref(true);
const emit = defineEmits(['login-success', 'go-signup']);
const API_URL = import.meta.env.VITE_API_BASE_URL;
const THEME_STORAGE_KEY = 'zeropass_dashboard_theme';

const applyTheme = (useDark) => {
  isDarkMode.value = useDark;
  document.documentElement.classList.toggle('dark', useDark);
  localStorage.setItem(THEME_STORAGE_KEY, useDark ? 'dark' : 'light');
};

const toggleTheme = () => {
  applyTheme(!isDarkMode.value);
};

onMounted(() => {
  const savedTheme = localStorage.getItem(THEME_STORAGE_KEY);
  if (savedTheme === 'dark' || savedTheme === 'light') {
    applyTheme(savedTheme === 'dark');
  } else {
    applyTheme(window.matchMedia('(prefers-color-scheme: dark)').matches);
  }
});

const handleLogin = async () => {
  try {
    const saltRes = await axios.get(`${API_URL}/salt?email=${email.value}`);
    const salt = b64ToBuf(saltRes.data.kdf_salt);

    const storageKey = await deriveStorageKey(password.value, salt);
    const authHash = await deriveAuthHash(password.value, salt);

    const loginRes = await axios.post(`${API_URL}/login`, {
      email: email.value,
      password_hash: authHash,
    });

    const { encrypted_key, encrypted_data, user_id } = loginRes.data;

    const combinedKeyBuf = b64ToBuf(encrypted_key);
    const iv = combinedKeyBuf.slice(0, 12);
    const ciphertext = combinedKeyBuf.slice(12);

    const decryptedMasterKeyRaw = await window.crypto.subtle.decrypt(
      { name: 'AES-GCM', iv },
      storageKey,
      ciphertext,
    );

    const masterKey = await window.crypto.subtle.importKey(
      'raw',
      decryptedMasterKeyRaw,
      'AES-GCM',
      true,
      ['encrypt', 'decrypt'],
    );
    await saveSessionKey(masterKey);

    emit('login-success', {
      userId: user_id,
      masterKey,
      encryptedData: encrypted_data,
    });
  } catch (err) {
    message.value = 'Login failed. Check your credentials.';
  }
};
</script>

<template>
  <div class="auth-page" :class="{ dark: isDarkMode }">
    <div class="bg-orb orb-1" />
    <div class="bg-orb orb-2" />

    <button @click="toggleTheme" class="theme-btn" :title="isDarkMode ? 'Switch to Light Mode' : 'Switch to Dark Mode'">
      <svg v-if="isDarkMode" viewBox="0 0 20 20" fill="currentColor" class="icon" aria-hidden="true">
        <path fill-rule="evenodd" d="M10 2a1 1 0 0 1 1 1v1a1 1 0 1 1-2 0V3a1 1 0 0 1 1-1zm4 8a4 4 0 1 1-8 0 4 4 0 0 1 8 0zm-.464 4.95.707.707a1 1 0 0 0 1.414-1.414l-.707-.707a1 1 0 0 0-1.414 1.414zm2.12-10.607a1 1 0 0 1 0 1.414l-.706.707a1 1 0 1 1-1.414-1.414l.707-.707a1 1 0 0 1 1.414 0zM17 11a1 1 0 1 0 0-2h-1a1 1 0 1 0 0 2h1zm-7 4a1 1 0 0 1 1 1v1a1 1 0 1 1-2 0v-1a1 1 0 0 1 1-1zM5.05 6.464A1 1 0 1 0 6.465 5.05l-.708-.707a1 1 0 0 0-1.414 1.414l.707.707zm1.414 8.486-.707.707a1 1 0 0 1-1.414-1.414l.707-.707a1 1 0 0 1 1.414 1.414zM4 11a1 1 0 1 0 0-2H3a1 1 0 0 0 0 2h1z" clip-rule="evenodd" />
      </svg>
      <svg v-else viewBox="0 0 20 20" fill="currentColor" class="icon" aria-hidden="true">
        <path d="M17.293 13.293A8 8 0 0 1 6.707 2.707a8.001 8.001 0 1 0 10.586 10.586z" />
      </svg>
    </button>

    <div class="auth-shell">
      <div class="brand-block">
        <div class="brand-icon-wrap">
          <svg viewBox="0 0 24 24" fill="none" class="brand-icon" aria-hidden="true">
            <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M12 15v2m-6 4h12a2 2 0 0 0 2-2v-6a2 2 0 0 0-2-2H6a2 2 0 0 0-2 2v6a2 2 0 0 0 2 2zm10-10V7a4 4 0 0 0-8 0v4h8z" />
          </svg>
        </div>
        <h1>SecureAuth</h1>
        <p>Enterprise Multi-Factor Authentication</p>
      </div>

      <div class="auth-card">
        <div class="mode-switch">
          <button class="mode-btn active" type="button">Sign In</button>
          <button class="mode-btn" type="button" @click="emit('go-signup')">Sign Up</button>
        </div>

        <form @submit.prevent="handleLogin" class="auth-form">
          <div>
            <label>User ID</label>
            <input v-model="email" type="email" required placeholder="Enter your email" />
          </div>
          <div>
            <label>Password</label>
            <input v-model="password" type="password" required placeholder="Enter password" />
          </div>
          <p v-if="message" class="error">{{ message }}</p>
          <button type="submit" class="submit-btn">Access Dashboard</button>
        </form>

        <div class="aux-link-wrap">
          <a href="#" @click.prevent>Forgot your credentials?</a>
        </div>
      </div>

      <p class="legal">
        By signing in, you agree to our <span>Security Terms</span> and acknowledge our multi-layered encryption policy.
      </p>
    </div>
  </div>
</template>

<style scoped>
.auth-page {
  min-height: 100vh;
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 16px;
  background: #f8fafc;
  position: relative;
  overflow: hidden;
}

.bg-orb {
  position: absolute;
  width: 40%;
  height: 40%;
  border-radius: 999px;
  filter: blur(120px);
  pointer-events: none;
}

.orb-1 { top: -10%; left: -10%; background: rgba(79, 70, 229, 0.16); }
.orb-2 { right: -10%; bottom: -10%; background: rgba(59, 130, 246, 0.14); }

.theme-btn {
  position: absolute;
  top: 24px;
  right: 24px;
  width: 48px;
  height: 48px;
  border-radius: 999px;
  border: 1px solid #e2e8f0;
  background: #ffffff;
  color: #64748b;
  display: grid;
  place-items: center;
  cursor: pointer;
}

.theme-btn:hover { color: #4f46e5; }

.icon { width: 24px; height: 24px; }

.auth-shell { width: 100%; max-width: 460px; position: relative; z-index: 1; }
.brand-block { text-align: center; margin-bottom: 32px; }
.brand-icon-wrap {
  width: 72px;
  height: 72px;
  margin: 0 auto 20px;
  border-radius: 24px;
  background: #4f46e5;
  display: grid;
  place-items: center;
  box-shadow: 0 20px 40px rgba(79, 70, 229, 0.35);
}

.brand-icon { width: 40px; height: 40px; color: #fff; stroke: currentColor; }
.brand-block h1 { margin: 0 0 8px; font-size: 2.3rem; color: #0f172a; }
.brand-block p { margin: 0; color: #64748b; font-weight: 500; }

.auth-card {
  background: #ffffff;
  border: 1px solid #e2e8f0;
  border-radius: 32px;
  padding: 32px;
  box-shadow: 0 20px 40px rgba(15, 23, 42, 0.1);
}

.mode-switch {
  display: flex;
  background: #f1f5f9;
  padding: 6px;
  border-radius: 16px;
  margin-bottom: 24px;
}

.mode-btn {
  flex: 1;
  height: 40px;
  border: 0;
  border-radius: 12px;
  background: transparent;
  color: #64748b;
  font-weight: 700;
  cursor: pointer;
}

.mode-btn.active {
  background: #ffffff;
  color: #0f172a;
  box-shadow: 0 1px 2px rgba(15, 23, 42, 0.1);
}

.auth-form { display: grid; gap: 20px; }
label {
  display: block;
  margin: 0 0 8px;
  padding-left: 4px;
  font-size: 11px;
  font-weight: 700;
  letter-spacing: 0.11em;
  text-transform: uppercase;
  color: #94a3b8;
}

input {
  width: 100%;
  height: 54px;
  border-radius: 16px;
  border: 1px solid #e2e8f0;
  background: #f8fafc;
  color: #0f172a;
  padding: 0 18px;
  font-size: 15px;
  outline: 0;
}

input:focus { border-color: #6366f1; box-shadow: 0 0 0 2px rgba(99, 102, 241, 0.2); }
.error { margin: -4px 0 0; color: #f43f5e; font-size: 12px; font-weight: 600; }

.submit-btn {
  border: 0;
  height: 54px;
  border-radius: 16px;
  background: #4f46e5;
  color: #fff;
  font-weight: 700;
  font-size: 15px;
  cursor: pointer;
  box-shadow: 0 12px 22px rgba(79, 70, 229, 0.28);
}

.submit-btn:hover { background: #6366f1; }

.aux-link-wrap {
  margin-top: 24px;
  padding-top: 24px;
  border-top: 1px solid #f1f5f9;
  text-align: center;
}

.aux-link-wrap a { color: #6366f1; font-weight: 600; text-decoration: none; }
.legal { margin: 24px 0 0; text-align: center; color: #94a3b8; font-size: 12px; }
.legal span { text-decoration: underline; cursor: pointer; }

.auth-page.dark { background: #020617; }
.auth-page.dark .theme-btn { background: #0f172a; border-color: #1e293b; color: #94a3b8; }
.auth-page.dark .theme-btn:hover { color: #fff; }
.auth-page.dark .brand-block h1 { color: #fff; }
.auth-page.dark .brand-block p { color: #94a3b8; }
.auth-page.dark .auth-card { background: #0f172a; border-color: #1e293b; }
.auth-page.dark .mode-switch { background: #020617; }
.auth-page.dark .mode-btn { color: #64748b; }
.auth-page.dark .mode-btn.active { background: #1e293b; color: #fff; }
.auth-page.dark input { background: #020617; border-color: #1e293b; color: #fff; }
.auth-page.dark .aux-link-wrap { border-top-color: #1e293b; }
.auth-page.dark .legal { color: #64748b; }

@media (max-width: 640px) {
  .auth-card { padding: 24px; border-radius: 24px; }
  .theme-btn { top: 16px; right: 16px; }
}
</style>
