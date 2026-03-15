<script setup>
import { ref, onMounted } from 'vue';
import axios from 'axios';
import { Sun, Moon, LockKeyhole } from "lucide-vue-next"; 
import {
  deriveAuthHash,
  deriveStorageKey,
  generateAndWrapMasterKey,
  bufToB64,
  encryptData,
} from '../crypto/engine';

const email = ref('');
const password = ref('');
const message = ref('');
const isDarkMode = ref(true);
const signupAllowed = ref(true);
const checkingSignup = ref(true);
const API_URL = import.meta.env.VITE_API_BASE_URL;
const emit = defineEmits(['success', 'go-login']);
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

  checkSignupAvailability();
});

const checkSignupAvailability = async () => {
  checkingSignup.value = true;
  message.value = '';

  try {
    const response = await axios.get(`${API_URL}/check-setup`);
    const setupRequired = Boolean(response.data?.setup_required);
    const isAllowed = Boolean(response.data?.signup_allowed);

    signupAllowed.value = !setupRequired && isAllowed;

    if (setupRequired) {
      message.value = 'Signup is unavailable until an administrator completes initial setup.';
      return;
    }

    if (!isAllowed) {
      message.value = 'Signup is currently disabled by the administrator.';
    }
  } catch (err) {
    signupAllowed.value = false;
    message.value = err.response?.data?.error || 'Unable to verify whether signup is available right now.';
  } finally {
    checkingSignup.value = false;
  }
};

const handleSignup = async () => {
  if (!signupAllowed.value) {
    return;
  }

  try {
    const salt = window.crypto.getRandomValues(new Uint8Array(16));

    const storageKey = await deriveStorageKey(password.value, salt);
    const authHash = await deriveAuthHash(password.value, salt);

    const { masterKeyRaw, encryptedKeyB64 } = await generateAndWrapMasterKey(storageKey);

    const masterKey = await window.crypto.subtle.importKey(
      'raw',
      masterKeyRaw,
      'AES-GCM',
      true,
      ['encrypt', 'decrypt'],
    );
    const initialData = await encryptData(new TextEncoder().encode('[]'), masterKey);

    await axios.post(`${API_URL}/signup`, {
      email: email.value,
      password_hash: authHash,
      kdf_salt: bufToB64(salt),
      encrypted_key: encryptedKeyB64,
      encrypted_data: initialData,
    });

    message.value = 'Account created successfully!';
    emit('success');
  } catch (err) {
    message.value = err.response?.data?.error || 'Signup failed.';
  }
};
</script>

<template>
  <div class="auth-page" :class="{ dark: isDarkMode }">
    <div class="bg-orb orb-1" />
    <div class="bg-orb orb-2" />

    <button @click="toggleTheme" class="theme-btn" :title="isDarkMode ? 'Switch to Light Mode' : 'Switch to Dark Mode'">
      <Sun v-if="isDarkMode" class="icon-sm" aria-hidden="true" />
      <Moon v-else class="icon-sm" aria-hidden="true" />
    </button>

    <div class="auth-shell">
      <div class="brand-block">
        <div class="brand-icon-wrap">
          <LockKeyhole class="brand-icon" aria-hidden="true" />
        </div>
        <h1>SecureAuth</h1>
        <p>Enterprise Multi-Factor Authentication</p>
      </div>

      <div class="auth-card">
        <div class="mode-switch">
          <button class="mode-btn" type="button" @click="emit('go-login')">Sign In</button>
          <button class="mode-btn active" type="button">Sign Up</button>
        </div>

        <form @submit.prevent="handleSignup" class="auth-form">
          <div>
            <label>User ID</label>
            <input v-model="email" type="email" required placeholder="Enter your email" :disabled="checkingSignup || !signupAllowed" />
          </div>
          <div>
            <label>Password</label>
            <input v-model="password" type="password" required placeholder="Choose a strong password" :disabled="checkingSignup || !signupAllowed" />
          </div>
          <p v-if="message" class="notice" :class="{ ok: message.includes('success') }">{{ message }}</p>
          <button type="submit" class="submit-btn" :disabled="checkingSignup || !signupAllowed">
            {{ checkingSignup ? 'Checking availability...' : 'Create Account' }}
          </button>
        </form>
      </div>

      <p class="legal">
        By signing up, you agree to our <span>Security Terms</span> and acknowledge our multi-layered encryption policy.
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

.notice { margin: -4px 0 0; color: #f43f5e; font-size: 12px; font-weight: 600; }
.notice.ok { color: #10b981; }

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
.auth-page.dark .legal { color: #64748b; }

@media (max-width: 640px) {
  .auth-card { padding: 24px; border-radius: 24px; }
  .theme-btn { top: 16px; right: 16px; }
}
</style>
