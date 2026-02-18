<script setup>
import { ref, onMounted } from 'vue';
import Signup from './components/Signup.vue';
import Login from './components/Login.vue';
import Dashboard from './components/Dashboard.vue';
import { clearSession, getSessionKey } from './crypto/session';

const currentView = ref('login');
const userSession = ref(null);
const timeoutMinutes = parseInt(import.meta.env.VITE_SESSION_TIMEOUT_MINUTES) || 10;
const SESSION_TIMEOUT = timeoutMinutes * 60 * 1000; // 10 minutes in ms

const toUserIdInt = (value) => {
  const parsed = Number.parseInt(String(value), 10);
  return Number.isFinite(parsed) ? parsed : null;
};

const handleLoginSuccess = (data) => {
  const userId = toUserIdInt(data.userId);
  if (userId === null) {
    console.error("Invalid userId received on login:", data.userId);
    return;
  }

  const expiry = Date.now() + SESSION_TIMEOUT;
  userSession.value = { ...data, userId };
  
  // Save to sessionStorage (Note: we can't save the CryptoKey object directly, 
  // so we'll just keep the login state alive for now. 
  // For true persistence of the Key, we'd need to re-derive it or use IndexedDB)
  sessionStorage.setItem('auth_expiry', expiry.toString());
  sessionStorage.setItem('user_id', String(userId));
  sessionStorage.setItem('enc_data', data.encryptedData);

  currentView.value = 'dashboard';
};

const logout = async () => {
  userSession.value = null;
  currentView.value = 'login';

  try {
    await clearSession();
    sessionStorage.clear();
  } catch (err) {
    console.error('Cleanup failed:', err);
  }
};

const checkSession = async () => {
  const expiry = sessionStorage.getItem('auth_expiry');
  const userId = sessionStorage.getItem('user_id');
  const encData = sessionStorage.getItem('enc_data');

  if (expiry && Date.now() < parseInt(expiry)) {
    const savedKey = await getSessionKey();

    const parsedUserId = toUserIdInt(userId);
    if (savedKey && parsedUserId !== null) {
      userSession.value = {
        userId: parsedUserId,
        masterKey: savedKey,
        encryptedData: encData || '',
      };
      currentView.value = 'dashboard';
      return;
    }
  }

  await logout();
};

onMounted(() => {
  checkSession();
});

setInterval(() => {
  const expiry = sessionStorage.getItem('auth_expiry');
  if (expiry && Date.now() > parseInt(expiry)) {
    alert('Session expired for your security.');
    logout();
  }
}, 10000);
</script>

<template>
  <div id="app-container">
    <main>
      <Signup v-if="currentView === 'signup'" @success="currentView = 'login'" />

      <Login v-else-if="currentView === 'login'" @login-success="handleLoginSuccess" />

      <Dashboard v-else-if="currentView === 'dashboard'" :session="userSession" :on-logout="logout" />
    </main>

    <div v-if="!userSession" class="auth-actions">
      <button @click="currentView = 'signup'">Signup</button>
      <button @click="currentView = 'login'">Login</button>
    </div>
  </div>
</template>

<style scoped>
#app-container {
  min-height: 100vh;
}

.auth-actions {
  position: fixed;
  top: 16px;
  right: 16px;
  display: flex;
  gap: 8px;
}

.auth-actions button {
  border: 1px solid #cbd5e1;
  border-radius: 8px;
  background: #fff;
  color: #334155;
  padding: 8px 12px;
  cursor: pointer;
}
</style>
