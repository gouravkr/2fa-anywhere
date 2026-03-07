<script setup>
import { ref, onMounted } from 'vue';
import Signup from './components/Signup.vue';
import Login from './components/Login.vue';
import Dashboard from './components/Dashboard.vue';
import Setup from './components/Setup.vue';
import { clearSession, getSessionKey } from './crypto/session';
import { b64ToBuf } from './crypto/engine';
import axios from 'axios';

const currentView = ref('login');
const userSession = ref(null);
const timeoutMinutes = parseInt(import.meta.env.VITE_SESSION_TIMEOUT_MINUTES) || 0;
const SESSION_TIMEOUT = timeoutMinutes * 60 * 1000;
const setupRequired = ref(false);
const API_URL = import.meta.env.VITE_API_BASE_URL;

const toUserIdInt = (value) => {
  const parsed = Number.parseInt(String(value), 10);
  return Number.isFinite(parsed) ? parsed : null;
};

const handleLoginSuccess = (data) => {
  const userId = toUserIdInt(data.userId);
  if (userId === null) {
    console.error('Invalid userId received on login:', data.userId);
    return;
  }
  const expiry = Date.now() + SESSION_TIMEOUT;
  userSession.value = { ...data, userId };
  
  if (SESSION_TIMEOUT > 0) {
    sessionStorage.setItem('auth_expiry', expiry.toString());
    sessionStorage.setItem('user_id', String(userId));
    sessionStorage.setItem('enc_data', data.encryptedData);
    sessionStorage.setItem('user_email', data.email || '');
    sessionStorage.setItem('user_salt', data.saltB64 || '');
    sessionStorage.setItem('auth_token', data.token || '');
    sessionStorage.setItem('is_admin', data.isAdmin ? 'true' : 'false');
  } else {
    console.log("Session timeout set to zero, running volatile memory mode.")
  }

  currentView.value = 'dashboard';
};

defineExpose({ handleLoginSuccess })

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
  if (SESSION_TIMEOUT === 0) return;

  const expiry = sessionStorage.getItem('auth_expiry');
  const userId = sessionStorage.getItem('user_id');
  const encData = sessionStorage.getItem('enc_data');
  const email = sessionStorage.getItem('user_email');
  const saltB64 = sessionStorage.getItem('user_salt');
  const token = sessionStorage.getItem('auth_token');
  const isAdmin = sessionStorage.getItem('is_admin');

  if (expiry && Date.now() < parseInt(expiry, 10)) {
    const savedKey = await getSessionKey();
    const parsedUserId = toUserIdInt(userId);

    if (savedKey && parsedUserId !== null) {
      userSession.value = {
        userId: parsedUserId,
        email: email || '',
        masterKey: savedKey,
        encryptedData: encData || '',
        token: token || '',
        isAdmin: isAdmin === 'true',
        salt: saltB64 ? b64ToBuf(saltB64) : null,
      };
      currentView.value = 'dashboard';
      return;
    }
  }

  await logout();
};

// onMounted(() => {
//   checkSession();
// });

onMounted(async () => {
  const res = await axios.get(`${API_URL}/check-setup`);
  if (res.data.setup_required) {
    setupRequired.value = true;
    currentView.value = 'setup'; // Switch to setup view
  } else {
    checkSession(); // Normal login flow
  }
});

setInterval(() => {
  if (SESSION_TIMEOUT === 0) return;
  
  const expiry = sessionStorage.getItem('auth_expiry');
  if (expiry && Date.now() > parseInt(expiry, 10)) {
    alert('Session expired for your security.');
    logout();
  }
}, 10000);
</script>

<template>
  <div id="app-container">
    <main>
      <Signup v-if="currentView === 'signup'" @success="currentView = 'login'" @go-login="currentView = 'login'" />

      <Login v-else-if="currentView === 'login'" @login-success="handleLoginSuccess" @go-signup="currentView = 'signup'" />

      <Dashboard v-else-if="currentView === 'dashboard'" :session="userSession" :on-logout="logout" />

      <Setup v-else-if="currentView === 'setup'" @success="currentView = 'login'" />
    </main>
  </div>
</template>

<style scoped>
#app-container {
  min-height: 100vh;
}
</style>
