<script setup>
import { ref, onMounted } from 'vue';
import Signup from './components/Signup.vue';
import Login from './components/Login.vue';
import Dashboard from './components/Dashboard.vue';
import { clearSession, getSessionKey } from './crypto/session';
import { b64ToBuf } from './crypto/engine';

const currentView = ref('login');
const userSession = ref(null);
const timeoutMinutes = parseInt(import.meta.env.VITE_SESSION_TIMEOUT_MINUTES) || 0;
const SESSION_TIMEOUT = timeoutMinutes * 60 * 1000;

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
  console.log(userSession.value)
  
  if (SESSION_TIMEOUT > 0) {
    sessionStorage.setItem('auth_expiry', expiry.toString());
    sessionStorage.setItem('user_id', String(userId));
    sessionStorage.setItem('enc_data', data.encryptedData);
    sessionStorage.setItem('user_email', data.email || '');
    sessionStorage.setItem('user_salt', data.saltB64 || '');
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

  if (expiry && Date.now() < parseInt(expiry, 10)) {
    const savedKey = await getSessionKey();
    const parsedUserId = toUserIdInt(userId);

    if (savedKey && parsedUserId !== null) {
      userSession.value = {
        userId: parsedUserId,
        email: email || '',
        masterKey: savedKey,
        encryptedData: encData || '',
        salt: saltB64 ? b64ToBuf(saltB64) : null,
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
    </main>
  </div>
</template>

<style scoped>
#app-container {
  min-height: 100vh;
}
</style>
