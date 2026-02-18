<script setup>
import { ref, onMounted } from 'vue';
import Signup from './components/Signup.vue';
import Login from './components/Login.vue';
import Dashboard from './components/Dashboard.vue';
import { clearSession, getSessionKey } from './crypto/session';
import { encryptData } from './crypto/engine';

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
        encryptedData: encData || ""
      }
      currentView.value = 'dashboard';
      return;
    }
  }
  // if we get here, session is invalid or key is missing
  await logout();
};

onMounted(() => {
  checkSession();
});

const logout = async () => {
  console.log("Logging out...");
  // 1. Clear memory state immediately
  userSession.value = null;
  currentView.value = 'login';
  
  // 2. Clear storage and wait for it to finish
  try {
    await clearSession(); 
    sessionStorage.clear(); // Extra safety
    console.log("Storage cleared");
  } catch (err) {
    console.error("Cleanup failed:", err);
  }
};

setInterval(() => {
  const expiry = sessionStorage.getItem('auth_expiry');
  if (expiry && Date.now() > parseInt(expiry)) {
    alert("Session expired for your security.");
    logout();
  }
}, 10000);

</script>

<template>
  <div id="app-container">
    <header>
      <h1>ZeroPass 2FA</h1>
      <div v-if="!userSession" class="auth-actions">
        <button @click="currentView = 'signup'">Signup</button>
        <button @click="currentView = 'login'">Login</button>
      </div>
      <button v-else @click="logout" class="logout-btn">
        <svg
          class="logout-icon"
          viewBox="0 0 24 24"
          aria-hidden="true"
          focusable="false"
        >
          <path
            d="M16 17v-2h-6v-6h6V7l5 5-5 5ZM3 4h9v2H5v12h7v2H3V4Z"
            fill="currentColor"
          />
        </svg>
        <span>Logout</span>
      </button>
    </header>

    <main>
      <Signup v-if="currentView === 'signup'" @success="currentView = 'login'" />

      <Login
        v-else-if="currentView === 'login'"
        @login-success="handleLoginSuccess"
      />

      <Dashboard
        v-else-if="currentView === 'dashboard'"
        :session="userSession"
      />
    </main>
  </div>
</template>

<style scoped>
header {
  display: flex;
  align-items: center;
  justify-content: space-between;
}

header h1 {
  margin: 0;
}

.auth-actions {
  display: flex;
  gap: 8px;
}

.logout-btn {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  border: 1px solid #cfd9ea;
  border-radius: 10px;
  background: #fff;
  padding: 9px 13px;
  color: #213d6b;
  cursor: pointer;
}

.logout-icon {
  width: 16px;
  height: 16px;
}

</style>
