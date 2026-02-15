<script setup>
import { ref } from 'vue';
import Signup from './components/Signup.vue';
import Login from './components/Login.vue';
import Dashboard from './components/Dashboard.vue';

const currentView = ref('login');

const userSession = ref(null);

const handleLoginSuccess = (data) => {
  userSession.value = data;
  currentView.value = 'dashboard';
}
</script>

<template>
  <div id="app-container">
    <header>
      <h1>ZeroPass 2FA</h1>
      <div v-if="!userSession">
        <button @click="currentView = 'signup'">Signup</button>
        <button @click="currentView = 'login'">Login</button>
      </div>
      <button v-else @click="userSession = null; currentView = 'login'">Logout</button>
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

</style>
