<script setup>
import { ref } from 'vue';
import axios from 'axios';
import { saveSessionKey } from '../crypto/session';
import { deriveAuthHash, deriveStorageKey, b64ToBuf } from '../crypto/engine';

const email = ref('');
const password = ref('');
const message = ref('');
const emit = defineEmits(['login-success']);
const API_URL = import.meta.env.VITE_API_BASE_URL;

// Helper: Convert Base64 string back to ArrayBuffer
// const b64ToBuf = (b64) => Uint8Array.from(atob(b64), c => c.charCodeAt(0));

const handleLogin = async () => {
  try {
    // 1. Fetch Salt
    const saltRes = await axios.get(`${API_URL}/salt?email=${email.value}`);
    const salt = b64ToBuf(saltRes.data.kdf_salt);

    // 2. Derive both keys locally using engine.js
    const storageKey = await deriveStorageKey(password.value, salt);
    const authHash = await deriveAuthHash(password.value, salt);

    // 3. Login with the HASH, not the password
    const loginRes = await axios.post(`${API_URL}/login`, {
      email: email.value,
      password_hash: authHash 
    });

    const { encrypted_key, encrypted_data, user_id } = loginRes.data;

    // 4. Decrypt Master Key using the Storage Key
    const combinedKeyBuf = b64ToBuf(encrypted_key);
    const iv = combinedKeyBuf.slice(0, 12);
    const ciphertext = combinedKeyBuf.slice(12);

    const decryptedMasterKeyRaw = await window.crypto.subtle.decrypt(
      { name: "AES-GCM", iv: iv },
      storageKey,
      ciphertext
    );

    // 5. Finalize Session
    const masterKey = await window.crypto.subtle.importKey(
      "raw", decryptedMasterKeyRaw, "AES-GCM", true, ["encrypt", "decrypt"]
    );
    await saveSessionKey(masterKey);

    emit('login-success', {
      userId: user_id,
      masterKey: masterKey,
      encryptedData: encrypted_data
    });

  } catch (err) {
    message.value = "Login failed. Check your credentials.";
  }
};
</script>

<template>
  <div class="login-container">
    <h2>Unlock Your Vault</h2>
    <input v-model="email" type="email" placeholder="Email"  @keyup.enter="handleLogin"/>
    <input v-model="password" type="password" placeholder="Master Password"  @keyup.enter="handleLogin"/>
    <button @click="handleLogin" @keyup.enter="handleLogin">Login</button>
    <p>{{ message }}</p>
  </div>
</template>

<style scoped>
.login-container { display: flex; flex-direction: column; max-width: 300px; gap: 10px; margin: auto; }
input, button { padding: 10px; }
</style>