<script setup>
import { ref } from 'vue';
import axios from 'axios';
import { saveSessionKey } from '../crypto/session';

const email = ref('');
const password = ref('');
const message = ref('');
const emit = defineEmits(['login-success']);
const API_URL = import.meta.env.VITE_API_BASE_URL;

// Helper: Convert Base64 string back to ArrayBuffer
const b64ToBuf = (b64) => Uint8Array.from(atob(b64), c => c.charCodeAt(0));

const handleLogin = async () => {
  try {
    // 1. Fetch the Salt from the backend
    const saltRes = await axios.get(`${API_URL}/salt?email=${email.value}`);
    const salt = b64ToBuf(saltRes.data.kdf_salt);

    // 2. Derive the "Storage Key" using the password and the retrieved salt
    const encoder = new TextEncoder();
    const baseKey = await window.crypto.subtle.importKey(
      "raw", encoder.encode(password.value), "PBKDF2", false, ["deriveKey"]
    );

    const storageKey = await window.crypto.subtle.deriveKey(
      {
        name: "PBKDF2",
        salt: salt,
        iterations: 600000,
        hash: "SHA-256",
      },
      baseKey,
      { name: "AES-GCM", length: 256 },
      false,
      ["decrypt"]
    );

    // 3. Send Login request to backend
    // Note: We use the same password string here because the backend hashes it again
    const loginRes = await axios.post(`${API_URL}/login`, {
      email: email.value,
      password_hash: password.value 
    });

    const { encrypted_key, encrypted_data, user_id } = loginRes.data;

    // 4. Decrypt the Master Key
    const combinedKeyBuf = b64ToBuf(encrypted_key);
    const iv = combinedKeyBuf.slice(0, 12);
    const ciphertext = combinedKeyBuf.slice(12);

    const decryptedMasterKeyRaw = await window.crypto.subtle.decrypt(
      { name: "AES-GCM", iv: iv },
      storageKey,
      ciphertext
    );

    // 5. Import the Master Key for future use (encrypting/decrypting the actual tokens)
    const masterKey = await window.crypto.subtle.importKey(
      "raw", decryptedMasterKeyRaw, "AES-GCM", true, ["encrypt", "decrypt"]
    );
    await saveSessionKey(masterKey)

    message.value = "Login Successful! Vault Unlocked.";

    // 6. Emit success to App.vue so it can switch to the Dashboard
    emit('login-success', {
      userId: user_id,
      masterKey: masterKey,
      encryptedData: encrypted_data // This will be decrypted in the Dashboard
    });

  } catch (err) {
    console.error(err);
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