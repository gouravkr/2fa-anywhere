<script setup>
import { ref } from 'vue';
import axios from 'axios';
import {
  deriveAuthHash,
  deriveStorageKey,
  generateAndWrapMasterKey,
  bufToB64,
  encryptData
} from '../crypto/engine';

const email = ref('');
const password = ref('');
const message = ref('');
const API_URL = import.meta.env.VITE_API_BASE_URL;
const emit = defineEmits(['success']);

// Helper: Convert ArrayBuffer to Base64 (for sending to Go API)
// const bufToB64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)));

const handleSignup = async () => {
  try {
    const salt = window.crypto.getRandomValues(new Uint8Array(16));
    
    // 1. Derive the keys locally
    const storageKey = await deriveStorageKey(password.value, salt);
    const authHash = await deriveAuthHash(password.value, salt);

    // 2. Generate and Encrypt the Master Key
    const { masterKeyRaw, encryptedKeyB64 } = await generateAndWrapMasterKey(storageKey);

    // 3. Import the raw Master Key to encrypt an initial empty vault []
    const masterKey = await window.crypto.subtle.importKey(
      "raw", masterKeyRaw, "AES-GCM", true, ["encrypt", "decrypt"]
    );
    const initialData = await encryptData(new TextEncoder().encode("[]"), masterKey);

    // 4. Send EVERYTHING to the backend
    await axios.post(`${API_URL}/signup`, {
      email: email.value,
      password_hash: authHash,      // Proves who you are
      kdf_salt: bufToB64(salt),      // Needed to re-derive keys later
      encrypted_key: encryptedKeyB64, // The "Locked Box" containing your Master Key
      encrypted_data: initialData    // Your empty starting vault
    });

    message.value = "Account created successfully!";
    emit('success');
  } catch (err) {
    console.error(err);
    message.value = "Signup failed.";
  }
};

</script>

<template>
  <div class="signup-container">
    <h2>Create Zero-Knowledge Account</h2>
    <input v-model="email" type="email" placeholder="Email" />
    <input v-model="password" type="password" placeholder="Master Password" />
    <button @click="handleSignup">Sign Up</button>
    <p>{{ message }}</p>
  </div>
</template>

<style scoped>
.signup-container { display: flex; flex-direction: column; max-width: 300px; gap: 10px; margin: auto; padding-top: 50px; }
input, button { padding: 10px; }
</style>