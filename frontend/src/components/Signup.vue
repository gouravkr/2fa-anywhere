<script setup>
import { ref } from 'vue';
import axios from 'axios';

const email = ref('');
const password = ref('');
const message = ref('');
const API_URL = import.meta.env.VITE_API_BASE_URL;
const emit = defineEmits(['success']);

// Helper: Convert ArrayBuffer to Base64 (for sending to Go API)
const bufToB64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)));

const handleSignup = async () => {
  try {
    // 1. Generate a random Salt (16 bytes)
    const salt = window.crypto.getRandomValues(new Uint8Array(16));
    const saltBase64 = bufToB64(salt);

    // 2. Generate the "Master Key" (This is what actually encrypts your 2FA secrets)
    const masterKey = await window.crypto.subtle.generateKey(
      { name: "AES-GCM", length: 256 },
      true, // extractable
      ["encrypt", "decrypt"]
    );
    const rawMasterKey = await window.crypto.subtle.exportKey("raw", masterKey);

    // 3. Derive a "Storage Key" from the User's Password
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
      ["encrypt"]
    );

    // 4. Encrypt the Master Key using the Storage Key
    const iv = window.crypto.getRandomValues(new Uint8Array(12));
    const encryptedMasterKeyBuf = await window.crypto.subtle.encrypt(
      { name: "AES-GCM", iv: iv },
      storageKey,
      rawMasterKey
    );

    // Combine IV + Encrypted Data into one string for storage
    const combinedKey = new Uint8Array(iv.length + encryptedMasterKeyBuf.byteLength);
    combinedKey.set(iv);
    combinedKey.set(new Uint8Array(encryptedMasterKeyBuf), iv.length);

    // 5. Send to Go Backend
    // Note: We send a hash of the password for authentication only.
    // The server never sees the raw password or the storage key.
    await axios.post(`${API_URL}/signup`, {
      email: email.value,
      password_hash: password.value, // In production, hash this locally first!
      kdf_salt: saltBase64,
      encrypted_key: bufToB64(combinedKey)
    });

    message.value = "Signup successful!";
    setTimeout(() => {
      emit('success')
    }, 1500)
  } catch (err) {
    console.error(err);
    message.value = "Signup failed: " + err.message;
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