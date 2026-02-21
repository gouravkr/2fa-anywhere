<template>
  <form class="security-form" @submit.prevent="handleUpdate">
    <div class="security-body">
      <div class="field">
        <label class="field-label" for="current-password">Current Password</label>
        <input id="current-password" v-model="oldPassword" class="field-input" type="password" required />
      </div>

      <div class="field">
        <label class="field-label" for="new-password">New Password</label>
        <input id="new-password" v-model="newPassword" class="field-input" type="password" required />
      </div>

      <div class="field checkbox">
        <input id="rotate" v-model="rotateMasterKey" type="checkbox" />
        <label for="rotate">Rotate Master Encryption Key (Higher Security)</label>
      </div>
    </div>

    <p v-if="message" class="status-message" :class="{ error: isError }">{{ message }}</p>

    <div class="modal-footer">
      <button type="button" class="secondary-btn" @click="emit('close')" :disabled="loading">Cancel</button>
      <button :disabled="loading" type="submit" class="primary-btn">
        {{ loading ? 'Updating...' : 'Save New Security Settings' }}
      </button>
    </div>
  </form>
</template>

<script setup>
import { ref } from 'vue';
import {
  deriveStorageKey,
  deriveAuthHash,
  rewrapMasterKey,
  rotateAndEncryptAll,
  bufToB64,
} from '../crypto/engine';
import axios from 'axios';

const props = defineProps(['session']);
const emit = defineEmits(['logout', 'close']);

const oldPassword = ref('');
const newPassword = ref('');
const rotateMasterKey = ref(false);
const loading = ref(false);
const message = ref('');
const isError = ref(false);
const API_URL = import.meta.env.VITE_API_BASE_URL;

const handleUpdate = async () => {
  loading.value = true;
  isError.value = false;
  try {
    if (!oldPassword.value || !newPassword.value) {
      throw new Error('Both current and new password are required.');
    }
    if (!props.session?.email) {
      throw new Error('Session email is missing. Please log in again.');
    }
    if (!props.session?.salt) {
      throw new Error('Session salt is missing. Please log in again.');
    }
    if (!props.session?.masterKey) {
      throw new Error('Session key is missing. Please log in again.');
    }

    const newSalt = window.crypto.getRandomValues(new Uint8Array(16));

    const newStorageKey = await deriveStorageKey(newPassword.value, newSalt);
    const newAuthHash = await deriveAuthHash(newPassword.value, newSalt);
    const oldAuthHash = await deriveAuthHash(oldPassword.value, ensureBuf(props.session.salt));

    let payload = {
      email: props.session.email,
      old_password_hash: oldAuthHash,
      new_password_hash: newAuthHash,
      new_kdf_salt: bufToB64(newSalt),
    };

    if (rotateMasterKey.value) {
      const { newEncryptedKey, newEncryptedData } = await rotateAndEncryptAll(
        props.session.decryptedVault,
        newStorageKey,
      );
      payload.new_encrypted_key = newEncryptedKey;
      payload.new_encrypted_data = newEncryptedData;
    } else {
      const rawMasterKey = await window.crypto.subtle.exportKey('raw', props.session.masterKey);
      payload.new_encrypted_key = await rewrapMasterKey(rawMasterKey, newStorageKey);
    }

    await axios.post(`${API_URL}/update-security`, payload);

    message.value = 'Success! Logging you out for security...';
    setTimeout(() => emit('logout'), 1000);
  } catch (err) {
    isError.value = true;
    message.value = err.response?.data?.error || err.message || 'Update failed.';
  } finally {
    loading.value = false;
  }
};

function ensureBuf(data) {
  if (data instanceof Uint8Array) return data;
  try {
    return Uint8Array.from(atob(data), (c) => c.charCodeAt(0));
  } catch (e) {
    throw new Error('Invalid salt format');
  }
}
</script>

<style scoped>
.security-form {
  display: grid;
}

.security-body {
  padding: 24px;
  display: grid;
  gap: 16px;
}

.field {
  display: grid;
  gap: 8px;
}

.field-label {
  display: block;
  font-size: 11px;
  color: #94a3b8;
  text-transform: uppercase;
  letter-spacing: 0.08em;
  font-weight: 700;
}

.field-input {
  width: 100%;
  height: 46px;
  border: 1px solid #e2e8f0;
  border-radius: 12px;
  background: #f8fafc;
  color: #0f172a;
  padding: 0 14px;
  font-size: 14px;
  outline: 0;
}

.field-input:focus {
  border-color: #6366f1;
  box-shadow: 0 0 0 2px rgba(99, 102, 241, 0.25);
}

.checkbox {
  grid-template-columns: auto 1fr;
  align-items: center;
  column-gap: 10px;
}

.checkbox input {
  width: 16px;
  height: 16px;
  accent-color: #4f46e5;
}

.checkbox label {
  font-size: 13px;
  color: #475569;
}

.modal-footer {
  padding: 16px 24px 24px;
  display: flex;
  gap: 12px;
}

.secondary-btn,
.primary-btn {
  flex: 1;
  height: 46px;
  border-radius: 12px;
  font-size: 14px;
  font-weight: 600;
  cursor: pointer;
}

.secondary-btn {
  border: 1px solid #e2e8f0;
  background: #fff;
  color: #475569;
}

.secondary-btn:hover {
  background: #f8fafc;
}

.primary-btn {
  border: 0;
  color: #fff;
  background: #4f46e5;
  box-shadow: 0 10px 18px rgba(79, 70, 229, 0.25);
}

.primary-btn:hover {
  background: #6366f1;
}

.primary-btn:disabled,
.secondary-btn:disabled {
  opacity: 0.7;
  cursor: not-allowed;
}

.status-message {
  margin: 0 24px;
  padding: 12px 14px;
  border-radius: 12px;
  background: #ecfeff;
  border: 1px solid #a5f3fc;
  color: #0f766e;
  font-size: 13px;
}

.status-message.error {
  background: #fef2f2;
  border-color: #fecaca;
  color: #b91c1c;
}

.dashboard-page.dark .field-input {
  background: #020617;
  border-color: #1e293b;
  color: #e2e8f0;
}

.dashboard-page.dark .secondary-btn {
  border-color: #334155;
  background: transparent;
  color: #cbd5e1;
}

.dashboard-page.dark .secondary-btn:hover {
  background: #1e293b;
}

.dashboard-page.dark .checkbox label {
  color: #cbd5e1;
}

.dashboard-page.dark .status-message {
  background: rgba(34, 211, 238, 0.12);
  border-color: rgba(34, 211, 238, 0.35);
  color: #67e8f9;
}

.dashboard-page.dark .status-message.error {
  background: rgba(248, 113, 113, 0.12);
  border-color: rgba(248, 113, 113, 0.35);
  color: #fca5a5;
}
</style>
