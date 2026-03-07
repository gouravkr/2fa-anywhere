<template>
  <form class="security-form" @submit.prevent="handleUpdate">
    <div class="security-body">
      <div class="field">
        <label class="field-label" for="current-password">Current Password</label>
        <div class="password-input-wrap">
          <input
            id="current-password"
            v-model="oldPassword"
            class="field-input"
            :type="showOldPassword ? 'text' : 'password'"
            required
          />
          <button
            type="button"
            class="password-toggle-btn"
            @click="showOldPassword = !showOldPassword"
          >
            {{ showOldPassword ? 'Hide' : 'Show' }}
          </button>
        </div>
      </div>

      <div class="field">
        <label class="field-label" for="new-password">New Password</label>
        <div class="password-input-wrap">
          <input
            id="new-password"
            v-model="newPassword"
            class="field-input"
            :class="{
              'match-ok': hasNewPasswordInput && passwordsMatch,
              'match-error': hasNewPasswordInput && !passwordsMatch,
            }"
            :type="showNewPassword ? 'text' : 'password'"
            required
          />
          <button
            type="button"
            class="password-toggle-btn"
            @click="showNewPassword = !showNewPassword"
          >
            {{ showNewPassword ? 'Hide' : 'Show' }}
          </button>
        </div>
      </div>

      <div class="field">
        <label class="field-label" for="confirm-new-password">Confirm New Password</label>
        <div class="password-input-wrap">
          <input
            id="confirm-new-password"
            v-model="confirmNewPassword"
            class="field-input"
            :class="{
              'match-ok': hasNewPasswordInput && passwordsMatch,
              'match-error': hasNewPasswordInput && !passwordsMatch,
            }"
            :type="showConfirmPassword ? 'text' : 'password'"
            required
          />
          <button
            type="button"
            class="password-toggle-btn"
            @click="showConfirmPassword = !showConfirmPassword"
          >
            {{ showConfirmPassword ? 'Hide' : 'Show' }}
          </button>
        </div>
        <p
          v-if="hasNewPasswordInput"
          class="match-hint"
          :class="{ ok: passwordsMatch, error: !passwordsMatch }"
        >
          {{ passwordsMatch ? 'Passwords match' : 'Passwords do not match' }}
        </p>
      </div>

      <div class="field checkbox">
        <input id="rotate" v-model="rotateMasterKey" type="checkbox" />
        <label for="rotate">Rotate Master Encryption Key (Higher Security)</label>
      </div>
      <div class="security-warning" v-if="rotateMasterKey">Backup your vault before updating master key as a failsafe.</div>
    </div>

    <p v-if="message" class="status-message" :class="{ error: isError }">{{ message }}</p>

    <div class="modal-footer">
      <button type="button" class="secondary-btn" @click="emit('close')" :disabled="loading">Cancel</button>
      <button :disabled="!canSubmit" type="submit" class="primary-btn">
        {{ loading ? 'Updating...' : 'Update Settings' }}
      </button>
    </div>
  </form>
</template>

<script setup>
import { computed, ref } from 'vue';
import {
  deriveStorageKey,
  deriveAuthHash,
  decryptData,
  rewrapMasterKey,
  rotateAndEncryptAll,
  bufToB64,
} from '../crypto/engine';
import axios from 'axios';

const props = defineProps({
  session: {
    type: Object,
    required: true,
  },
  vaultJson: {
    type: String,
    default: '',
  },
});
const emit = defineEmits(['logout', 'close']);

const oldPassword = ref('');
const newPassword = ref('');
const confirmNewPassword = ref('');
const rotateMasterKey = ref(false);
const loading = ref(false);
const message = ref('');
const isError = ref(false);
const API_URL = import.meta.env.VITE_API_BASE_URL;
const showOldPassword = ref(false);
const showNewPassword = ref(false);
const showConfirmPassword = ref(false);

const passwordsMatch = computed(() => newPassword.value === confirmNewPassword.value);
const hasNewPasswordInput = computed(
  () => newPassword.value.length > 0 || confirmNewPassword.value.length > 0,
);
const canSubmit = computed(
  () =>
    !loading.value &&
    oldPassword.value.length > 0 &&
    newPassword.value.length > 0 &&
    confirmNewPassword.value.length > 0 &&
    passwordsMatch.value,
);

const resolveVaultJsonForRotation = async () => {
  if (typeof props.vaultJson === 'string' && props.vaultJson.trim().length > 0) {
    return props.vaultJson;
  }

  if (props.session?.encryptedData && props.session?.masterKey) {
    const decrypted = await decryptData(props.session.encryptedData, props.session.masterKey);
    return new TextDecoder().decode(decrypted);
  }

  throw new Error('Unable to resolve vault data for key rotation.');
};

const handleUpdate = async () => {
  loading.value = true;
  isError.value = false;
  try {
    if (!oldPassword.value || !newPassword.value || !confirmNewPassword.value) {
      throw new Error('All password fields are required.');
    }
    if (!passwordsMatch.value) {
      throw new Error('New password and confirmation must match.');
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
    if (!props.session?.token) {
      throw new Error('Authentication token is missing. Please log in again.');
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
      const currentVaultJson = await resolveVaultJsonForRotation();
      const { newEncryptedKey, newEncryptedData } = await rotateAndEncryptAll(
        currentVaultJson,
        newStorageKey,
      );
      payload.new_encrypted_key = newEncryptedKey;
      payload.new_encrypted_data = newEncryptedData;
    } else {
      const rawMasterKey = await window.crypto.subtle.exportKey('raw', props.session.masterKey);
      payload.new_encrypted_key = await rewrapMasterKey(rawMasterKey, newStorageKey);
    }

    await axios.post(`${API_URL}/update-security`, payload, {
      headers: {
        Authorization: `Bearer ${props.session.token}`,
      },
    });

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

.password-input-wrap {
  position: relative;
}

.password-input-wrap .field-input {
  padding-right: 68px;
}

.field-input:focus {
  border-color: #6366f1;
  box-shadow: 0 0 0 2px rgba(99, 102, 241, 0.25);
}

.password-toggle-btn {
  position: absolute;
  right: 10px;
  top: 50%;
  transform: translateY(-50%);
  border: 0;
  background: transparent;
  color: #6366f1;
  font-size: 12px;
  font-weight: 700;
  padding: 4px 6px;
  border-radius: 8px;
  cursor: pointer;
}

.password-toggle-btn:hover {
  background: rgba(99, 102, 241, 0.12);
}

.field-input.match-ok {
  border-color: #16a34a;
  box-shadow: 0 0 0 2px rgba(34, 197, 94, 0.2);
}

.field-input.match-error {
  border-color: #dc2626;
  box-shadow: 0 0 0 2px rgba(239, 68, 68, 0.18);
}

.match-hint {
  margin: 8px 0 0;
  font-size: 12px;
  font-weight: 600;
}

.match-hint.ok {
  color: #15803d;
}

.match-hint.error {
  color: #b91c1c;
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

.security-form .checkbox label {
  font-size: 12px;
  color: #64748b;
  font-weight: 500;
  line-height: 1.4;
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

.primary-btn:disabled {
  box-shadow: none;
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

.dashboard-page.dark .password-toggle-btn {
  color: #a5b4fc;
}

.dashboard-page.dark .password-toggle-btn:hover {
  background: rgba(99, 102, 241, 0.2);
}

.dashboard-page.dark .field-input.match-ok {
  border-color: #22c55e;
  box-shadow: 0 0 0 2px rgba(34, 197, 94, 0.2);
}

.dashboard-page.dark .field-input.match-error {
  border-color: #f87171;
  box-shadow: 0 0 0 2px rgba(248, 113, 113, 0.18);
}

.dashboard-page.dark .match-hint.ok {
  color: #86efac;
}

.dashboard-page.dark .match-hint.error {
  color: #fca5a5;
}

.dashboard-page.dark .secondary-btn {
  border-color: #334155;
  background: transparent;
  color: #cbd5e1;
}

.dashboard-page.dark .secondary-btn:hover {
  background: #1e293b;
}

:deep(.dashboard-page.dark) .security-form .checkbox label {
  color: #94a3b8;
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

.security-warning {
  color: #D97706;
  font-size: 13px;
  font-style: italic;  
}
</style>
