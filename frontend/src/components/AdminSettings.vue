<template>
  <div class="admin-settings" :class="{ dark: effectiveDarkMode }">
    <div class="admin-body">
      <p class="admin-copy">
        Review users, manage signup access, and prepare admin elevation actions. Only current admins can access this view.
      </p>

      <section class="settings-card">
        <div class="settings-header">
          <div>
            <h3 class="settings-title">Public Signup</h3>
            <p class="settings-description">
              Control whether non-admin users can create accounts after initial setup.
            </p>
          </div>

          <button
            type="button"
            class="toggle-switch"
            :class="{ enabled: signupEnabled, disabled: settingsBusy }"
            :disabled="settingsBusy"
            :aria-pressed="signupEnabled"
            @click="toggleSignupEnabled"
          >
            <span class="toggle-thumb" />
          </button>
        </div>

        <p class="settings-state">
          {{ signupEnabled ? 'Signup is enabled' : 'Signup is disabled' }}
        </p>
        <p v-if="signupUpdatedOn" class="settings-meta">
          Last updated on {{ formatAuditDate(signupUpdatedOn) }}
          <span v-if="signupUpdatedBy">by user #{{ signupUpdatedBy }}</span>
        </p>
      </section>

      <p v-if="errorMessage" class="status-message error">{{ errorMessage }}</p>
      <p v-else-if="loading" class="status-message">Loading admin settings...</p>

      <div v-else class="users-table-wrap">
        <table class="users-table">
          <thead>
            <tr>
              <th>ID</th>
              <th>Email</th>
              <th>Role</th>
              <th>Action</th>
            </tr>
          </thead>
          <tbody>
            <tr v-if="users.length === 0">
              <td colspan="4" class="empty-row">No users found.</td>
            </tr>
            <tr v-for="user in users" :key="user.id">
              <td>{{ user.id }}</td>
              <td>{{ user.email }}</td>
              <td>
                <span class="role-pill" :class="{ admin: user.is_admin }">
                  {{ user.is_admin ? 'Admin' : 'User' }}
                </span>
              </td>
              <td>
                <button
                  v-if="!user.is_admin"
                  type="button"
                  class="action-btn elevate-btn"
                  :disabled="loadingUserId === user.id"
                  @click="elevateUser(user.id)"
                >
                  {{ loadingUserId === user.id ? 'Elevating...' : 'Elevate to Admin' }}
                </button>
                <button
                  v-else-if="canDemoteUser(user)"
                  type="button"
                  class="action-btn demote-btn"
                  :disabled="loadingUserId === user.id"
                  @click="demoteUser(user.id)"
                >
                  {{ loadingUserId === user.id ? 'Demoting...' : 'Demote to User' }}
                </button>
                <span v-else class="role-note">{{ getAdminActionLabel(user) }}</span>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>

    <div class="modal-footer">
      <button type="button" class="secondary-btn" @click="emit('close')">Close</button>
    </div>
  </div>
</template>

<script setup>
import { computed, onMounted, ref } from 'vue';
import axios from 'axios';

const props = defineProps({
  session: {
    type: Object,
    required: true,
  },
});

const emit = defineEmits(['close']);

const API_URL = import.meta.env.VITE_API_BASE_URL;
const users = ref([]);
const loading = ref(true);
const errorMessage = ref('');
const loadingUserId = ref(null);
const settingsBusy = ref(false);
const signupEnabled = ref(false);
const signupUpdatedBy = ref(null);
const signupUpdatedOn = ref('');
const effectiveDarkMode = computed(
  () =>
    (typeof document !== 'undefined' && document.documentElement.classList.contains('dark')),
);

const getAuthHeaders = () => {
  const token = String(props.session?.token || '').trim();
  if (!token) {
    throw new Error('Authentication token is missing. Please log in again.');
  }

  return {
    Authorization: `Bearer ${token}`,
  };
};

const applySignupSetting = (payload) => {
  signupEnabled.value = Boolean(payload?.signup_enabled);
  signupUpdatedBy.value = payload?.signup_setting?.updated_by ?? null;
  signupUpdatedOn.value = payload?.signup_setting?.updated_on || '';
};

const loadAdminData = async () => {
  loading.value = true;
  errorMessage.value = '';

  try {
    const headers = getAuthHeaders();
    const [usersResponse, settingsResponse] = await Promise.all([
      axios.get(`${API_URL}/users`, { headers }),
      axios.get(`${API_URL}/settings`, { headers }),
    ]);

    users.value = Array.isArray(usersResponse.data?.users) ? usersResponse.data.users : [];
    applySignupSetting(settingsResponse.data || {});
  } catch (err) {
    errorMessage.value = err.response?.data?.error || err.message || 'Failed to load admin data.';
  } finally {
    loading.value = false;
  }
};

const elevateUser = async (userId) => {
  loadingUserId.value = userId;
  errorMessage.value = '';

  try {
    await axios.post(
      `${API_URL}/users/elevate`,
      { user_id: userId },
      {
        headers: getAuthHeaders(),
      },
    );
    await loadAdminData();
  } catch (err) {
    errorMessage.value = err.response?.data?.error || err.message || 'Failed to elevate user.';
  } finally {
    loadingUserId.value = null;
  }
};

const demoteUser = async (userId) => {
  loadingUserId.value = userId;
  errorMessage.value = '';

  try {
    await axios.post(
      `${API_URL}/users/demote`,
      { user_id: userId },
      {
        headers: getAuthHeaders(),
      },
    );
    await loadAdminData();
  } catch (err) {
    errorMessage.value = err.response?.data?.error || err.message || 'Failed to demote user.';
  } finally {
    loadingUserId.value = null;
  }
};

const toggleSignupEnabled = async () => {
  settingsBusy.value = true;
  errorMessage.value = '';

  try {
    const response = await axios.put(
      `${API_URL}/settings/signup`,
      { signup_enabled: !signupEnabled.value },
      {
        headers: getAuthHeaders(),
      },
    );
    applySignupSetting(response.data || {});
  } catch (err) {
    errorMessage.value = err.response?.data?.error || err.message || 'Failed to update signup settings.';
  } finally {
    settingsBusy.value = false;
  }
};

const canDemoteUser = (user) =>
  Boolean(
    user?.is_admin &&
      Number(user?.id) !== 1 &&
      Number(user?.id) !== Number(props.session?.userId),
  );

const getAdminActionLabel = (user) => {
  const userId = Number(user?.id);
  const currentUserId = Number(props.session?.userId);

  if (!user?.is_admin) return '';
  if (userId === 1) return 'Superadmin, cannot be demoted';
  if (userId === currentUserId) return 'Self';
  return 'Already admin';
};

const formatAuditDate = (value) => {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return date.toLocaleString();
};

onMounted(() => {
  loadAdminData();
});
</script>

<style scoped>
.admin-settings {
  display: grid;
}

.admin-body {
  padding: 24px;
  display: grid;
  gap: 16px;
}

.admin-copy {
  margin: 0;
  color: #64748b;
  font-size: 14px;
}

.settings-card {
  border: 1px solid #e2e8f0;
  border-radius: 18px;
  padding: 16px 18px;
  background: linear-gradient(135deg, rgba(248, 250, 252, 0.98), rgba(241, 245, 249, 0.95));
  display: grid;
  gap: 8px;
}

.settings-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 16px;
}

.settings-title {
  margin: 0;
  font-size: 16px;
  color: #0f172a;
}

.settings-description {
  margin: 4px 0 0;
  color: #64748b;
  font-size: 13px;
}

.settings-state {
  margin: 0;
  color: #0f172a;
  font-size: 14px;
  font-weight: 700;
}

.settings-meta {
  margin: 0;
  color: #64748b;
  font-size: 12px;
}

.status-message {
  margin: 0;
  font-size: 14px;
  color: #475569;
}

.status-message.error {
  color: #dc2626;
}

.toggle-switch {
  width: 58px;
  height: 32px;
  border: 0;
  border-radius: 999px;
  padding: 4px;
  background: #cbd5e1;
  cursor: pointer;
  transition: background 0.2s ease;
}

.toggle-switch.enabled {
  background: #22c55e;
}

.toggle-switch.disabled {
  cursor: not-allowed;
  opacity: 0.65;
}

.toggle-thumb {
  display: block;
  width: 24px;
  height: 24px;
  border-radius: 999px;
  background: #ffffff;
  box-shadow: 0 4px 10px rgba(15, 23, 42, 0.16);
  transition: transform 0.2s ease;
}

.toggle-switch.enabled .toggle-thumb {
  transform: translateX(26px);
}

.users-table-wrap {
  border: 1px solid #e2e8f0;
  border-radius: 16px;
  overflow: auto;
  background: #f8fafc;
}

.users-table {
  width: 100%;
  border-collapse: collapse;
}

.users-table th,
.users-table td {
  padding: 12px 14px;
  text-align: left;
  border-bottom: 1px solid #e2e8f0;
  font-size: 14px;
}

.users-table th {
  background: #f8fafc;
  color: #64748b;
  font-size: 12px;
  letter-spacing: 0.06em;
  text-transform: uppercase;
}

.users-table tbody tr:last-child td {
  border-bottom: 0;
}

.empty-row {
  color: #94a3b8;
}

.role-pill {
  display: inline-flex;
  align-items: center;
  border-radius: 999px;
  padding: 4px 10px;
  background: #e2e8f0;
  color: #475569;
  font-size: 12px;
  font-weight: 700;
}

.role-pill.admin {
  background: rgba(79, 70, 229, 0.16);
  color: #4338ca;
}

.role-note {
  color: #64748b;
  font-size: 13px;
}

.action-btn {
  height: 40px;
  border: 0;
  border-radius: 12px;
  padding: 0 14px;
  font-size: 13px;
  font-weight: 700;
  cursor: pointer;
}

.action-btn:disabled {
  cursor: wait;
  opacity: 0.7;
}

.elevate-btn {
  background: #dcfce7;
  color: #166534;
}

.demote-btn {
  background: #fee2e2;
  color: #b91c1c;
}

.modal-footer {
  display: flex;
  justify-content: flex-end;
  padding: 0 24px 24px;
}

.secondary-btn {
  height: 40px;
  border-radius: 12px;
  border: 1px solid #cbd5e1;
  background: #ffffff;
  color: #0f172a;
  padding: 0 16px;
  font-weight: 700;
  cursor: pointer;
}

.admin-settings.dark .admin-copy,
.admin-settings.dark .settings-description,
.admin-settings.dark .settings-meta,
.admin-settings.dark .role-note {
  color: #94a3b8;
}

.admin-settings.dark .settings-card {
  border-color: rgba(71, 85, 105, 0.72);
  background: linear-gradient(135deg, rgba(15, 23, 42, 0.92), rgba(30, 41, 59, 0.9));
  box-shadow: inset 0 1px 0 rgba(148, 163, 184, 0.08);
}

.admin-settings.dark .settings-title,
.admin-settings.dark .settings-state {
  color: #e2e8f0;
}

.admin-settings.dark .status-message {
  color: #cbd5e1;
}

.admin-settings.dark .status-message.error {
  color: #fca5a5;
}

.admin-settings.dark .toggle-switch {
  background: rgba(71, 85, 105, 0.9);
}

.admin-settings.dark .toggle-switch.enabled {
  background: #16a34a;
}

.admin-settings.dark .toggle-thumb {
  background: #f8fafc;
}

.admin-settings.dark .users-table-wrap {
  border-color: rgba(71, 85, 105, 0.72);
  background: #0f172a;
}

.admin-settings.dark .users-table th {
  background: rgba(15, 23, 42, 0.95);
  color: #94a3b8;
  border-bottom-color: rgba(51, 65, 85, 0.9);
}

.admin-settings.dark .users-table td {
  color: #e2e8f0;
  border-bottom-color: rgba(51, 65, 85, 0.9);
}

.admin-settings.dark .empty-row {
  color: #64748b;
}

.admin-settings.dark .role-pill {
  background: rgba(71, 85, 105, 0.65);
  color: #cbd5e1;
}

.admin-settings.dark .role-pill.admin {
  background: rgba(79, 70, 229, 0.22);
  color: #c4b5fd;
}

.admin-settings.dark .elevate-btn {
  background: rgba(34, 197, 94, 0.18);
  color: #86efac;
}

.admin-settings.dark .demote-btn {
  background: rgba(248, 113, 113, 0.16);
  color: #fca5a5;
}

.admin-settings.dark .secondary-btn {
  border-color: rgba(71, 85, 105, 0.72);
  background: #0f172a;
  color: #e2e8f0;
}
</style>
