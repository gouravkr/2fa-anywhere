<template>
  <div class="admin-settings">
    <div class="admin-body">
      <p class="admin-copy">
        Review users and prepare admin elevation actions. Only current admins can access this view.
      </p>

      <p v-if="errorMessage" class="status-message error">{{ errorMessage }}</p>
      <p v-else-if="loading" class="status-message">Loading users...</p>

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
import { onMounted, ref } from 'vue';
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

const getAuthHeaders = () => {
  const token = String(props.session?.token || '').trim();
  if (!token) {
    throw new Error('Authentication token is missing. Please log in again.');
  }

  return {
    Authorization: `Bearer ${token}`,
  };
};

const loadUsers = async () => {
  loading.value = true;
  errorMessage.value = '';

  try {
    const response = await axios.get(`${API_URL}/users`, {
      headers: getAuthHeaders(),
    });
    users.value = Array.isArray(response.data?.users) ? response.data.users : [];
  } catch (err) {
    errorMessage.value = err.response?.data?.error || err.message || 'Failed to load users.';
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
    await loadUsers();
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
    await loadUsers();
  } catch (err) {
    errorMessage.value = err.response?.data?.error || err.message || 'Failed to demote user.';
  } finally {
    loadingUserId.value = null;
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

onMounted(() => {
  loadUsers();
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

.status-message {
  margin: 0;
  font-size: 14px;
  color: #475569;
}

.status-message.error {
  color: #dc2626;
}

.users-table-wrap {
  border: 1px solid #e2e8f0;
  border-radius: 16px;
  overflow: auto;
  background: #ffffff;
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
  color: #fff;
  padding: 0 16px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  font-size: 13px;
  font-weight: 600;
  cursor: pointer;
}

.elevate-btn {
  background: #4f46e5;
  box-shadow: 0 10px 18px rgba(79, 70, 229, 0.2);
}

.elevate-btn:hover {
  background: #6366f1;
}

.demote-btn {
  background: #dc2626;
  box-shadow: 0 10px 18px rgba(220, 38, 38, 0.18);
}

.demote-btn:hover {
  background: #ef4444;
}

.action-btn:disabled {
  opacity: 0.65;
  cursor: not-allowed;
}

.modal-footer {
  padding: 0 24px 24px;
  display: flex;
  justify-content: flex-end;
}

.secondary-btn {
  height: 40px;
  border-radius: 12px;
  border: 1px solid #e2e8f0;
  background: #ffffff;
  color: #475569;
  padding: 0 16px;
  font-size: 13px;
  font-weight: 600;
  cursor: pointer;
}

.secondary-btn:hover {
  background: #f8fafc;
}
</style>
