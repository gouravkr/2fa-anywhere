<script setup>
import { ref, onMounted, computed, watch } from 'vue';
import { ShieldCheck, Settings, X, Sun, Moon, Search, Plus, LogOut, Pencil, Trash2, Eye, EyeClosed, Copy, CheckCheck, Frown, LockKeyhole } from 'lucide-vue-next';
import * as OTPAuth from 'otpauth';
import { encryptData, decryptData } from '../crypto/engine';
import axios from 'axios';
import SecuritySettings from './SecuritySettings.vue';

const props = defineProps(['session', 'onLogout']);

const tokens = ref([]);
const timeRemaining = ref(30);
const searchQuery = ref('');
const showAddModal = ref(false);
const showSettingsModal = ref(false);
const otpUri = ref('');
const layoutMode = ref('relaxed');
const editingTokenId = ref(null);
const copiedTokenId = ref('');
const visibleTokens = ref({});
const isDarkMode = ref(true);
const THEME_STORAGE_KEY = 'zeropass_dashboard_theme';

const showSecurityModal = ref(false);
const closeSecurityModal = () => {
  showSecurityModal.value = false;
};

const API_URL = import.meta.env.VITE_API_BASE_URL;
const TIMER_WINDOW_SECONDS = 30;

const newSecret = ref({
  sitename: '',
  username: '',
  secret: '',
  tags: '',
  category: 'Other',
});

const categoryOptions = ['Social', 'Work', 'Finance', 'Personal', 'Gaming', 'Other'];

const normalizeToken = (item) => {
  const sitename = item.sitename || item.siteName || '';
  const username = item.username || '';
  const tags = Array.isArray(item.tags)
    ? item.tags
    : (item.tags || '')
        .split(',')
        .map((t) => t.trim())
        .filter(Boolean);

  return {
    id: item.id || crypto.randomUUID(),
    sitename,
    username,
    secret: item.secret || '',
    category: item.category || 'Other',
    tags,
    createdAt: item.createdAt || Date.now(),
  };
};

const decryptVault = async () => {
  if (!props.session?.masterKey || !props.session?.encryptedData) return;

  try {
    const decryptedBuf = await decryptData(
      props.session.encryptedData,
      props.session.masterKey,
    );
    const decodedString = new TextDecoder().decode(decryptedBuf);
    const parsed = JSON.parse(decodedString);
    tokens.value = Array.isArray(parsed) ? parsed.map(normalizeToken) : [];
  } catch (e) {
    console.error('Decryption failed:', e);
    tokens.value = [];
  }
};

const syncVault = async (updatedList) => {
  const encryptedBlob = await encryptData(
    new TextEncoder().encode(JSON.stringify(updatedList)),
    props.session.masterKey,
  );

  await axios.post(`${API_URL}/sync`, {
    user_id: props.session.userId,
    encrypted_data: encryptedBlob,
  });
};

watch(
  otpUri,
  (val) => {
    if (!val.trim().startsWith('otpauth://')) return;

    try {
      const parsed = OTPAuth.URI.parse(val.trim());
      if (!parsed) return;

      newSecret.value.sitename = parsed.issuer || '';
      newSecret.value.username = parsed.label || '';
      newSecret.value.secret = parsed.secret.base32 || '';
    } catch (e) {
      console.error('Invalid URI:', e);
    }
  },
);

watch(
  () => props.session,
  (newVal) => {
    if (newVal?.masterKey) decryptVault();
  },
  { immediate: true, deep: true },
);

const filteredTokens = computed(() => {
  const query = searchQuery.value.trim().toLowerCase();
  if (!query) return tokens.value;

  return tokens.value.filter((t) => {
    const tagsText = (t.tags || []).join(' ').toLowerCase();
    return (
      t.sitename.toLowerCase().startsWith(query) ||
      t.username.toLowerCase().startsWith(query) ||
      (t.category || '').toLowerCase().startsWith(query) ||
      tagsText.startsWith(query)
    );
  });
});

const buildTopPrefixes = (tokenList, prefixLength, limit = 5) => {
  const freq = new Map();

  tokenList.forEach((token) => {
    const site = (token.sitename || '').trim();
    if (!site) return;

    const prefix = site.slice(0, prefixLength).toUpperCase();
    if (prefix.length < prefixLength) return;

    freq.set(prefix, (freq.get(prefix) || 0) + 1);
  });

  return [...freq.entries()]
    .sort((a, b) => {
      if (b[1] !== a[1]) return b[1] - a[1];
      return a[0].localeCompare(b[0]);
    })
    .slice(0, limit)
    .map(([prefix]) => prefix);
};

const topFirstLetters = computed(() => buildTopPrefixes(filteredTokens.value, 1, 8));
const topFirstTwoLetters = computed(() => buildTopPrefixes(filteredTokens.value, 2, 5));

const timerProgress = computed(() => {
  const pct = (timeRemaining.value / TIMER_WINDOW_SECONDS) * 100;
  return Math.max(0, Math.min(100, pct));
});

const progressClass = computed(() => {
  if (timeRemaining.value > 15) return 'progress-green';
  if (timeRemaining.value > 5) return 'progress-amber';
  return 'progress-red';
});

const gridClass = computed(() =>
  layoutMode.value === 'compact' ? 'token-grid compact-grid' : 'token-grid relaxed-grid',
);

const getCode = (secret) => {
  try {
    const totp = new OTPAuth.TOTP({ secret: secret.trim() });
    return totp.generate();
  } catch (e) {
    return 'ERROR';
  }
};

const formatToken = (token) => {
  if (!token || token.length < 6) return token;
  return `${token.slice(0, 3)} ${token.slice(3, 6)}`;
};

const copyToClipboard = async (token) => {
  const code = getCode(token.secret).replace(/\s/g, '');
  await navigator.clipboard.writeText(code);
  copiedTokenId.value = token.id;
  setTimeout(() => {
    if (copiedTokenId.value === token.id) copiedTokenId.value = '';
  }, 2000);
};

const toggleVisibility = (tokenId) => {
  visibleTokens.value[tokenId] = !visibleTokens.value[tokenId];
};

const handleLogout = () => {
  props.onLogout?.();
};

const applyTheme = (useDark) => {
  isDarkMode.value = useDark;
  document.documentElement.classList.toggle('dark', useDark);
  localStorage.setItem(THEME_STORAGE_KEY, useDark ? 'dark' : 'light');
};

const toggleTheme = () => {
  applyTheme(!isDarkMode.value);
};

const applySearchPrefix = (prefix) => {
  searchQuery.value = prefix;
};

const openAddModal = () => {
  editingTokenId.value = null;
  otpUri.value = '';
  newSecret.value = {
    sitename: '',
    username: '',
    secret: '',
    tags: '',
    category: 'Other',
  };
  showAddModal.value = true;
};

const startEdit = (token) => {
  editingTokenId.value = token.id;
  newSecret.value = {
    sitename: token.sitename,
    username: token.username,
    secret: token.secret,
    tags: (token.tags || []).join(', '),
    category: token.category || 'Other',
  };
  otpUri.value = '';
  showAddModal.value = true;
};

const deleteToken = async (token) => {
  try {
    const updatedList = tokens.value.filter((t) => t.id !== token.id);
    await syncVault(updatedList);
    tokens.value = updatedList;
  } catch (e) {
    alert('Failed to delete token');
  }
};

const saveSecret = async () => {
  if (!newSecret.value.sitename || !newSecret.value.secret) {
    alert('Site and Secret are required');
    return;
  }

  const userId = Number.parseInt(String(props.session?.userId), 10);
  if (!Number.isFinite(userId)) {
    alert('Invalid session user ID');
    return;
  }

  const payload = {
    sitename: newSecret.value.sitename.trim(),
    username: newSecret.value.username.trim(),
    secret: newSecret.value.secret.trim(),
    category: newSecret.value.category,
    tags: newSecret.value.tags
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean),
  };

  try {
    const updatedList = editingTokenId.value
      ? tokens.value.map((t) =>
          t.id === editingTokenId.value ? { ...t, ...payload } : t,
        )
      : [
          {
            ...payload,
            id: crypto.randomUUID(),
            createdAt: Date.now(),
          },
          ...tokens.value,
        ];

    await axios.post(`${API_URL}/sync`, {
      user_id: userId,
      encrypted_data: await encryptData(
        new TextEncoder().encode(JSON.stringify(updatedList)),
        props.session.masterKey,
      ),
    });

    tokens.value = updatedList;
    closeModal();
  } catch (e) {
    alert('Sync failed');
  }
};

const closeModal = () => {
  showAddModal.value = false;
  editingTokenId.value = null;
  otpUri.value = '';
  newSecret.value = {
    sitename: '',
    username: '',
    secret: '',
    tags: '',
    category: 'Other',
  };
};

onMounted(() => {
  const savedTheme = localStorage.getItem(THEME_STORAGE_KEY);
  if (savedTheme === 'dark' || savedTheme === 'light') {
    applyTheme(savedTheme === 'dark');
  } else {
    applyTheme(window.matchMedia('(prefers-color-scheme: dark)').matches);
  }

  setInterval(() => {
    timeRemaining.value = 30 - (Math.floor(Date.now() / 1000) % 30);
  }, 1000);

  decryptVault();
});
</script>

<template>
  <div class="dashboard-page" :class="{ dark: isDarkMode }">
    <header class="top-header">
      <div class="brand-wrap">
        <div class="brand-icon-wrap">
          <LockKeyhole class="brand-icon" aria-hidden="true" />
        </div>
        <div>
          <h1 class="brand-title">SecureAuth</h1>
          <p class="brand-subtitle">Enterprise MFA</p>
        </div>
      </div>

      <div class="header-actions">
        <button
          @click="toggleTheme"
          class="icon-btn"
          :title="isDarkMode ? 'Switch to Light Mode' : 'Switch to Dark Mode'"
        >
          <Sun v-if="isDarkMode" class="icon-sm" aria-hidden="true" />
          <Moon v-else class="icon-sm" aria-hidden="true" />
        </button>
        <button @click="showSettingsModal = true" class="icon-btn" title="Settings">
          <Settings />
        </button>
        <button @click="showSecurityModal=true" class="icon-btn" title="Security Settings">
          <ShieldCheck />
        </button>
        <button @click="handleLogout" class="logout-btn">
          <LogOut class="icon-xs" stroke="currentColor" aria-hidden="true" />
          <span>Logout</span>
        </button>
      </div>
    </header>

    <div class="sticky-toolbar">
      <div class="timer-bar-wrap" role="presentation" aria-hidden="true">
        <div class="timer-bar-fill" :class="progressClass" :style="{ width: `${timerProgress}%` }" />
      </div>
      <div class="toolbar-inner">
        <div class="search-wrap">
          <Search class="search-icon" aria-hidden="true" />
          <input v-model="searchQuery" type="text" placeholder="Search accounts, usernames, or tags..." class="search-input" />
        </div>
        <button @click="openAddModal" class="add-btn">
          <Plus class="icon-xs" aria-hidden="true" />
          <span>Add Token</span>
        </button>
      </div>
      <div class="quick-filters" v-if="topFirstLetters.length || topFirstTwoLetters.length">
        <div class="quick-filter-row" v-if="topFirstLetters.length && searchQuery.length == 0">
          <span class="quick-filter-label">Quick filter</span>
          <button
            v-for="letter in topFirstLetters"
            :key="`one-${letter}`"
            class="quick-filter-btn"
            @click="applySearchPrefix(letter)"
          >
            {{ letter }}
          </button>
        </div>
        <div class="quick-filter-row" v-if="topFirstTwoLetters.length && searchQuery.length == 1">
          <span class="quick-filter-label">Quick filter</span>
          <button
            v-for="pair in topFirstTwoLetters"
            :key="`two-${pair}`"
            class="quick-filter-btn"
            @click="applySearchPrefix(pair)"
          >
            {{ pair }}
          </button>
          <button @click="searchQuery=''" class="quick-filter-btn">Clear</button>
        </div>
        <div class="quick-filter-row" v-if="searchQuery.length > 1">
          <span class="quick-filter-label">Quick filter</span>
          <button @click="searchQuery=''" class="quick-filter-btn">Clear</button>
        </div>
        
      </div>
    </div>

    <main class="main-content">
      <div v-if="filteredTokens.length" :class="gridClass">
        <article v-for="t in filteredTokens" :key="t.id" class="token-card" :class="{ compact: layoutMode === 'compact' }">
          <div class="token-head">
            <div class="token-head-left">
              <div class="avatar">{{ t.sitename?.[0] || '?' }}</div>
              <div class="token-meta">
                <h3>{{ t.sitename }}</h3>
                <p v-if="layoutMode !== 'compact'">{{ t.username }}</p>
              </div>
            </div>
            <div class="token-head-actions">
              <button @click="startEdit(t)" class="mini-btn" title="Edit account">
                <Pencil class="icon-xxs" aria-hidden="true" />
              </button>
              <button @click="deleteToken(t)" class="mini-btn danger" title="Remove account">
                <Trash2 class="icon-xxs" stroke="currentColor" aria-hidden="true" />
              </button>
            </div>
          </div>

          <div class="token-code-wrap">
            <div class="token-code-display">
              <span class="token-code" :class="{ hidden: !visibleTokens[t.id] }">
                <span v-if="visibleTokens[t.id]">{{ formatToken(getCode(t.secret)) }}</span>
                <span v-else>••••••</span>
              </span>
              <div class="token-code-actions">
                <button @click="toggleVisibility(t.id)" class="code-btn" :title="visibleTokens[t.id] ? 'Hide code' : 'Show code'">
                  <Eye v-if="visibleTokens[t.id]"  class="icon-sm" aria-hidden="true" />
                  <EyeClosed v-else class="icon-sm" aria-hidden="true" />
                </button>
                <button @click="copyToClipboard(t)" class="code-btn" :class="{ copied: copiedTokenId === t.id }" title="Copy code" :disabled="!visibleTokens[t.id]">
                  <CheckCheck v-if="copiedTokenId === t.id" class="icon-sm" aria-hidden="true" />
                  <Copy v-else class="icon-sm" aria-hidden="true" />
                </button>
              </div>
            </div>
          </div>

          <div v-if="layoutMode !== 'compact'" class="token-tags">
            <span class="cat-chip">{{ t.category }}</span>
            <span v-for="tag in t.tags" :key="`${t.id}-${tag}`" class="tag-chip">#{{ tag }}</span>
          </div>
        </article>
      </div>

      <div v-else class="empty-state">
        <Frown class="empty-icon" aria-hidden="true" />
        <p class="empty-title">No tokens found</p>
        <p class="empty-copy">Try a different search or add a new account.</p>
      </div>
    </main>

    <footer class="dashboard-footer">&copy; 2024 SecureAuth. High-grade encryption for your digital life.</footer>

    <div v-if="showAddModal" class="modal-wrap">
      <div class="modal-backdrop" @click="closeModal" />
      <section class="modal-card wide-modal">
        <div class="modal-head">
          <h2>{{ editingTokenId ? 'Edit Account' : 'Add New Account' }}</h2>
          <button @click="closeModal" class="icon-btn">
            <X class="icon-sm" stroke="currentColor" aria-hidden="true" />
          </button>
        </div>

        <div class="modal-body">
          <div v-if="!editingTokenId" class="import-box">
            <label>Quick Import (OTP Auth URI)</label>
            <input v-model="otpUri" placeholder="Paste otpauth:// URI here..." class="text-input mono" />
            <p>Example: otpauth://totp/Issuer:user@mail.com?secret=XYZ...</p>
          </div>

          <div class="input-grid two-col">
            <div>
              <label>Service Name</label>
              <input v-model="newSecret.sitename" placeholder="e.g. Google, Amazon" class="text-input" />
            </div>
            <div>
              <label>Username / Email</label>
              <input v-model="newSecret.username" placeholder="e.g. name@example.com" class="text-input" />
            </div>
          </div>

          <div>
            <label>Secret Key</label>
            <input v-model="newSecret.secret" type="text" placeholder="Paste your 2FA secret here" class="text-input mono" />
          </div>

          <div class="input-grid two-col">
            <div>
              <label>Category</label>
              <select v-model="newSecret.category" class="text-input">
                <option v-for="option in categoryOptions" :key="option">{{ option }}</option>
              </select>
            </div>
            <div>
              <label>Tags</label>
              <input v-model="newSecret.tags" placeholder="comma, separated, tags" class="text-input" />
            </div>
          </div>
        </div>

        <div class="modal-footer">
          <button @click="closeModal" class="secondary-btn">Cancel</button>
          <button @click="saveSecret" class="primary-btn">{{ editingTokenId ? 'Update Account' : 'Secure Account' }}</button>
        </div>
      </section>
    </div>

    <div v-if="showSettingsModal" class="modal-wrap">
      <div class="modal-backdrop" @click="showSettingsModal = false" />
      <section class="modal-card">
        <div class="modal-head">
          <h2>App Settings</h2>
          <button @click="showSettingsModal = false" class="icon-btn">
            <X class="icon-sm" stroke="currentColor" aria-hidden="true" />
          </button>
        </div>

        <div class="settings-body">
          <section>
            <h3>Display Density</h3>
            <div class="layout-grid">
              <button @click="layoutMode = 'compact'" class="layout-opt" :class="{ active: layoutMode === 'compact' }">
                <strong>Compact</strong>
                <span>Higher density for power users. 2-4 cards per row.</span>
              </button>
              <button @click="layoutMode = 'relaxed'" class="layout-opt" :class="{ active: layoutMode === 'relaxed' }">
                <strong>Relaxed</strong>
                <span>Spacious layout for readability. 1-3 cards per row.</span>
              </button>
            </div>
          </section>

          <section>
            <h3>About</h3>
            <div class="about-box">
              <p>SecureAuth Version 1.2.0</p>
              <p>Built with end-to-end security principles.</p>
              <p>Data is stored locally using industry-standard encryption protocols.</p>
            </div>
          </section>
        </div>

        <div class="modal-footer single-end">
          <button @click="showSettingsModal = false" class="done-btn">Done</button>
        </div>
      </section>
    </div>

    <div v-if="showSecurityModal" class="modal-wrap">
      <div class="modal-backdrop" @click="closeSecurityModal" />
      <section class="modal-card">
        <div class="modal-head">
          <h2>Security Settings</h2>
          <button @click="closeSecurityModal" class="icon-btn">
            <X class="icon-sm" stroke="currentColor" aria-hidden="true" />
          </button>
        </div>
        <SecuritySettings
          :session="session"
          @logout="$emit('logout')"
          @close="closeSecurityModal"
        />
      </section>
    </div>
  </div>
</template>

<style scoped>
.dashboard-page {
  min-height: 100vh;
  display: flex;
  flex-direction: column;
  background: #f8fafc;
  color: #0f172a;
}

.top-header {
  background: #ffffff;
  border-bottom: 1px solid #e2e8f0;
  box-shadow: 0 1px 2px rgba(15, 23, 42, 0.06);
  padding: 16px;
  display: flex;
  align-items: center;
  justify-content: space-between;
}

.brand-wrap {
  display: flex;
  align-items: center;
  gap: 12px;
}

.brand-icon-wrap {
  width: 40px;
  height: 40px;
  border-radius: 10px;
  background: #4f46e5;
  display: grid;
  place-items: center;
  box-shadow: 0 10px 20px rgba(49, 46, 129, 0.35);
}

.brand-icon {
  width: 24px;
  height: 24px;
  color: #ffffff;
  stroke: currentColor;
}

.brand-title {
  margin: 0;
  font-size: 1.25rem;
  font-weight: 700;
}

.brand-subtitle {
  margin: 2px 0 0;
  font-size: 10px;
  font-weight: 700;
  letter-spacing: 0.13em;
  text-transform: uppercase;
  color: #4f46e5;
}

.header-actions {
  display: flex;
  align-items: center;
  gap: 8px;
}

.icon-btn {
  width: 36px;
  height: 36px;
  border: 0;
  border-radius: 8px;
  background: transparent;
  color: #64748b;
  display: grid;
  place-items: center;
  cursor: pointer;
}

.icon-btn:hover {
  background: #f1f5f9;
  color: #0f172a;
}

.logout-btn {
  border: 0;
  border-radius: 8px;
  background: transparent;
  color: #64748b;
  height: 36px;
  padding: 0 10px;
  display: inline-flex;
  align-items: center;
  gap: 8px;
  cursor: pointer;
  font-size: 14px;
  font-weight: 500;
}

.logout-btn:hover {
  color: #ef4444;
  background: rgba(239, 68, 68, 0.08);
}

.sticky-toolbar {
  position: sticky;
  top: 0;
  z-index: 30;
  backdrop-filter: blur(6px);
  background: rgba(255, 255, 255, 0.92);
  border-bottom: 1px solid #e2e8f0;
}

.timer-bar-wrap {
  width: 100%;
  height: 4px;
  background: #1e293b;
  overflow: hidden;
}

.timer-bar-fill {
  height: 100%;
  transition: width 1s linear;
}

.progress-green { background: #10b981; }
.progress-amber { background: #f59e0b; }
.progress-red { background: #f43f5e; }

.toolbar-inner {
  max-width: 1152px;
  margin: 0 auto;
  padding: 16px;
  display: flex;
  gap: 16px;
  align-items: center;
}

.quick-filters {
  max-width: 1152px;
  margin: 0 auto;
  padding: 0 16px 14px;
  display: grid;
  gap: 8px;
}

.quick-filter-row {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
}

.quick-filter-label {
  font-size: 11px;
  font-weight: 700;
  letter-spacing: 0.08em;
  text-transform: uppercase;
  color: #94a3b8;
}

.quick-filter-btn {
  border: 1px solid #cbd5e1;
  background: #ffffff;
  color: #475569;
  border-radius: 999px;
  height: 28px;
  min-width: 36px;
  padding: 0 10px;
  font-size: 12px;
  font-weight: 700;
  cursor: pointer;
}

.quick-filter-btn:hover {
  border-color: #818cf8;
  color: #4f46e5;
}

.search-wrap {
  position: relative;
  flex: 1;
}

.search-icon {
  width: 20px;
  height: 20px;
  color: #94a3b8;
  position: absolute;
  left: 12px;
  top: 50%;
  transform: translateY(-50%);
}

.search-input {
  width: 100%;
  height: 42px;
  border: 1px solid #e2e8f0;
  border-radius: 12px;
  background: #f8fafc;
  color: #0f172a;
  padding: 0 12px 0 40px;
  font-size: 14px;
  outline: 0;
}

.search-input:focus {
  border-color: #6366f1;
  box-shadow: 0 0 0 2px rgba(99, 102, 241, 0.25);
}

.add-btn {
  height: 42px;
  border: 0;
  border-radius: 12px;
  background: #4f46e5;
  color: #fff;
  padding: 0 18px;
  display: inline-flex;
  align-items: center;
  gap: 8px;
  font-size: 14px;
  font-weight: 600;
  cursor: pointer;
  box-shadow: 0 10px 18px rgba(79, 70, 229, 0.2);
}

.add-btn:hover { background: #6366f1; }

.main-content {
  flex: 1;
  max-width: 1152px;
  width: 100%;
  margin: 0 auto;
  padding: 32px 16px;
}

.token-grid {
  display: grid;
  gap: 24px;
}

.relaxed-grid {
  grid-template-columns: repeat(1, minmax(0, 1fr));
}

.compact-grid {
  grid-template-columns: repeat(2, minmax(0, 1fr));
}

@media (min-width: 768px) {
  .relaxed-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }

  .compact-grid {
    grid-template-columns: repeat(3, minmax(0, 1fr));
  }
}

@media (min-width: 1024px) {
  .relaxed-grid {
    grid-template-columns: repeat(3, minmax(0, 1fr));
  }

  .compact-grid {
    grid-template-columns: repeat(4, minmax(0, 1fr));
  }
}

.token-card {
  border: 1px solid #e2e8f0;
  border-radius: 16px;
  background: #ffffff;
  padding: 20px;
  box-shadow: 0 1px 2px rgba(15, 23, 42, 0.05);
  transition: all 200ms ease;
}

.token-card:hover {
  box-shadow: 0 18px 26px rgba(15, 23, 42, 0.1);
  border-color: #c7d2fe;
}

.token-card.compact {
  padding: 12px;
}

.token-head {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  margin-bottom: 16px;
}

.token-card.compact .token-head {
  margin-bottom: 8px;
}

.token-head-left {
  display: flex;
  align-items: center;
  gap: 8px;
  min-width: 0;
}

.avatar {
  width: 40px;
  height: 40px;
  border-radius: 10px;
  background: #f1f5f9;
  color: #94a3b8;
  font-weight: 700;
  display: grid;
  place-items: center;
  flex: 0 0 auto;
}

.token-card.compact .avatar {
  width: 32px;
  height: 32px;
  font-size: 14px;
}

.token-meta {
  min-width: 0;
}

.token-meta h3 {
  margin: 0;
  font-size: 1rem;
  font-weight: 700;
  color: #1e293b;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.token-card.compact .token-meta h3 {
  font-size: 14px;
}

.token-meta p {
  margin: 0;
  margin-top: 3px;
  font-size: 12px;
  color: #64748b;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.token-head-actions {
  display: flex;
  gap: 4px;
}

.mini-btn {
  width: 26px;
  height: 26px;
  border: 0;
  border-radius: 8px;
  background: transparent;
  color: #94a3b8;
  display: grid;
  place-items: center;
  cursor: pointer;
}

.mini-btn:hover {
  color: #4f46e5;
}

.mini-btn.danger:hover {
  color: #ef4444;
}

.token-code-wrap {
  margin-bottom: 18px;
}

.token-card.compact .token-code-wrap {
  margin-bottom: 8px;
}

.token-code-display {
  border: 1px solid #e2e8f0;
  border-radius: 12px;
  background: #f8fafc;
  padding: 14px 16px;
  display: flex;
  align-items: center;
  justify-content: space-between;
}

.token-card.compact .token-code-display {
  padding: 8px;
}

.token-code {
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, 'Liberation Mono', 'Courier New', monospace;
  font-size: 30px;
  font-weight: 600;
  letter-spacing: 0.08em;
  color: #4f46e5;
}

.token-code.hidden {
  color: #cbd5e1;
  filter: blur(4px);
  user-select: none;
}

.token-card.compact .token-code {
  font-size: 18px;
}

.token-code-actions {
  display: flex;
  align-items: center;
  gap: 4px;
}

.code-btn {
  width: 30px;
  height: 30px;
  border: 0;
  border-radius: 8px;
  background: transparent;
  color: #94a3b8;
  display: grid;
  place-items: center;
  cursor: pointer;
}

.code-btn:disabled {
  visibility: hidden;
}

.code-btn:hover {
  color: #475569;
}

.code-btn.copied {
  background: rgba(16, 185, 129, 0.16);
  color: #059669;
}

.token-tags {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
}

.cat-chip,
.tag-chip {
  border-radius: 6px;
  font-size: 10px;
  font-weight: 700;
  letter-spacing: 0.08em;
  text-transform: uppercase;
  padding: 4px 8px;
}

.cat-chip {
  border: 1px solid rgba(148, 163, 184, 0.35);
  background: rgba(148, 163, 184, 0.1);
  color: #334155;
}

.tag-chip {
  border: 1px solid #e2e8f0;
  background: #f1f5f9;
  color: #64748b;
  text-transform: none;
  letter-spacing: 0;
  font-weight: 500;
}

.empty-state {
  padding: 80px 0;
  text-align: center;
  color: #94a3b8;
}

.empty-icon {
  width: 64px;
  height: 64px;
  opacity: 0.2;
}

.empty-title {
  margin: 10px 0 0;
  font-size: 20px;
  font-weight: 500;
  color: #64748b;
}

.empty-copy {
  margin: 4px 0 0;
  font-size: 14px;
}

.dashboard-footer {
  border-top: 1px solid #e2e8f0;
  background: #f1f5f9;
  color: #94a3b8;
  font-size: 12px;
  text-align: center;
  padding: 24px 16px;
}

.modal-wrap {
  position: fixed;
  inset: 0;
  z-index: 60;
  display: grid;
  place-items: center;
  padding: 16px;
}

.modal-backdrop {
  position: absolute;
  inset: 0;
  background: rgba(2, 6, 23, 0.65);
  backdrop-filter: blur(8px);
}

.modal-card {
  position: relative;
  width: 100%;
  max-width: 440px;
  border-radius: 24px;
  overflow: hidden;
  background: #ffffff;
  border: 1px solid #e2e8f0;
  box-shadow: 0 30px 60px rgba(15, 23, 42, 0.3);
}

.wide-modal {
  max-width: 680px;
}

.modal-head {
  padding: 24px;
  border-bottom: 1px solid #e2e8f0;
  display: flex;
  align-items: center;
  justify-content: space-between;
}

.modal-head h2 {
  margin: 0;
  font-size: 20px;
  font-weight: 700;
}

.modal-body {
  padding: 24px;
  max-height: min(72vh, 700px);
  overflow-y: auto;
  display: grid;
  gap: 16px;
}

.import-box {
  border: 1px solid #c7d2fe;
  background: #eef2ff;
  border-radius: 16px;
  padding: 16px;
}

.import-box p {
  margin: 8px 0 0;
  font-size: 10px;
  color: rgba(79, 70, 229, 0.65);
}

.input-grid {
  display: grid;
  gap: 16px;
}

.two-col {
  grid-template-columns: repeat(1, minmax(0, 1fr));
}

@media (min-width: 768px) {
  .two-col {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}

label {
  display: block;
  margin-bottom: 8px;
  font-size: 11px;
  color: #94a3b8;
  text-transform: uppercase;
  letter-spacing: 0.08em;
  font-weight: 700;
}

.text-input {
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

.text-input:focus {
  border-color: #6366f1;
  box-shadow: 0 0 0 2px rgba(99, 102, 241, 0.25);
}

.text-input.mono {
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, 'Liberation Mono', 'Courier New', monospace;
}

.modal-footer {
  padding: 16px 24px 24px;
  display: flex;
  gap: 12px;
}

.single-end {
  justify-content: flex-end;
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

.settings-body {
  padding: 24px;
  display: grid;
  gap: 24px;
}

.settings-body h3 {
  margin: 0 0 12px;
  font-size: 16px;
}

.layout-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 12px;
}

.layout-opt {
  border: 2px solid #f1f5f9;
  border-radius: 16px;
  background: #fff;
  padding: 14px;
  text-align: left;
  cursor: pointer;
}

.layout-opt.active {
  border-color: #4f46e5;
  background: #eef2ff;
}

.layout-opt strong {
  color: #1e293b;
  display: block;
  margin-bottom: 4px;
}

.layout-opt span {
  font-size: 12px;
  color: #64748b;
}

.about-box {
  background: #f8fafc;
  border-radius: 16px;
  padding: 14px;
  font-size: 12px;
  color: #64748b;
}

.about-box p {
  margin: 0 0 8px;
}

.about-box p:last-child {
  margin-bottom: 0;
}

.done-btn {
  border: 0;
  height: 42px;
  border-radius: 12px;
  padding: 0 24px;
  background: #0f172a;
  color: #fff;
  font-weight: 700;
  cursor: pointer;
}

.icon-sm {
  width: 20px;
  height: 20px;
}

.icon-xs {
  width: 16px;
  height: 16px;
}

.icon-xxs {
  width: 14px;
  height: 14px;
}

.dashboard-page.dark {
  background: #020617;
  color: #e2e8f0;
}

.dashboard-page.dark .top-header {
  background: #020617;
  border-bottom-color: #1e293b;
  box-shadow: 0 1px 2px rgba(2, 6, 23, 0.5);
}

.dashboard-page.dark .brand-title {
  color: #f8fafc;
}

.dashboard-page.dark .icon-btn,
.dashboard-page.dark .logout-btn {
  color: #94a3b8;
}

.dashboard-page.dark .icon-btn:hover {
  background: #1e293b;
  color: #f8fafc;
}

.dashboard-page.dark .sticky-toolbar {
  background: rgba(2, 6, 23, 0.92);
  border-bottom-color: #1e293b;
}

.dashboard-page.dark .quick-filter-btn {
  border-color: #334155;
  background: #0f172a;
  color: #94a3b8;
}

.dashboard-page.dark .quick-filter-btn:hover {
  border-color: #6366f1;
  color: #c7d2fe;
}

.dashboard-page.dark .timer-bar-wrap {
  background: #0f172a;
}

.dashboard-page.dark .search-input {
  background: #1e293b;
  border-color: #334155;
  color: #e2e8f0;
}

.dashboard-page.dark .token-card {
  background: #0f172a;
  border-color: #1e293b;
}

.dashboard-page.dark .token-card:hover {
  border-color: #334155;
  box-shadow: 0 18px 26px rgba(2, 6, 23, 0.45);
}

.dashboard-page.dark .avatar {
  background: #1e293b;
  color: #64748b;
}

.dashboard-page.dark .token-meta h3 {
  color: #f8fafc;
}

.dashboard-page.dark .token-meta p {
  color: #94a3b8;
}

.dashboard-page.dark .mini-btn,
.dashboard-page.dark .code-btn {
  color: #94a3b8;
}

.dashboard-page.dark .mini-btn:hover {
  color: #818cf8;
}

.dashboard-page.dark .code-btn:hover {
  color: #e2e8f0;
}

.dashboard-page.dark .token-code-display {
  background: #020617;
  border-color: #1e293b;
}

.dashboard-page.dark .token-code.hidden {
  color: #334155;
}

.dashboard-page.dark .cat-chip {
  border-color: rgba(100, 116, 139, 0.55);
  background: rgba(100, 116, 139, 0.2);
  color: #cbd5e1;
}

.dashboard-page.dark .tag-chip {
  border-color: #334155;
  background: #1e293b;
  color: #94a3b8;
}

.dashboard-page.dark .empty-title {
  color: #cbd5e1;
}

.dashboard-page.dark .dashboard-footer {
  background: #020617;
  border-top-color: #1e293b;
  color: #64748b;
}

.dashboard-page.dark .modal-card {
  background: #0f172a;
  border-color: #1e293b;
}

.dashboard-page.dark .modal-head {
  border-bottom-color: #1e293b;
}

.dashboard-page.dark .text-input {
  background: #020617;
  border-color: #1e293b;
  color: #e2e8f0;
}

.dashboard-page.dark .import-box {
  background: rgba(79, 70, 229, 0.15);
  border-color: rgba(129, 140, 248, 0.35);
}

.dashboard-page.dark .secondary-btn {
  border-color: #334155;
  background: transparent;
  color: #cbd5e1;
}

.dashboard-page.dark .secondary-btn:hover {
  background: #1e293b;
}

.dashboard-page.dark .layout-opt {
  background: #0f172a;
  border-color: #1e293b;
}

.dashboard-page.dark .layout-opt.active {
  border-color: #6366f1;
  background: rgba(79, 70, 229, 0.18);
}

.dashboard-page.dark .layout-opt span,
.dashboard-page.dark .about-box {
  color: #94a3b8;
}

.dashboard-page.dark .layout-opt strong {
  color: #f8fafc;
  display: block;
  margin-bottom: 4px;
}

.dashboard-page.dark .about-box {
  background: #020617;
}

.dashboard-page.dark .done-btn {
  background: #f8fafc;
  color: #0f172a;
}

@media (max-width: 640px) {
  .top-header {
    padding: 12px;
  }

  .brand-subtitle,
  .logout-btn span,
  .add-btn span {
    display: none;
  }

  .toolbar-inner {
    padding: 12px;
    gap: 10px;
  }

  .quick-filters {
    padding: 0 12px 12px;
  }

  .main-content {
    padding: 20px 12px;
  }

  .compact-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
  
  .relaxed-grid {
    grid-template-columns: 1fr;
  }

  .layout-grid {
    grid-template-columns: 1fr;
  }
}
</style>
