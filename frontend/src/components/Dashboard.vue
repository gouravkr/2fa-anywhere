<script setup>
import { ref, onMounted, onBeforeUnmount, computed, watch } from 'vue';
import { ShieldCheck, Settings, X, Sun, Moon, Search, Plus, LogOut, Pencil, Trash2, Eye, EyeClosed, Copy, CheckCheck, Frown, Import, Download, Users } from 'lucide-vue-next';
import * as OTPAuth from 'otpauth';
import { encryptData, decryptData } from '../crypto/engine';
import axios from 'axios';
import SecuritySettings from './SecuritySettings.vue';
import AppSettingsPanel from './AppSettingsPanel.vue';
import AddTokenModal from './AddTokenModal.vue';
import BulkImport from './BulkImport.vue';
import AdminSettings from './AdminSettings.vue';
import logo from '../assets/icons/logo.png';
import logoFull from '../assets/icons/logo_full.png';

const props = defineProps(['session', 'onLogout']);

const tokens = ref([]);
const timeRemaining = ref(30);
const otpNowMs = ref(Date.now());
const searchQuery = ref('');
const showAddModal = ref(false);
const showSettingsModal = ref(false);
const otpUri = ref('');
const layoutMode = ref('compact');
const editingTokenId = ref(null);
const copiedTokenId = ref('');
const visibleTokens = ref({});
const isDarkMode = ref(true);
const THEME_STORAGE_KEY = 'zeropass_dashboard_theme';
const HIDE_OTP_DEFAULT_KEY = 'zeropass_hide_otp_default';
const hideOtpByDefault = ref(true);
const showDeleteConfirm = ref(false);
const deleteConfirmPosition = ref({ x: 0, y: 0 });
const pendingDeleteToken = ref(null);
const deletePopoverRef = ref(null);
const showUndoToast = ref(false);
const recentlyDeleted = ref(null);
const failedIssuerIconSlugs = ref(new Set());
let undoTimeoutId;
let timerIntervalId;

const showSecurityModal = ref(false);
const showImportModal = ref(false);
const showExportModal = ref(false);
const showAdminSettingsModal = ref(false);
const exportCopied = ref(false);

const closeSecurityModal = () => {
  showSecurityModal.value = false;
};

const API_URL = import.meta.env.VITE_API_BASE_URL;
const TIMER_WINDOW_SECONDS = 30;
const SESSION_TIMEOUT_MINUTES = parseInt(import.meta.env.VITE_SESSION_TIMEOUT_MINUTES) || 0;

const newSecret = ref({
  sitename: '',
  username: '',
  secret: '',
  tags: '',
  category: 'Other',
  customIconDataUrl: '',
});

const categoryOptions = ['Social', 'Work', 'Finance', 'Personal', 'Gaming', 'Other'];
const DASHBOARD_ICON_BASE_URL = 'https://cdn.jsdelivr.net/gh/walkxcode/dashboard-icons/png';
const ISSUER_ICON_ALIASES = {
  'google workspace': 'google',
  'microsoft 365': 'microsoft',
  'office 365': 'microsoft',
  'x (twitter)': 'twitter',
  x: 'twitter',
  amazonaws: 'aws',
  aws: 'aws',
  bankofamerica: 'bank-of-america',
  binanceus: 'binance',
};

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
    customIconDataUrl: item.customIconDataUrl || item.customIcon || '',
    createdAt: item.createdAt || Date.now(),
  };
};

const issuerToIconSlug = (issuer) => {
  const normalized = (issuer || '')
    .toLowerCase()
    .trim()
    .replace(/&/g, ' and ')
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '');

  return ISSUER_ICON_ALIASES[normalized] || normalized;
};

const getIssuerIconUrl = (issuer) => {
  const slug = issuerToIconSlug(issuer);
  if (!slug || failedIssuerIconSlugs.value.has(slug)) return '';
  return `${DASHBOARD_ICON_BASE_URL}/${slug}.png`;
};

const handleIssuerIconError = (issuer) => {
  const slug = issuerToIconSlug(issuer);
  if (!slug) return;
  const next = new Set(failedIssuerIconSlugs.value);
  next.add(slug);
  failedIssuerIconSlugs.value = next;
};

const handleTokenIconError = (token) => {
  if (token.customIconDataUrl) {
    token.customIconDataUrl = '';
    return;
  }
  handleIssuerIconError(token.sitename);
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
  }, getAuthConfig());

  if (SESSION_TIMEOUT_MINUTES > 0) {
    sessionStorage.setItem('enc_data', encryptedBlob);
  }
};

const toDupKey = (sitename, username) =>
  `${(sitename || '').trim().toLowerCase()}::${(username || '').trim().toLowerCase()}`;

const getSessionUserId = () => {
  const userId = Number.parseInt(String(props.session?.userId), 10);
  return Number.isFinite(userId) ? userId : null;
};

const getAuthConfig = () => {
  const token = String(props.session?.token || '').trim();
  if (!token) {
    throw new Error('Authentication token is missing. Please log in again.');
  }

  return {
    headers: {
      Authorization: `Bearer ${token}`,
    },
  };
};

const resetNewSecret = () => {
  newSecret.value = {
    sitename: '',
    username: '',
    secret: '',
    tags: '',
    category: 'Other',
    customIconDataUrl: '',
  };
};

const persistTokenList = async (updatedList) => {
  const userId = getSessionUserId();
  if (userId === null) {
    throw new Error('Invalid session user ID');
  }

  await syncVault(updatedList);
  tokens.value = updatedList;
};

const toTokenPayload = (token) => ({
  sitename: (token?.sitename || '').trim(),
  username: (token?.username || '').trim(),
  secret: (token?.secret || '').trim(),
  category: token?.category || 'Other',
  customIconDataUrl: token?.customIconDataUrl || '',
  tags: Array.isArray(token?.tags)
    ? token.tags.map((tag) => String(tag).trim()).filter(Boolean)
    : String(token?.tags || '')
        .split(',')
        .map((tag) => tag.trim())
        .filter(Boolean),
});

const exportUrisText = computed(() =>
  tokens.value
    .map((token) => {
      const sitename = (token?.sitename || '').trim();
      const username = (token?.username || '').trim();
      const secret = (token?.secret || '').trim();
      if (!sitename || !secret) return '';

      const label = username ? `${sitename}:${username}` : sitename;
      const query = new URLSearchParams({
        secret,
        issuer: sitename,
      });
      return `otpauth://totp/${encodeURIComponent(label)}?${query.toString()}`;
    })
    .filter(Boolean)
    .join('\n'),
);

const copyExportUris = async () => {
  if (!exportUrisText.value) return;
  await navigator.clipboard.writeText(exportUrisText.value);
  exportCopied.value = true;
  setTimeout(() => {
    exportCopied.value = false;
  }, 2000);
};

const onKeyDown = (e) => {
  if (e.key !== 'Escape') return;

  if (showDeleteConfirm.value) {
    closeDeleteConfirm();
    return;
  }
  if (showSecurityModal.value) {
    closeSecurityModal();
    return
  }
  if (showSettingsModal.value) {
    showSettingsModal.value = false;
    return;
  }
  if (showAdminSettingsModal.value) {
    showAdminSettingsModal.value = false;
    return;
  }
  if (showExportModal.value) {
    showExportModal.value = false;
    return;
  }
  if (showAddModal.value) {
    closeModal();
    return
  }
}

const onDocumentPointerDown = (e) => {
  if (!showDeleteConfirm.value || !deletePopoverRef.value) return;
  if (deletePopoverRef.value.contains(e.target)) return;
  closeDeleteConfirm();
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

const setAllTokenVisibility = (isVisible) => {
  const next = {};
  tokens.value.forEach((t) => {
    next[t.id] = isVisible;
  });
  visibleTokens.value = next;
};

const reconcileTokenVisibility = () => {
  const next = {};
  tokens.value.forEach((t) => {
    if (Object.prototype.hasOwnProperty.call(visibleTokens.value, t.id)) {
      next[t.id] = visibleTokens.value[t.id];
      return;
    }
    next[t.id] = !hideOtpByDefault.value;
  });
  visibleTokens.value = next;
};

watch(tokens, () => {
  reconcileTokenVisibility();
});

watch(hideOtpByDefault, (newVal) => {
  localStorage.setItem(HIDE_OTP_DEFAULT_KEY, newVal ? 'true' : 'false');
  setAllTokenVisibility(!newVal);
});

const filteredTokens = computed(() => {
  const query = searchQuery.value.trim().toLowerCase();
  let base = tokens.value;
  if (query.length > 0) {
    base = tokens.value.filter((t) => {
      const tagsText = (t.tags || []).join(' ').toLowerCase();
      return (
        t.sitename.toLowerCase().startsWith(query) ||
        t.username.toLowerCase().startsWith(query) ||
        (t.category || '').toLowerCase().startsWith(query) ||
        tagsText.startsWith(query)
      );
    });
  }
  return [...base].sort((a, b) => {
    const siteCompare = (a.sitename || '').localeCompare(b.sitename || '', undefined, { sensitivity: 'base' });
    if (siteCompare !== 0) return siteCompare;
    return (a.username || '').localeCompare(b.username || '', undefined, { sensitivity: 'base' });
  });
});

const hasDuplicateServiceUser = computed(() => {
  if (editingTokenId.value) return false;

  const service = newSecret.value.sitename.trim().toLowerCase();
  const username = newSecret.value.username.trim().toLowerCase();
  if (!service || !username) return false;

  return tokens.value.some((t) => {
    const tService = (t.sitename || '').trim().toLowerCase();
    const tUser = (t.username || '').trim().toLowerCase();
    return tService === service && tUser === username;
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

const getCode = (secret, timestamp = otpNowMs.value) => {
  try {
    const totp = new OTPAuth.TOTP({ secret: secret.trim() });
    return totp.generate({ timestamp });
  } catch (e) {
    return 'ERROR';
  }
};

const formatToken = (token) => {
  if (!token || token.length < 6) return token;
  return `${token.slice(0, 3)} ${token.slice(3, 6)}`;
};

const copyToClipboard = async (token) => {
  const code = getCode(token.secret, otpNowMs.value).replace(/\s/g, '');
  await navigator.clipboard.writeText(code);
  copiedTokenId.value = token.id;
  setTimeout(() => {
    if (copiedTokenId.value === token.id) copiedTokenId.value = '';
  }, 2000);
};

const isTokenVisible = (tokenId) => {
  if (Object.prototype.hasOwnProperty.call(visibleTokens.value, tokenId)) {
    return visibleTokens.value[tokenId];
  }
  return !hideOtpByDefault.value;
};

const toggleVisibility = (tokenId) => {
  visibleTokens.value[tokenId] = !isTokenVisible(tokenId);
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
  resetNewSecret();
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
    customIconDataUrl: token.customIconDataUrl || '',
  };
  otpUri.value = '';
  showAddModal.value = true;
};

const requestDeleteToken = (evt, token) => {
  pendingDeleteToken.value = token;
  const margin = 12;
  const popoverWidth = 280;
  const popoverHeight = 110;
  const viewportWidth = window.innerWidth;
  const viewportHeight = window.innerHeight;

  let x = evt.clientX + 10;
  let y = evt.clientY + 10;

  if (x + popoverWidth + margin > viewportWidth) {
    x = Math.max(margin, evt.clientX - popoverWidth - 10);
  }
  if (y + popoverHeight + margin > viewportHeight) {
    y = Math.max(margin, evt.clientY - popoverHeight - 10);
  }

  deleteConfirmPosition.value = { x, y };
  showDeleteConfirm.value = true;
};

const closeDeleteConfirm = () => {
  showDeleteConfirm.value = false;
  pendingDeleteToken.value = null;
};

const clearUndoTimer = () => {
  if (!undoTimeoutId) return;
  clearTimeout(undoTimeoutId);
  undoTimeoutId = undefined;
};

const scheduleUndoExpiry = () => {
  clearUndoTimer();
  undoTimeoutId = setTimeout(() => {
    showUndoToast.value = false;
    recentlyDeleted.value = null;
  }, 3000);
};

const confirmDeleteToken = async () => {
  const token = pendingDeleteToken.value;
  if (!token) return;

  closeDeleteConfirm();
  const removedIndex = tokens.value.findIndex((t) => t.id === token.id);
  if (removedIndex < 0) return;

  const updatedList = tokens.value.filter((t) => t.id !== token.id);
  try {
    await syncVault(updatedList);
    tokens.value = updatedList;
    recentlyDeleted.value = { token, index: removedIndex };
    showUndoToast.value = true;
    scheduleUndoExpiry();
  } catch (e) {
    alert('Failed to delete token');
  }
};

const undoDeleteToken = async () => {
  if (!recentlyDeleted.value) return;

  const { token, index } = recentlyDeleted.value;
  const restoredList = [...tokens.value];
  const safeIndex = Math.min(Math.max(index, 0), restoredList.length);
  restoredList.splice(safeIndex, 0, token);

  try {
    await syncVault(restoredList);
    tokens.value = restoredList;
    showUndoToast.value = false;
    recentlyDeleted.value = null;
    clearUndoTimer();
  } catch (e) {
    alert('Failed to undo delete');
  }
};

const saveSecret = async () => {
  if (!newSecret.value.sitename || !newSecret.value.secret) {
    alert('Site and Secret are required');
    return;
  }

  const payload = toTokenPayload(newSecret.value);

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

    await persistTokenList(updatedList);
    closeModal();
  } catch (e) {
    alert(e?.message === 'Invalid session user ID' ? e.message : 'Sync failed');
  }
};

const importTokens = async (importedTokens) => {
  const nextTokens = Array.isArray(importedTokens) ? importedTokens : [];
  if (nextTokens.length === 0) {
    alert('No valid tokens available to import');
    return;
  }

  const existingKeys = new Set(tokens.value.map((token) => toDupKey(token.sitename, token.username)));
  const seenImportedKeys = new Set();

  const normalizedTokens = [];
  for (const token of nextTokens) {
    const payload = toTokenPayload(token);
    if (!payload.sitename || !payload.secret) {
      alert('Imported tokens must include a site name and secret');
      return;
    }

    const key = toDupKey(payload.sitename, payload.username);
    if (payload.username && (existingKeys.has(key) || seenImportedKeys.has(key))) {
      alert('Duplicate service and username combinations cannot be imported');
      return;
    }

    if (payload.username) seenImportedKeys.add(key);
    normalizedTokens.push({
      ...payload,
      id: token?.id || crypto.randomUUID(),
      createdAt: token?.createdAt || Date.now(),
    });
  }

  try {
    await persistTokenList([...normalizedTokens, ...tokens.value]);
    showImportModal.value = false;
  } catch (e) {
    alert(e?.message === 'Invalid session user ID' ? e.message : 'Import failed');
  }
};

const closeModal = () => {
  showAddModal.value = false;
  editingTokenId.value = null;
  otpUri.value = '';
  resetNewSecret();
};

onMounted(() => {
  const savedTheme = localStorage.getItem(THEME_STORAGE_KEY);
  if (savedTheme === 'dark' || savedTheme === 'light') {
    applyTheme(savedTheme === 'dark');
  } else {
    applyTheme(window.matchMedia('(prefers-color-scheme: dark)').matches);
  }
  const savedHideOtpPref = localStorage.getItem(HIDE_OTP_DEFAULT_KEY);
  if (savedHideOtpPref === 'true' || savedHideOtpPref === 'false') {
    hideOtpByDefault.value = savedHideOtpPref === 'true';
  } else {
    hideOtpByDefault.value = true;
  }

  const updateTimerState = () => {
    const now = Date.now();
    otpNowMs.value = now;
    timeRemaining.value =
      TIMER_WINDOW_SECONDS - (Math.floor(now / 1000) % TIMER_WINDOW_SECONDS);
  };
  updateTimerState();
  timerIntervalId = setInterval(updateTimerState, 1000);

  decryptVault();

  window.addEventListener('keydown', onKeyDown);
  document.addEventListener('pointerdown', onDocumentPointerDown);
});

onBeforeUnmount(() => {
  window.removeEventListener('keydown', onKeyDown);
  document.removeEventListener('pointerdown', onDocumentPointerDown);
  clearUndoTimer();
  if (timerIntervalId) clearInterval(timerIntervalId);
})
</script>

<template>
  <div class="dashboard-page" :class="{ dark: isDarkMode }">
    <header class="top-header">
      <div class="brand-wrap">
        <img :src="logo" alt="2FA Anywhere" class="brand-logo brand-logo-compact" />
        <img :src="logoFull" alt="2FA Anywhere" class="brand-logo brand-logo-full" />
        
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
        <button
          v-if="session?.isAdmin"
          @click="showAdminSettingsModal = true"
          class="icon-btn"
          title="Admin Settings"
        >
          <Users />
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
        <button @click="showImportModal=true" class="import-btn">
          <Import class="icon-xs" aria-hidden="true" />
          <span>Import</span>
        </button>
        <button
          @click="showExportModal = true"
          class="import-btn export-btn"
          :disabled="tokens.length === 0"
          title="Export tokens as OTPAuth URIs"
        >
          <Download class="icon-xs" aria-hidden="true" />
          <span>Export</span>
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
      <transition-group
        v-if="filteredTokens.length"
        name="token-filter"
        tag="div"
        :class="gridClass"
      >
        <article v-for="t in filteredTokens" :key="t.id" class="token-card" :class="{ compact: layoutMode === 'compact' }">
          <div class="token-head">
            <div class="token-head-left">
              <div class="avatar">
                <img
                  v-if="t.customIconDataUrl || getIssuerIconUrl(t.sitename)"
                  :src="t.customIconDataUrl || getIssuerIconUrl(t.sitename)"
                  :alt="`${t.sitename} icon`"
                  class="avatar-logo"
                  loading="lazy"
                  @error="handleTokenIconError(t)"
                />
                <span v-else>{{ t.sitename?.[0] || '?' }}</span>
              </div>
              <div class="token-meta">
                <h3>{{ t.sitename }}</h3>
                <p v-if="layoutMode !== 'compact'">{{ t.username }}</p>
              </div>
            </div>
            <div class="token-head-actions">
              <button @click="startEdit(t)" class="mini-btn" title="Edit account">
                <Pencil class="icon-xxs" aria-hidden="true" />
              </button>
              <button @click="requestDeleteToken($event, t)" class="mini-btn danger" title="Remove account">
                <Trash2 class="icon-xxs" stroke="currentColor" aria-hidden="true" />
              </button>
            </div>
          </div>

          <div class="token-code-wrap">
            <div class="token-code-display">
              <span class="token-code" :class="{ hidden: !isTokenVisible(t.id) }">
                <span v-if="isTokenVisible(t.id)">{{ formatToken(getCode(t.secret, otpNowMs)) }}</span>
                <span v-else>••••••</span>
              </span>
              <div class="token-code-actions">
                <button @click="toggleVisibility(t.id)" class="code-btn" :title="isTokenVisible(t.id) ? 'Hide code' : 'Show code'">
                  <EyeClosed v-if="isTokenVisible(t.id)"  class="icon-sm" aria-hidden="true" />
                  <Eye v-else class="icon-sm" aria-hidden="true" />
                </button>
                <button @click="copyToClipboard(t)" class="code-btn" :class="{ copied: copiedTokenId === t.id }" title="Copy code" :disabled="!isTokenVisible(t.id)">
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
      </transition-group>

      <div v-else class="empty-state">
        <Frown class="empty-icon" aria-hidden="true" />
        <p class="empty-title">No tokens found</p>
        <p class="empty-copy">Try a different search or add a new account.</p>
      </div>
    </main>

    <footer class="dashboard-footer">&copy; 2024 SecureAuth. High-grade encryption for your digital life.</footer>

    <div
      v-if="showDeleteConfirm"
      ref="deletePopoverRef"
      class="delete-popover"
      :style="{ left: `${deleteConfirmPosition.x}px`, top: `${deleteConfirmPosition.y}px` }"
    >
      <p>Delete this account?</p>
      <div class="delete-popover-actions">
        <button class="pop-btn subtle" @click="closeDeleteConfirm">Cancel</button>
        <button class="pop-btn danger" @click="confirmDeleteToken">Delete</button>
      </div>
    </div>

    <transition name="undo-fade">
      <div v-if="showUndoToast" class="undo-toast" role="status" aria-live="polite">
        <p>Account deleted.</p>
        <button class="undo-btn" @click="undoDeleteToken">Undo</button>
      </div>
    </transition>
    <transition name="modal-fade">
      <AddTokenModal
        v-if="showAddModal"
        v-model:otp-uri="otpUri"
        v-model:new-secret="newSecret"
        :editing-token-id="editingTokenId"
        :category-options="categoryOptions"
        :has-duplicate-service-user="hasDuplicateServiceUser"
        :is-dark-mode="isDarkMode"
        @close="closeModal"
        @save="saveSecret"
      />
    </transition>

    <transition name="modal-fade">
      <div v-if="showSettingsModal" class="modal-wrap">
        <div class="modal-backdrop" @click="showSettingsModal = false" />
        <section class="modal-card">
          <div class="modal-head">
            <h2>App Settings</h2>
            <button @click="showSettingsModal = false" class="icon-btn">
              <X class="icon-sm" stroke="currentColor" aria-hidden="true" />
            </button>
          </div>
          <AppSettingsPanel
            :layout-mode="layoutMode"
            :is-dark-mode="isDarkMode"
            :hide-otp-by-default="hideOtpByDefault"
            @update:layout-mode="layoutMode = $event"
            @update:hide-otp-by-default="hideOtpByDefault = $event"
            @close="showSettingsModal = false"
            @keyup.esc="showSettingsModal = false"
          />
        </section>
      </div>
    </transition>

    <transition name="modal-fade">
      <div v-if="showSecurityModal" class="modal-wrap">
        <div class="modal-backdrop" @click="closeSecurityModal" @keyup.esc="closeSecurityModal" />
        <section class="modal-card">
          <div class="modal-head">
            <h2>Security Settings</h2>
            <button @click="closeSecurityModal" class="icon-btn">
              <X class="icon-sm" stroke="currentColor" aria-hidden="true" />
            </button>
          </div>
          <SecuritySettings
            :session="session"
            :vault-json="JSON.stringify(tokens)"
            @logout="handleLogout"
            @close="closeSecurityModal"
          />
        </section>
      </div>
    </transition>

    <transition name="modal-fade">
      <div v-if="showAdminSettingsModal" class="modal-wrap">
        <div class="modal-backdrop" @click="showAdminSettingsModal = false" />
        <section class="modal-card wide-modal">
          <div class="modal-head">
            <h2>Admin Settings</h2>
            <button @click="showAdminSettingsModal = false" class="icon-btn">
              <X class="icon-sm" stroke="currentColor" aria-hidden="true" />
            </button>
          </div>
          <AdminSettings
            :session="session"
            @close="showAdminSettingsModal = false"
          />
        </section>
      </div>
    </transition>

    <transition name="modal-fade">
      <div v-if="showImportModal" class="modal-wrap">
        <div class="modal-backdrop" @click="showImportModal = false" />
        <section class="modal-card wide-modal">
          <div class="modal-head">
            <h2>Bulk import</h2>
            <button @click="showImportModal = false" class="icon-btn">
              <X class="icon-sm" stroke="currentColor" aria-hidden="true" />
            </button>
          </div>
          <BulkImport 
            :is-dark-mode="isDarkMode"
            :existing-tokens="tokens"
            @import="importTokens"
          />
        </section>
      </div>
    </transition>

    <transition name="modal-fade">
      <div v-if="showExportModal" class="modal-wrap">
        <div class="modal-backdrop" @click="showExportModal = false" />
        <section class="modal-card wide-modal">
          <div class="modal-head">
            <h2>Export tokens</h2>
            <button @click="showExportModal = false" class="icon-btn">
              <X class="icon-sm" stroke="currentColor" aria-hidden="true" />
            </button>
          </div>
          <div class="export-shell">
            <p class="export-copy">
              Copy these OTPAuth URIs and store them somewhere secure for backup.
            </p>
            <textarea
              readonly
              class="export-textarea"
              :value="exportUrisText"
              rows="14"
            />
            <div class="export-actions">
              <button class="secondary-btn" type="button" @click="showExportModal = false">
                Close
              </button>
              <button
                class="primary-btn"
                type="button"
                :disabled="!exportUrisText"
                @click="copyExportUris"
              >
                {{ exportCopied ? 'Copied' : 'Copy URIs' }}
              </button>
            </div>
          </div>
        </section>
      </div>
    </transition>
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

.brand-logo {
  display: block;
  flex-shrink: 0;
}

.brand-logo-compact {
  width: 40px;
  height: 40px;
}

.brand-logo-full {
  width: auto;
  height: 40px;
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
  border-radius: 12px 0 0 12px;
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

.import-btn {
  height: 42px;
  border: 0;
  border-radius: 0 12px 12px 0;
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
  margin-left: -14px;
}

.import-btn:hover { background: #6366f1; }

.import-btn:disabled {
  opacity: 0.6;
  cursor: not-allowed;
}

.export-btn {
  border-radius: 12px;
  margin-left: 10px;
}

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
  position: relative;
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

.token-filter-move {
  transition: transform 240ms ease;
}

.token-filter-enter-active {
  transition: opacity 220ms ease, transform 220ms ease;
}

.token-filter-leave-active {
  transition: opacity 180ms ease;
  position: absolute;
  pointer-events: none;
}

.token-filter-enter-from {
  opacity: 0;
  transform: translateY(10px);
}

.token-filter-leave-to {
  opacity: 0;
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
  overflow: hidden;
}

.avatar-logo {
  width: 24px;
  height: 24px;
  object-fit: contain;
}

.token-card.compact .avatar {
  width: 32px;
  height: 32px;
  font-size: 14px;
}

.token-card.compact .avatar-logo {
  width: 18px;
  height: 18px;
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
  max-width: 500px;
  border-radius: 24px;
  overflow: hidden;
  background: #ffffff;
  border: 1px solid #e2e8f0;
  box-shadow: 0 30px 60px rgba(15, 23, 42, 0.3);
}

.wide-modal {
  max-width: 760px;
}

@media (min-width: 1024px) {
  .wide-modal {
    max-width: 980px;
  }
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

.delete-popover {
  position: fixed;
  z-index: 80;
  width: 180px;
  border-radius: 14px;
  border: 1px solid #e2e8f0;
  background: #ffffff;
  box-shadow: 0 14px 28px rgba(15, 23, 42, 0.2);
  padding: 12px;
}

.delete-popover p {
  margin: 0 0 10px;
  font-size: 13px;
  color: #334155;
}

.delete-popover-actions {
  display: flex;
  gap: 8px;
  justify-content: flex-end;
}

.pop-btn {
  border: 0;
  height: 30px;
  padding: 0 10px;
  border-radius: 8px;
  font-size: 12px;
  font-weight: 600;
  cursor: pointer;
}

.pop-btn.subtle {
  background: #f1f5f9;
  color: #334155;
}

.pop-btn.subtle:hover {
  background: #e2e8f0;
}

.pop-btn.danger {
  background: #ef4444;
  color: #ffffff;
}

.pop-btn.danger:hover {
  background: #dc2626;
}

.undo-toast {
  position: fixed;
  right: 20px;
  bottom: 20px;
  z-index: 80;
  border-radius: 12px;
  border: 1px solid #e2e8f0;
  background: #ffffff;
  box-shadow: 0 16px 28px rgba(15, 23, 42, 0.2);
  padding: 12px 14px;
  min-width: 220px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
}

.undo-toast p {
  margin: 0;
  font-size: 13px;
  color: #334155;
}

.undo-btn {
  border: 0;
  height: 30px;
  border-radius: 8px;
  background: #4f46e5;
  color: #fff;
  font-size: 12px;
  font-weight: 700;
  padding: 0 10px;
  cursor: pointer;
}

.undo-btn:hover {
  background: #4338ca;
}

.undo-fade-enter-active,
.undo-fade-leave-active {
  transition: opacity 160ms ease, transform 160ms ease;
}

.undo-fade-enter-from,
.undo-fade-leave-to {
  opacity: 0;
  transform: translateY(8px);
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

.dashboard-page.dark .delete-popover,
.dashboard-page.dark .undo-toast {
  background: #0f172a;
  border-color: #1e293b;
}

.dashboard-page.dark .delete-popover p,
.dashboard-page.dark .undo-toast p {
  color: #cbd5e1;
}

.dashboard-page.dark .pop-btn.subtle {
  background: #1e293b;
  color: #cbd5e1;
}

.dashboard-page.dark .pop-btn.subtle:hover {
  background: #334155;
}

.dashboard-page.dark .secondary-btn {
  border-color: #334155;
  background: transparent;
  color: #cbd5e1;
}

.dashboard-page.dark .secondary-btn:hover {
  background: #1e293b;
}

@media (max-width: 640px) {
  .top-header {
    padding: 12px;
  }

  .brand-logo-full,
  .brand-subtitle,
  .logout-btn span,
  .add-btn span {
    display: none;
  }

  .brand-logo-compact {
    display: block;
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

}

@media (min-width: 641px) {
  .brand-logo-compact {
    display: none;
  }
}

.modal-fade-enter-active,
.modal-fade-leave-active {
  transition: opacity 300ms ease, transform 300ms ease;
}

.modal-fade-enter-from,
.modal-fade-leave-to {
  opacity: 0;
  transform: translateY(6px);
}

.modal-fade-enter-to,
.modal-fade-leave-from {
  opacity: 1;
  transform: translateY(0);
}

.export-shell {
  padding: 24px;
  display: grid;
  gap: 16px;
}

.export-copy {
  margin: 0;
  color: #64748b;
  font-size: 14px;
}

.export-textarea {
  width: 100%;
  min-height: 320px;
  border: 1px solid #e2e8f0;
  border-radius: 16px;
  background: #f8fafc;
  color: #0f172a;
  padding: 14px;
  font-size: 13px;
  line-height: 1.5;
  resize: vertical;
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, 'Liberation Mono', 'Courier New', monospace;
}

.export-actions {
  display: flex;
  justify-content: flex-end;
  gap: 10px;
}
</style>
