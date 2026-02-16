<script setup>
import { ref, onMounted, computed, watch } from 'vue'; // 1. Added watch
import { encryptData, decryptData } from '../crypto/engine';
import * as OTPAuth from 'otpauth';
import axios from 'axios';

const props = defineProps(['session']);
const tokens = ref([]);
const timeRemaining = ref(30);
const visibleTokens = ref({});

const API_URL = import.meta.env.VITE_API_BASE_URL;
const searchQuery = ref('');
const showAddModal = ref(false);
const message = ref('');

// Form fields
const otpUri = ref(''); // 2. New ref for URI pasting
const newSecret = ref({ 
  sitename: '', 
  username: '', 
  secret: '', 
  tags: '', 
  category: 'Personal' 
});

const decryptVault = async () => {
  console.log("Session state:", { 
    hasKey: !!props.session?.masterKey, 
    hasData: !!props.session?.encryptedData 
  });
  // Check if we actually have the key and the data
  if (props.session?.masterKey && props.session?.encryptedData) {
    try {
      console.log("Attempting decryption...");
      const decryptedBuf = await decryptData(
        props.session.encryptedData,
        props.session.masterKey
      );
      const decodedString = new TextDecoder().decode(decryptedBuf);
      tokens.value = JSON.parse(decodedString);
    } catch (e) {
      console.error("Decryption failed:", e);
    }
  } else {
    console.log("Waiting for session data to be ready...");
  }
};

// --- URI Parsing Logic ---
watch(otpUri, (val) => {
  if (val.trim().startsWith('otpauth://')) {
    try {
      const parsed = OTPAuth.URI.parse(val.trim());
      if (parsed) {
        // Auto-populate the other fields
        newSecret.value.sitename = parsed.issuer || '';
        newSecret.value.username = parsed.label || '';
        newSecret.value.secret = parsed.secret.base32 || '';
        message.value = "URI parsed successfully!";
        // Clear message after a moment
        setTimeout(() => message.value = '', 2000);
      }
    } catch (e) {
      console.error("Invalid URI:", e);
      message.value = "Invalid OTP URI format";
    }
  }
});

watch(() => props.session, (newVal) => {
  if (newVal?.masterKey) {
    decryptVault();
  }
}, { immediate: true, deep: true });

// --- Search & Filter ---
const filteredTokens = computed(() => {
  const query = searchQuery.value.toLowerCase();
  return tokens.value.filter(t => 
    t.sitename.toLowerCase().includes(query) || 
    t.username.toLowerCase().includes(query) ||
    t.category.toLowerCase().includes(query) ||
    (t.tags && t.tags.toLowerCase().includes(query))
  );
});

// --- TOTP Generation ---
const getCode = (secret) => {
  try {
    let totp = new OTPAuth.TOTP({ secret: secret.trim() });
    return totp.generate();
  } catch (e) { return "ERROR"; }
};

const copyToClipboard = (text) => {
  navigator.clipboard.writeText(text);
};

// --- Lifecycle Hooks ---
onMounted(() => {
  setInterval(() => {
    timeRemaining.value = 30 - (Math.floor(Date.now() / 1000) % 30);
  }, 1000);
  
  // Fallback for mount
  decryptVault();
});

// --- Save & Sync ---
const saveSecret = async () => {
  if (!newSecret.value.sitename || !newSecret.value.secret) {
    alert("Site and Secret are required");
    return;
  }

  try {
    const updatedList = [...tokens.value, { 
      ...newSecret.value, 
      id: crypto.randomUUID(),
      tags: newSecret.value.tags.split(',').map(s => s.trim()).filter(s => s).join(',')
    }];

    const encryptedBlob = await encryptData(
      new TextEncoder().encode(JSON.stringify(updatedList)), 
      props.session.masterKey
    );

    await axios.post(`${API_URL}/sync`, {
      user_id: props.session.userId,
      encrypted_data: encryptedBlob
    });

    tokens.value = updatedList;
    closeModal();
  } catch (err) {
    alert("Sync failed");
  }
};

const closeModal = () => {
  showAddModal.value = false;
  otpUri.value = '';
  newSecret.value = { sitename: '', username: '', secret: '', tags: '', category: 'Personal' };
};
</script>

<template>
  <div class="dashboard">
    <div class="header-actions">
      <div class="timer-info">Next refresh: <strong>{{ timeRemaining }}s</strong></div>
      <input v-model="searchQuery" type="text" placeholder="Search secrets..." class="search-bar" />
      <button @click="showAddModal = true" class="add-btn">+ Add Secret</button>
    </div>

    <div class="token-grid">
      <div v-for="t in filteredTokens" :key="t.id" class="token-card">
        <div class="token-header">
          <span class="category-tag">{{ t.category }}</span>
          <h3>{{ t.sitename }}</h3>
          <p>{{ t.username }}</p>
        </div>
        <div class="token-code">
          <code @click="copyToClipboard(getCode(t.secret))">
            {{ visibleTokens[t.id] ? getCode(t.secret) : '••••••' }}
          </code>
          <button @click="visibleTokens[t.id] = !visibleTokens[t.id]">
            {{ visibleTokens[t.id] ? 'Hide' : 'Show' }}
          </button>
        </div>
      </div>
    </div>

    <div v-if="showAddModal" class="modal-overlay">
      <div class="modal">
        <h3>Add Account</h3>
        
        <div class="uri-import">
          <label>Import from App/QR (Paste otpauth:// URI)</label>
          <input v-model="otpUri" placeholder="Paste link here to auto-fill..." class="uri-input" />
        </div>
        
        <div class="divider"><span>OR ENTER MANUALLY</span></div>

        <label>Service / Site Name</label>
        <input v-model="newSecret.sitename" placeholder="e.g. GitHub" />

        <label>Username</label>
        <input v-model="newSecret.username" placeholder="e.g. alex@example.com" />

        <label>Secret Key</label>
        <input v-model="newSecret.secret" placeholder="Base32 Key" />

        <div class="row">
          <div class="col">
            <label>Category</label>
            <select v-model="newSecret.category">
              <option>Personal</option><option>Work</option><option>Finance</option>
            </select>
          </div>
          <div class="col">
            <label>Tags (comma separated)</label>
            <input v-model="newSecret.tags" placeholder="dev, cloud" />
          </div>
        </div>

        <div class="modal-footer">
          <button @click="closeModal" class="cancel-btn">Cancel</button>
          <button @click="saveSecret" class="save-btn">Save & Sync</button>
        </div>
      </div>
    </div>
  </div>
</template>

<style scoped>
/* Modal styling updates */
.uri-import { background: #f0f4ff; padding: 10px; border-radius: 6px; margin-bottom: 10px; }
.uri-input { border: 1px solid #4a90e2; }
.divider { text-align: center; border-bottom: 1px solid #eee; line-height: 0.1em; margin: 20px 0; }
.divider span { background:#fff; padding:0 10px; font-size: 0.7rem; color: #999; }

.timer-bar { font-weight: bold; color: #2196F3; margin-bottom: 15px; }
.token-card { 
  display: flex; justify-content: space-between; align-items: center;
  padding: 15px; border: 1px solid #eee; border-radius: 8px; margin-bottom: 10px;
  background: #f9f9f9;
}
.code-display { 
  font-family: monospace; font-size: 1.2rem; cursor: pointer; 
  background: #e0e0e0; padding: 5px 10px; border-radius: 4px; margin-right: 10px;
}
.token-info { display: flex; flex-direction: column; }

.header-actions { display: flex; gap: 15px; margin-bottom: 25px; }
.search-bar { flex-grow: 1; padding: 12px; border-radius: 6px; border: 1px solid #ddd; }
.add-btn { background: #6200ee; color: white; padding: 0 20px; border: none; border-radius: 6px; cursor: pointer; }

.token-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(280px, 1fr)); gap: 15px; }
.category-badge { font-size: 0.7rem; background: #e0e0e0; padding: 2px 8px; border-radius: 10px; text-transform: uppercase; }

.modal { width: 400px; max-width: 90%; }
.row { display: flex; gap: 10px; }
.row > div { flex: 1; }
label { display: block; font-size: 0.8rem; margin-top: 10px; color: #666; }
input, select { width: 100%; padding: 8px; margin-top: 4px; box-sizing: border-box; }
.modal-footer { display: flex; justify-content: flex-end; gap: 10px; margin-top: 20px; }
</style>