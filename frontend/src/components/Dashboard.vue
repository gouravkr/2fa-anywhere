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
const TIMER_WINDOW_SECONDS = 30;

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

const timerProgress = computed(() => {
  const pct = (timeRemaining.value / TIMER_WINDOW_SECONDS) * 100;
  return Math.max(0, Math.min(100, pct));
});

const timerColor = computed(() => {
  const clamp = (v) => Math.max(0, Math.min(255, Math.round(v)));
  const mix = (from, to, t) => ({
    r: clamp(from.r + (to.r - from.r) * t),
    g: clamp(from.g + (to.g - from.g) * t),
    b: clamp(from.b + (to.b - from.b) * t),
  });

  const GREEN = { r: 29, g: 191, b: 115 };
  const ORANGE = { r: 245, g: 158, b: 11 };
  const RED = { r: 220, g: 38, b: 38 };

  let color = GREEN;
  if (timeRemaining.value <= 15 && timeRemaining.value > 5) {
    const t = (15 - timeRemaining.value) / 10;
    color = mix(GREEN, ORANGE, t);
  } else if (timeRemaining.value <= 5) {
    const t = (5 - timeRemaining.value) / 5;
    color = mix(ORANGE, RED, t);
  }

  return `rgb(${color.r}, ${color.g}, ${color.b})`;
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

const formatToken = (token) => {
  if (!token || token.length < 6) return token;
  return `${token.slice(0, 3)} ${token.slice(3, 6)}`;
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

  const userId = Number.parseInt(String(props.session?.userId), 10);
  if (!Number.isFinite(userId)) {
    alert("Invalid session user ID");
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
      user_id: userId,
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
    <div class="timer-bar-wrap" role="presentation" aria-hidden="true">
      <div
        class="timer-bar-fill"
        :style="{ width: `${timerProgress}%`, backgroundColor: timerColor }"
      />
    </div>
    <div class="header-actions">
      <input v-model="searchQuery" type="text" placeholder="Search secrets..." class="search-bar" />
      <button @click="showAddModal = true" class="add-btn">+&nbsp;Secret</button>
    </div>
    

    <div class="token-grid">
      <div v-for="t in filteredTokens" :key="t.id" class="token-card">
        <div class="token-header">
          <h3>{{ t.sitename }}</h3>
          <p>{{ t.username }}</p>
          
        </div>
        <div class="token-code">
          <code class="token-value" @click="copyToClipboard(getCode(t.secret))">
            {{ visibleTokens[t.id] ? formatToken(getCode(t.secret)) : '••• •••' }}
          </code>
          <div class="token-actions">
            <button
              @click="visibleTokens[t.id] = !visibleTokens[t.id]"
              class="visibility-btn"
              :aria-label="visibleTokens[t.id] ? 'Hide token' : 'Show token'"
              :title="visibleTokens[t.id] ? 'Hide token' : 'Show token'"
            >
              <svg
                v-if="visibleTokens[t.id]"
                class="eye-icon"
                viewBox="0 0 24 24"
                aria-hidden="true"
                focusable="false"
              >
                <path
                  d="M2.8 4.2 1.4 5.6l3.1 3.1C3.1 10.1 2.1 11.7 1.5 12.8a1 1 0 0 0 0 .9C2.8 16.3 6 21 12 21c2.6 0 4.7-.8 6.5-2l3.1 3.1 1.4-1.4L2.8 4.2Zm7.6 7.6 2.8 2.8a2 2 0 0 1-2.8-2.8Zm1.6-7.8c6 0 9.2 4.7 10.5 7.3a1 1 0 0 1 0 .9c-.5 1-1.4 2.6-2.9 4l-1.5-1.5c1-1 1.8-2.2 2.2-3.1-1.2-2.2-3.9-5.6-8.3-5.6-1.4 0-2.6.3-3.7.8L6.7 5.1A11.8 11.8 0 0 1 12 4Z"
                  fill="currentColor"
                />
              </svg>
              <svg
                v-else
                class="eye-icon"
                viewBox="0 0 24 24"
                aria-hidden="true"
                focusable="false"
              >
                <path
                  d="M12 5c6 0 9.2 4.7 10.5 7.3a1 1 0 0 1 0 .9C21.2 15.8 18 20.5 12 20.5S2.8 15.8 1.5 13.2a1 1 0 0 1 0-.9C2.8 9.7 6 5 12 5Zm0 2c-4.4 0-7.1 3.4-8.3 5.6 1.2 2.2 3.9 5.9 8.3 5.9 4.4 0 7.1-3.7 8.3-5.9C19.1 10.4 16.4 7 12 7Zm0 2.5a3.5 3.5 0 1 1 0 7 3.5 3.5 0 0 1 0-7Zm0 2a1.5 1.5 0 1 0 0 3 1.5 1.5 0 0 0 0-3Z"
                  fill="currentColor"
                />
              </svg>
            </button>
            <button
              @click="copyToClipboard(getCode(t.secret))"
              class="copy-btn"
              aria-label="Copy token"
              title="Copy token"
            >
              <svg class="copy-icon" viewBox="0 0 24 24" aria-hidden="true" focusable="false">
                <path d="M8 8h10v13H8V8Zm-2 9H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h8a2 2 0 0 1 2 2v1h-2V5H5v10h1v2Z" fill="currentColor" />
              </svg>
            </button>
            
          </div>
        </div>
        <span class="category-tag">{{ t.category }}</span>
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
.timer-bar-wrap {
  width: 100%;
  height: 8px;
  margin-bottom: 16px;
  border-radius: 999px;
  background: #e6edf7;
  overflow: hidden;
}
.timer-bar-fill {
  height: 100%;
  border-radius: inherit;
  transition: width 1s linear, background-color 300ms ease;
}
.token-card {
  display: flex;
  flex-direction: column;
  align-items: stretch;
  padding: 16px;
  border: 1px solid #d8e7ff;
  border-radius: 12px;
  margin-bottom: 10px;
  background: linear-gradient(180deg, #f6faff 0%, #edf4ff 100%);
  box-shadow: 0 6px 16px rgba(20, 70, 140, 0.08);
}
.token-header h3,
.token-header p {
  margin: 0 0 4px;
  overflow-wrap: anywhere;
}
.token-header h3 {
  font-size: 1.06rem;
  color: #173a72;
}
.token-header p {
  color: #44608e;
  font-size: 0.9rem;
}
.code-display { 
  font-family: monospace; font-size: 1.2rem; cursor: pointer; 
  background: #e0e0e0; padding: 5px 10px; border-radius: 4px; margin-right: 10px;
}
.token-info { display: flex; flex-direction: column; }
.token-code {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: nowrap;
  gap: 12px;
  margin-bottom: 12px;
}
.token-value {
  flex: 1 1 auto;
  min-width: 0;
  margin: 0;
  font-family: "Courier New", monospace;
  font-size: 1.9rem;
  font-weight: 700;
  line-height: 1;
  letter-spacing: 0.09em;
  color: #0f2857;
  background: #ffffffcc;
  border: 1px solid #cfe0ff;
  border-radius: 10px;
  padding: 12px 14px;
  cursor: pointer;
  user-select: all;
}
.token-actions {
  display: flex;
  align-items: center;
  margin-left: auto;
  gap: 8px;
}
.copy-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 24px;
  height: 24px;
  padding: 0;
  border: none;
  border-radius: 0;
  background: transparent;
  color: #2f5fa7;
  cursor: pointer;
}
.copy-icon {
  width: 18px;
  height: 18px;
}
.visibility-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 24px;
  height: 24px;
  border: none;
  border-radius: 0;
  background: transparent;
  color: #2f5fa7;
  cursor: pointer;
}
.eye-icon {
  width: 18px;
  height: 18px;
}
.category-tag {
  display: inline-block;
  margin-top: 4px;
  font-size: 0.72rem;
  color: #4e6c9e;
  background: #dbe8ff;
  border-radius: 999px;
  padding: 3px 8px;
}

.header-actions { display: flex; align-items: center; gap: 15px; margin-bottom: 25px; }
.search-bar {
  flex-grow: 1;
  padding: 11px 14px;
  border-radius: 10px;
  border: 1px solid #c7d8f6;
  background: #fbfdff;
  color: #1b3b73;
  font-size: 0.95rem;
  outline: none;
  transition: border-color 160ms ease, box-shadow 160ms ease, background-color 160ms ease;
}
.search-bar:focus {
  border-color: #4f83d9;
  background: #fff;
  box-shadow: 0 0 0 3px rgba(79, 131, 217, 0.15);
}
.add-btn {
  border: none;
  border-radius: 10px;
  background: linear-gradient(135deg, #316fcb 0%, #2358a8 100%);
  color: #fff;
  padding: 11px 16px;
  font-weight: 600;
  letter-spacing: 0.01em;
  cursor: pointer;
  box-shadow: 0 6px 14px rgba(35, 88, 168, 0.26);
  transition: transform 120ms ease, box-shadow 120ms ease, filter 120ms ease;
}
.add-btn:hover {
  filter: brightness(1.03);
  box-shadow: 0 8px 16px rgba(35, 88, 168, 0.3);
}
.add-btn:active {
  transform: translateY(1px);
}

.token-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(280px, 1fr)); gap: 15px; }
.category-badge { font-size: 0.7rem; background: #e0e0e0; padding: 2px 8px; border-radius: 10px; text-transform: uppercase; }

.modal { width: 400px; max-width: 90%; }
.row { display: flex; gap: 10px; }
.row > div { flex: 1; }
label { display: block; font-size: 0.8rem; margin-top: 10px; color: #666; }
input, select { width: 100%; padding: 8px; margin-top: 4px; box-sizing: border-box; }
.modal-footer { display: flex; justify-content: flex-end; gap: 10px; margin-top: 20px; }
</style>
