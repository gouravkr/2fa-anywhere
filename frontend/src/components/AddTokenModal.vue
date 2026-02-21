<template>
  <div class="modal-wrap" :class="{ dark: isDarkMode }">
    <div class="modal-backdrop" @click="emit('close')" />
    <section class="modal-card wide-modal">
      <div class="modal-head">
        <h2>{{ editingTokenId ? 'Edit Account' : 'Add New Account' }}</h2>
        <button @click="emit('close')" class="close-btn">
          <X class="icon-sm" aria-hidden="true" />
        </button>
      </div>

      <div class="modal-body">
        <div v-if="!editingTokenId" class="import-box">
          <label>Quick Import (OTP Auth URI)</label>
          <input
            v-model="otpUriModel"
            placeholder="Paste otpauth:// URI here..."
            class="text-input mono"
          />
          <p>Example: otpauth://totp/Issuer:user@mail.com?secret=XYZ...</p>
        </div>

        <div class="input-grid two-col">
          <div>
            <label>Service</label>
            <div class="service-field-row">
              <button type="button" class="icon-preview-avatar icon-picker-trigger" @click="openIconPicker" title="Select custom icon">
                <img
                  v-if="previewIconUrl"
                  :src="previewIconUrl"
                  :alt="`${newSecretModel.sitename || 'Site'} icon`"
                  class="icon-preview-image"
                  loading="lazy"
                  @error="onPreviewIconError"
                />
                <span v-else>{{ issuerInitial }}</span>
                <span class="icon-edit-overlay">
                  <Pencil class="icon-xs" aria-hidden="true" />
                </span>
              </button>
              <input
                v-model="newSecretModel.sitename"
                placeholder="e.g. Google, Amazon"
                class="text-input"
              />
            </div>
          </div>
          <div>
            <label>Username / Email</label>
            <input
              v-model="newSecretModel.username"
              placeholder="e.g. name@example.com"
              class="text-input"
            />
          </div>
        </div>
        <p v-if="hasDuplicateServiceUser" class="field-warning">
          Warning: this service and username combination already exists.
        </p>

        <div>
          <input
            ref="iconFileInputRef"
            type="file"
            accept="image/*"
            class="hidden-file-input"
            @change="onIconFileSelect"
          />
          <p class="icon-placeholder-note">
            {{ iconFileName ? `Selected: ${iconFileName}` : 'Auto-populated from site name.' }}
          </p>
          <p v-if="iconErrorMessage" class="icon-error">{{ iconErrorMessage }}</p>
        </div>

        <div>
          <label>Secret Key</label>
          <input
            v-model="newSecretModel.secret"
            type="text"
            placeholder="Paste your 2FA secret here"
            class="text-input mono"
          />
        </div>

        <div class="input-grid two-col">
          <div>
            <label>Category</label>
            <select v-model="newSecretModel.category" class="text-input">
              <option v-for="option in categoryOptions" :key="option">{{ option }}</option>
            </select>
          </div>
          <div>
            <label>Tags</label>
            <input
              v-model="newSecretModel.tags"
              placeholder="comma, separated, tags"
              class="text-input"
            />
          </div>
        </div>
      </div>

      <div class="modal-footer">
        <button @click="emit('close')" class="secondary-btn">Cancel</button>
        <button @click="emit('save')" class="primary-btn">
          {{ editingTokenId ? 'Update Account' : 'Secure Account' }}
        </button>
      </div>
    </section>
  </div>
</template>

<script setup>
import { computed, ref } from 'vue';
import { X, Pencil } from 'lucide-vue-next';

defineProps({
  editingTokenId: {
    type: [String, Number],
    default: null,
  },
  categoryOptions: {
    type: Array,
    default: () => [],
  },
  hasDuplicateServiceUser: {
    type: Boolean,
    default: false,
  },
  isDarkMode: {
    type: Boolean,
    default: false,
  },
});

const emit = defineEmits(['close', 'save']);
const otpUriModel = defineModel('otpUri', { type: String, default: '' });
const newSecretModel = defineModel('newSecret', {
  type: Object,
  default: () => ({
    sitename: '',
    username: '',
    secret: '',
    tags: '',
    category: 'Other',
    customIconDataUrl: '',
  }),
});

const iconFileName = ref('');
const iconFileInputRef = ref(null);
const failedIssuerIconSlugs = ref(new Set());
const iconErrorMessage = ref('');
const MAX_ICON_KB = parseInt(import.meta.env.VITE_MAX_ICON_KB);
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

const issuerToIconSlug = (issuer) => {
  const normalized = (issuer || '')
    .toLowerCase()
    .trim()
    .replace(/&/g, ' and ')
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '');

  return ISSUER_ICON_ALIASES[normalized] || normalized;
};

const resolvedIssuerIconUrl = computed(() => {
  const slug = issuerToIconSlug(newSecretModel.value?.sitename);
  if (!slug || failedIssuerIconSlugs.value.has(slug)) return '';
  return `${DASHBOARD_ICON_BASE_URL}/${slug}.png`;
});

const previewIconUrl = computed(() => {
  return newSecretModel.value?.customIconDataUrl || resolvedIssuerIconUrl.value;
});

const issuerInitial = computed(() => {
  const value = (newSecretModel.value?.sitename || '').trim();
  return value ? value[0].toUpperCase() : '?';
});

const readFileAsDataUrl = (file) =>
  new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result || ''));
    reader.onerror = () => reject(new Error('Failed to read file'));
    reader.readAsDataURL(file);
  });

const onIconFileSelect = async (event) => {
  const input = event.target;
  const file = input?.files?.[0];
  iconErrorMessage.value = '';
  if (!file) {
    iconFileName.value = '';
    return;
  }
  if (!file.type.startsWith('image/')) {
    iconErrorMessage.value = 'Only image files are allowed.';
    input.value = '';
    return;
  }
  if (file.size > MAX_ICON_KB * 1024) {
    iconErrorMessage.value = `Image too large. Max size is ${MAX_ICON_KB} kB.`;
    input.value = '';
    return;
  }

  try {
    const dataUrl = await readFileAsDataUrl(file);
    newSecretModel.value = {
      ...newSecretModel.value,
      customIconDataUrl: dataUrl,
    };
    iconFileName.value = file.name;
  } catch (e) {
    iconErrorMessage.value = 'Could not process selected image.';
    input.value = '';
  }
};

const openIconPicker = () => {
  iconFileInputRef.value?.click();
};

const onPreviewIconError = () => {
  if (newSecretModel.value?.customIconDataUrl) {
    newSecretModel.value = {
      ...newSecretModel.value,
      customIconDataUrl: '',
    };
    return;
  }

  const slug = issuerToIconSlug(newSecretModel.value?.sitename);
  if (!slug) return;
  const next = new Set(failedIssuerIconSlugs.value);
  next.add(slug);
  failedIssuerIconSlugs.value = next;
};
</script>

<style scoped>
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

.close-btn {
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

.close-btn:hover {
  background: #f1f5f9;
  color: #0f172a;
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

.file-input {
  padding: 9px 14px;
}

.service-field-row {
  display: flex;
  align-items: center;
  gap: 10px;
}

.icon-preview-avatar {
  width: 40px;
  height: 40px;
  border-radius: 10px;
  background: #f1f5f9;
  color: #94a3b8;
  font-weight: 700;
  display: grid;
  place-items: center;
  overflow: hidden;
  flex: 0 0 auto;
}

.icon-preview-image {
  width: 24px;
  height: 24px;
  object-fit: contain;
}

.icon-picker-trigger {
  border: 0;
  padding: 0;
  cursor: pointer;
  position: relative;
}

.icon-edit-overlay {
  position: absolute;
  inset: 0;
  border-radius: 10px;
  background: rgba(15, 23, 42, 0.45);
  color: #ffffff;
  display: grid;
  place-items: center;
  opacity: 0;
  transition: opacity 120ms ease;
}

.icon-picker-trigger:hover .icon-edit-overlay {
  opacity: 1;
}

.service-field-row .text-input {
  flex: 1;
  min-width: 0;
}

.hidden-file-input {
  display: none;
}

.icon-xs {
  width: 16px;
  height: 16px;
}

.icon-placeholder-note {
  margin: 8px 0 0;
  font-size: 12px;
  color: #64748b;
}

.icon-error {
  margin: 6px 0 0;
  font-size: 12px;
  color: #b91c1c;
}

.field-warning {
  margin: -6px 0 2px;
  font-size: 12px;
  color: #d97706;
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

.modal-wrap.dark .modal-card {
  background: #0f172a;
  border-color: #1e293b;
}

.modal-wrap.dark .modal-head {
  border-bottom-color: #1e293b;
}

.modal-wrap.dark .close-btn:hover {
  background: #1e293b;
  color: #f8fafc;
}

.modal-wrap.dark .text-input {
  background: #020617;
  border-color: #1e293b;
  color: #e2e8f0;
}

.modal-wrap.dark .import-box {
  background: rgba(79, 70, 229, 0.15);
  border-color: rgba(129, 140, 248, 0.35);
}

.modal-wrap.dark .field-warning {
  color: #fbbf24;
}

.modal-wrap.dark .icon-placeholder-note {
  color: #94a3b8;
}

.modal-wrap.dark .icon-error {
  color: #fca5a5;
}

.modal-wrap.dark .icon-preview-avatar {
  background: #1e293b;
  color: #64748b;
}

.modal-wrap.dark .icon-edit-overlay {
  background: rgba(99, 102, 241, 0.45);
}

.modal-wrap.dark .secondary-btn {
  border-color: #334155;
  background: transparent;
  color: #cbd5e1;
}

.modal-wrap.dark .secondary-btn:hover {
  background: #1e293b;
}
</style>
