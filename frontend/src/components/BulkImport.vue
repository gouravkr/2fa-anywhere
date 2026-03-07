<template>
  <div class="bulk-import" :class="{ dark: effectiveDarkMode }">
    <div class="bulk-hero">
      <h3>Paste OTPAuth URIs</h3>
      <p>One item per line. Preview is shown below before import.</p>
    </div>

    <div class="bulk-layout">
      <section class="bulk-pane">
        <label for="bulk-import-input">URI Input</label>
        <textarea
          id="bulk-import-input"
          v-model="rawInput"
          rows="12"
          class="bulk-textarea"
          placeholder="otpauth://totp/GitHub:user@example.com?secret=ABCDEF...
otpauth://totp/Google:user@example.com?secret=UVWXYZ..."
        />
      </section>

      <section class="bulk-pane">
        <label>Preview</label>
        <div class="preview-shell">
          <div class="preview-stats">
            <div class="stat-card">
              <span class="stat-label">Parsed Lines</span>
              <strong>{{ rawLineCount }}</strong>
            </div>
            <div class="stat-card">
              <span class="stat-label">Valid</span>
              <strong>{{ validCount }}</strong>
            </div>
            <div class="stat-card">
              <span class="stat-label">Invalid</span>
              <strong>{{ invalidCount }}</strong>
            </div>
            <div class="stat-card">
              <span class="stat-label">Duplicates</span>
              <strong>{{ duplicateCount }}</strong>
            </div>
          </div>

          <div class="preview-table-wrap">
            <table class="preview-table">
              <colgroup>
                <col class="col-line" />
                <col class="col-service" />
                <col class="col-username" />
                <col class="col-category" />
                <col class="col-tags" />
                <col class="col-status" />
                <col class="col-action" />
              </colgroup>
              <thead>
                <tr>
                  <th>#</th>
                  <th>Service</th>
                  <th>Username</th>
                  <th>Category</th>
                  <th>Tags</th>
                  <th>Status</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                <tr v-if="rawLineCount === 0">
                  <td colspan="7" class="placeholder-row">
                    Preview will appear after you paste URI lines.
                  </td>
                </tr>
                <tr v-else-if="previewRows.length === 0">
                  <td colspan="7" class="placeholder-row">
                    Click “Parse & Preview” to validate the pasted lines.
                  </td>
                </tr>
                <tr v-for="row in previewRows" :key="row.lineNumber">
                  <td>{{ row.lineNumber }}</td>
                  <td>{{ row.sitename || '—' }}</td>
                  <td>{{ row.username || '—' }}</td>
                  <td>
                    <select
                      v-model="row.category"
                      class="row-field row-select"
                      :disabled="!row.isValid"
                    >
                      <option v-for="option in categoryOptions" :key="option" :value="option">
                        {{ option }}
                      </option>
                    </select>
                  </td>
                  <td>
                    <select
                      v-model="row.tags"
                      class="row-field row-select row-tags-select"
                      multiple
                      :disabled="!row.isValid"
                    >
                      <option v-for="option in tagOptions" :key="option" :value="option">
                        {{ option }}
                      </option>
                    </select>
                  </td>
                  <td>
                    <span
                      class="status-pill"
                      :class="row.isDuplicate ? 'dup' : row.isValid ? 'ok' : 'bad'"
                    >
                      {{ row.isDuplicate ? 'Duplicate' : row.isValid ? 'Valid' : 'Invalid' }}
                    </span>
                    <p v-if="row.error" class="row-error">{{ row.error }}</p>
                  </td>
                  <td>
                    <button
                      v-if="row.isDuplicate"
                      class="remove-dup-btn"
                      type="button"
                      @click="removePreviewRow(row.lineNumber)"
                      title="Remove duplicate row"
                    >
                      ×
                    </button>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>
      </section>
    </div>

    <div class="bulk-footer">
      <button class="secondary-btn" type="button" :disabled="rawLineCount === 0" @click="parseUris">
        Parse & Preview
      </button>
      <span class="import-btn-wrap" :title="importButtonTooltip">
        <button
          class="primary-btn"
          type="button"
          :disabled="isImportDisabled"
          @click="emitImport"
        >
          Import Tokens
        </button>
      </span>
    </div>
  </div>
</template>

<script setup>
import { computed, ref, watch } from 'vue';
import * as OTPAuth from 'otpauth';

const props = defineProps({
  isDarkMode: {
    type: Boolean,
    default: false,
  },
  existingTokens: {
    type: Array,
    default: () => [],
  },
});
const emit = defineEmits(['import']);

const rawInput = ref('');
const previewRows = ref([]);
const categoryOptions = ['Social', 'Work', 'Finance', 'Personal', 'Gaming', 'Other'];
const tagOptions = ['Email', 'Work', 'Personal', 'Cloud', 'Dev', 'Finance', 'Social', 'Backup'];
const effectiveDarkMode = computed(
  () =>
    props.isDarkMode ||
    (typeof document !== 'undefined' && document.documentElement.classList.contains('dark')),
);
const rawLineCount = computed(() =>
  rawInput.value
    .split('\n')
    .map((line) => line.trim())
    .filter(Boolean).length,
);
const importableRows = computed(() =>
  previewRows.value
    .filter((row) => row.isValid && !row.isDuplicate)
    .map(({ isValid, isDuplicate, error, lineNumber, ...token }) => token),
);
const validCount = computed(() => previewRows.value.filter((r) => r.isValid).length);
const invalidCount = computed(() => previewRows.value.filter((r) => !r.isValid).length);
const duplicateCount = computed(() => previewRows.value.filter((r) => r.isDuplicate).length);
const isImportDisabled = computed(
  () => importableRows.value.length === 0 || duplicateCount.value > 0,
);
const importButtonTooltip = computed(() => {
  if (duplicateCount.value > 0) {
    return 'Remove duplicate rows before importing tokens.';
  }
  if (rawLineCount.value === 0) {
    return 'Paste one or more OTPAuth URIs to begin.';
  }
  if (previewRows.value.length === 0) {
    return 'Parse the pasted URIs before importing.';
  }
  if (importableRows.value.length === 0) {
    return 'No valid tokens are available to import.';
  }
  return 'Import parsed tokens.';
});

const toDupKey = (service, username) =>
  `${(service || '').trim().toLowerCase()}::${(username || '').trim().toLowerCase()}`;

watch(rawInput, () => {
  previewRows.value = [];
});

const parseUris = () => {
  const lines = rawInput.value.split('\n');
  const nextRows = [];
  const seenExistingKeys = new Set(
    (props.existingTokens || []).map((token) =>
      toDupKey(token?.sitename || token?.siteName || '', token?.username || ''),
    ),
  );
  const seenParsedKeys = new Set();

  lines.forEach((rawLine, index) => {
    const line = rawLine.trim();
    if (!line) return;

    try {
      if (!line.startsWith('otpauth://')) {
        throw new Error('Line does not start with otpauth://');
      }

      const parsed = OTPAuth.URI.parse(line);
      const sitename = parsed?.issuer || '';
      const username = parsed?.label || '';
      const secret = parsed?.secret?.base32 || '';
      const key = toDupKey(sitename, username);
      const isDuplicate =
        Boolean(sitename && username) && (seenExistingKeys.has(key) || seenParsedKeys.has(key));
      if (!secret) {
        throw new Error('Secret is missing from URI');
      }
      if (!sitename) {
        throw new Error('Issuer is missing from URI');
      }
      if (!isDuplicate && sitename && username) seenParsedKeys.add(key);

      nextRows.push({
        lineNumber: index + 1,
        id: crypto.randomUUID(),
        rawUri: line,
        sitename,
        username,
        secret,
        category: 'Other',
        tags: [],
        customIconDataUrl: '',
        createdAt: Date.now(),
        isValid: !isDuplicate,
        isDuplicate,
        error: isDuplicate ? 'Duplicate service + username. Remove this row to continue.' : '',
      });
    } catch (err) {
      nextRows.push({
        lineNumber: index + 1,
        id: crypto.randomUUID(),
        rawUri: line,
        sitename: '',
        username: '',
        secret: '',
        category: 'Other',
        tags: [],
        customIconDataUrl: '',
        createdAt: Date.now(),
        isValid: false,
        isDuplicate: false,
        error: err?.message || 'Invalid URI',
      });
    }
  });

  previewRows.value = nextRows;
};

const removePreviewRow = (lineNumber) => {
  previewRows.value = previewRows.value.filter((row) => row.lineNumber !== lineNumber);
};

const emitImport = () => {
  if (isImportDisabled.value) return;
  emit('import', importableRows.value);
};
</script>

<style scoped>
.bulk-import {
  padding: 20px 24px 24px;
  display: grid;
  gap: 16px;
}

.bulk-hero h3 {
  margin: 0;
  font-size: 18px;
}

.bulk-hero p {
  margin: 6px 0 0;
  font-size: 13px;
  color: #64748b;
}

.bulk-layout {
  display: grid;
  gap: 14px;
  grid-template-columns: 1fr;
}

.bulk-pane {
  display: grid;
  gap: 8px;
}

.bulk-pane label {
  display: block;
  font-size: 11px;
  color: #94a3b8;
  text-transform: uppercase;
  letter-spacing: 0.08em;
  font-weight: 700;
}

.bulk-textarea {
  width: 100%;
  min-height: 270px;
  border: 1px solid #e2e8f0;
  border-radius: 14px;
  background: #f8fafc;
  color: #0f172a;
  padding: 12px;
  font-size: 13px;
  outline: 0;
  resize: vertical;
  line-height: 1.45;
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, 'Liberation Mono', 'Courier New', monospace;
}

.bulk-textarea:focus {
  border-color: #6366f1;
  box-shadow: 0 0 0 2px rgba(99, 102, 241, 0.2);
}

.preview-shell {
  border: 1px solid #e2e8f0;
  border-radius: 14px;
  background: #f8fafc;
  padding: 12px;
  display: grid;
  gap: 12px;
  min-height: 270px;
}

.preview-stats {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 8px;
}

.stat-card {
  border: 1px solid #e2e8f0;
  border-radius: 10px;
  background: #ffffff;
  padding: 10px;
  display: grid;
  gap: 4px;
}

.stat-label {
  font-size: 11px;
  color: #64748b;
}

.stat-card strong {
  font-size: 16px;
  color: #0f172a;
}

.preview-table-wrap {
  border: 1px solid #e2e8f0;
  border-radius: 10px;
  overflow: auto;
  background: #ffffff;
  max-height: 420px;
}

.preview-table {
  width: 100%;
  border-collapse: collapse;
  table-layout: auto;
}

.preview-table th,
.preview-table td {
  vertical-align: top;
  text-align: left;
  padding: 10px 12px;
  font-size: 12px;
  border-bottom: 1px solid #f1f5f9;
}

.preview-table th {
  background: #f8fafc;
  color: #64748b;
  font-weight: 700;
  white-space: nowrap;
}

.row-field {
  width: 100%;
  border: 1px solid #dbe3ee;
  border-radius: 8px;
  background: #ffffff;
  color: #0f172a;
  padding: 8px 10px;
  font-size: 12px;
}

.row-select {
  min-width: 100%;
}

.row-tags-select {
  min-width: 220px;
  min-height: 96px;
}

.col-line {
  width: 52px;
}

.col-service {
  width: 18%;
}

.col-username {
  width: 20%;
}

.col-category {
  width: 140px;
}

.col-tags {
  width: 260px;
}

.col-status {
  width: 180px;
}

.col-action {
  width: 72px;
}

.status-pill {
  display: inline-block;
  border-radius: 999px;
  padding: 2px 8px;
  font-size: 11px;
  font-weight: 700;
}

.status-pill.ok {
  background: rgba(16, 185, 129, 0.14);
  color: #047857;
}

.status-pill.bad {
  background: rgba(239, 68, 68, 0.14);
  color: #b91c1c;
}

.status-pill.dup {
  background: rgba(251, 191, 36, 0.2);
  color: #b45309;
}

.row-error {
  margin: 6px 0 0;
  font-size: 11px;
  color: #b91c1c;
}

.remove-dup-btn {
  width: 24px;
  height: 24px;
  border: 0;
  border-radius: 999px;
  background: #ef4444;
  color: #ffffff;
  font-size: 16px;
  line-height: 1;
  cursor: pointer;
}

.remove-dup-btn:hover {
  background: #dc2626;
}

.preview-table tr:last-child td {
  border-bottom: 0;
}

.placeholder-row {
  color: #94a3b8;
}

.bulk-footer {
  display: flex;
  justify-content: flex-end;
  gap: 10px;
}

.import-btn-wrap {
  display: inline-flex;
}

.secondary-btn,
.primary-btn {
  height: 40px;
  border-radius: 10px;
  padding: 0 16px;
  font-size: 13px;
  font-weight: 600;
}

.secondary-btn {
  border: 1px solid #e2e8f0;
  background: #ffffff;
  color: #64748b;
}

.primary-btn {
  border: 0;
  background: #4f46e5;
  color: #ffffff;
}

.secondary-btn:disabled,
.primary-btn:disabled {
  opacity: 0.65;
  cursor: not-allowed;
}

.bulk-import.dark .bulk-hero p,
.bulk-import.dark .stat-label,
.bulk-import.dark .preview-table th,
.bulk-import.dark .placeholder-row {
  color: #94a3b8;
}

.bulk-import.dark .bulk-textarea,
.bulk-import.dark .preview-shell,
.bulk-import.dark .stat-card,
.bulk-import.dark .preview-table-wrap,
.bulk-import.dark .row-field {
  background: #0f172a;
  border-color: #1e293b;
  color: #e2e8f0;
}

.bulk-import.dark .bulk-textarea,
.bulk-import.dark .preview-shell,
.bulk-import.dark .preview-table-wrap,
.bulk-import.dark .stat-card,
.bulk-import.dark .secondary-btn {
  background: #020617;
  border-color: #1e293b;
  color: #e2e8f0;
}

.bulk-import.dark .preview-table th {
  background: #0f172a;
}

.bulk-import.dark .preview-table th,
.bulk-import.dark .preview-table td {
  border-bottom-color: #1e293b;
  background: #1e293b;
  color: #e2e8f0;
}

.bulk-import.dark .status-pill.ok {
  background: rgba(16, 185, 129, 0.2);
  color: #6ee7b7;
}

.bulk-import.dark .status-pill.bad,
.bulk-import.dark .row-error {
  color: #fca5a5;
}

.bulk-import.dark .status-pill.dup {
  background: rgba(251, 191, 36, 0.18);
  color: #fcd34d;
}

.bulk-import.dark .primary-btn {
  background: #6366f1;
}

.bulk-import.dark .stat-card strong,
.bulk-import.dark .bulk-hero h3 {
  color: #f8fafc;
}
</style>
