<template>
  <div class="app-settings-panel" :class="{ dark: isDarkMode }">
    <div class="settings-body">
      <section>
        <h3>Display Density</h3>
        <div class="layout-grid">
          <button
            @click="emit('update:layoutMode', 'compact')"
            class="layout-opt"
            :class="{ active: layoutMode === 'compact' }"
          >
            <strong>Compact</strong>
            <span>Higher density for power users. 2-4 cards per row.</span>
          </button>
          <button
            @click="emit('update:layoutMode', 'relaxed')"
            class="layout-opt"
            :class="{ active: layoutMode === 'relaxed' }"
          >
            <strong>Relaxed</strong>
            <span>Spacious layout for readability. 1-3 cards per row.</span>
          </button>
        </div>
      </section>

      <section>
        <h3>Preferences</h3>
        <div class="field checkbox">
          <input id="hide-otp" v-model="hideOtpByDefaultModel" type="checkbox" />
          <label for="hide-otp">Hide all OTPs by default</label>
        </div>
      </section>

      <section>
        <h3>About</h3>
        <div class="about-box">
          <p>2FA Anywhere Version 1.2.0</p>
          <p>Built with end-to-end security principles.</p>
          <p>Data is stored locally using industry-standard encryption protocols.</p>
        </div>
      </section>
    </div>

    <div class="modal-footer single-end">
      <button @click="emit('close')" class="done-btn">Done</button>
    </div>
  </div>
</template>

<script setup>
import { computed } from 'vue';

const props = defineProps({
  layoutMode: {
    type: String,
    required: true,
  },
  isDarkMode: {
    type: Boolean,
    default: false,
  },
  hideOtpByDefault: {
    type: Boolean,
    default: true,
  },
});

const emit = defineEmits(['close', 'update:layoutMode', 'update:hideOtpByDefault']);
const hideOtpByDefaultModel = computed({
  get: () => props.hideOtpByDefault,
  set: (value) => emit('update:hideOtpByDefault', value),
});
</script>

<style scoped>
.settings-body {
  padding: 24px;
  display: grid;
  gap: 24px;
}

.settings-body h3 {
  margin: 0 0 12px;
  font-size: 16px;
}

.field {
  display: grid;
  gap: 8px;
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

.modal-footer {
  padding: 16px 24px 24px;
  display: flex;
  gap: 12px;
}

.single-end {
  justify-content: flex-end;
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

.checkbox {
  display: grid;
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
  font-size: 12px;
  color: #64748b;
  font-weight: 500;
  line-height: 1.4;
}

.app-settings-panel.dark .layout-opt {
  background: #0f172a;
  border-color: #1e293b;
}

.app-settings-panel.dark .layout-opt.active {
  border-color: #6366f1;
  background: rgba(79, 70, 229, 0.18);
}

.app-settings-panel.dark .layout-opt strong {
  color: #f8fafc;
}

.app-settings-panel.dark .layout-opt span,
.app-settings-panel.dark .about-box,
.app-settings-panel.dark .checkbox label {
  color: #94a3b8;
}

.app-settings-panel.dark .about-box {
  background: #020617;
}

.app-settings-panel.dark .done-btn {
  background: #f8fafc;
  color: #0f172a;
}

@media (max-width: 640px) {
  .layout-grid {
    grid-template-columns: 1fr;
  }
}
</style>
