import { defineConfig } from 'vitest/config'
import vue from '@vitejs/plugin-vue'


export default defineConfig({
    plugins: [vue()],
    test: {
        // This is crucial for testing Vue components
        environment: 'jsdom',
        // Allows you to use 'describe', 'it', 'expect' without importing them in every file
        globals: true,
        setupFiles: ['./src/test/setup.js'],
    },
})
