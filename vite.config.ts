import { defineConfig } from 'vite';
import pyodideAssets from 'crypto-lab-hidden-bit/vite-pyodide';
import pythonKit from 'crypto-lab-hidden-bit/vite-python-kit';

export default defineConfig({
  base: '/crypto-lab-chacha20-stream/',
  plugins: [
    pyodideAssets(),
    pythonKit({ fileName: 'chacha20-stream-python-kit.zip', prefix: 'chacha20-stream-python-kit' }),
  ],
  build: {
    target: 'es2020',
    sourcemap: true,
    rollupOptions: { input: { index: 'index.html' } },
  },
});
