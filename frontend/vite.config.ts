import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

export default defineConfig({
  plugins: [react()],
  server: {
    host: '0.0.0.0', // Ye zaruri hai taaki bahar se access ho sake
    port: 8080,
    strictPort: true,
  }
})
