import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import path from "path";

export default defineConfig(({ mode }) => ({
  server: {
    host: "::",
    // Integration (2026-11-16): dev-server port is configurable with
    // VITE_PORT (or PORT). Default is unchanged: 8081.
    port: Number(process.env.VITE_PORT || process.env.PORT || 8081),
    strictPort: true,
  },
  preview: {
    host: "::",
    // Integration (2026-11-16): preview port is configurable the same way.
    // Default is vite's 4173.
    port: Number(process.env.VITE_PORT || process.env.PORT || 4173),
    strictPort: true,
  },
  plugins: [
    react(),
  ],
  resolve: {
    alias: {
      "@": path.resolve(__dirname, "./src"),
    },
  },
  build: {
    rollupOptions: {
      output: {
        manualChunks(id) {
          if (id.includes("node_modules")) {
            return "vendor";
          }
        },
      },
    },
  },
}));
