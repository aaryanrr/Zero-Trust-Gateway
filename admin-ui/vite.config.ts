import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// `npm run dev` serves the UI on :5173 and forwards /api to a locally running admin service.
// `npm run build` writes to dist/, which the admin's Gradle build packs into its jar.
export default defineConfig({
  plugins: [react()],
  build: { outDir: "dist", emptyOutDir: true, sourcemap: false, chunkSizeWarningLimit: 800 },
  server: {
    port: 5173,
    proxy: { "/api": { target: "http://127.0.0.1:28491", changeOrigin: false } },
  },
  test: { environment: "node" },
} as never);
