import path from "path";
import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

const devAdminPath = process.env.VITE_ADMIN_PATH || "/admin";
const devPortalPath = process.env.VITE_PORTAL_PATH || "/portal";

export default defineConfig({
  base: "./",
  plugins: [react(), tailwindcss()],
  resolve: {
    alias: {
      "@": path.resolve(__dirname, "./src"),
    },
  },
  build: {
    outDir: "dist",
    emptyOutDir: true,
  },
  server: {
    proxy: {
      [`${devAdminPath}/api`]: {
        target: "http://127.0.0.1:8080",
        changeOrigin: true,
        ws: true,
      },
      [`${devPortalPath}/api`]: {
        target: "http://127.0.0.1:8080",
        changeOrigin: true,
      },
    },
  },
});
