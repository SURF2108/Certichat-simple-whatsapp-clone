import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import path from "node:path";
import { fileURLToPath } from "node:url";

const frontendDirectory = path.dirname(fileURLToPath(import.meta.url));

export default defineConfig(({ command }) => ({
  root: frontendDirectory,
  base: command === "build" ? "/static/dist/" : "/",
  plugins: [react()],
  server: {
    proxy: {
      "/api": "http://127.0.0.1:5000",
      "/admin/api": "http://127.0.0.1:5000",
      "/static": "http://127.0.0.1:5000",
      "/socket.io": {
        target: "http://127.0.0.1:5000",
        ws: true,
      },
    },
  },
  build: {
    outDir: path.resolve(frontendDirectory, "../app/static/dist"),
    emptyOutDir: true,
  },
}));
