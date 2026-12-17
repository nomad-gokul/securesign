import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// GitHub Pages serves the project site from /securesign/.
export default defineConfig(({ command, isPreview }) => ({
  base: process.env.VITE_BASE ?? (command === "build" || isPreview ? "/securesign/" : "/"),
  plugins: [react()],
  server: { port: 5173, strictPort: true },
}));
