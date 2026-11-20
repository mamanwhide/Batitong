import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import path from "node:path";
// https://vitejs.dev/config/
export default defineConfig({
    plugins: [react()],
    resolve: {
        alias: {
            "@": path.resolve(__dirname, "./src"),
        },
    },
    server: {
        port: 5173,
        strictPort: false,
        proxy: {
            "/api": {
                target: "http://127.0.0.1:8888",
                changeOrigin: true,
                // Forward the campaign terminal WebSocket (/api/v1/.../terminal).
                ws: true,
            },
        },
    },
    build: {
        outDir: "dist",
        sourcemap: false,
        rollupOptions: {
            output: {
                // Keep the heavy, lazily-loaded visual libraries out of the main bundle.
                manualChunks: {
                    xterm: ["@xterm/xterm", "@xterm/addon-fit"],
                    reactflow: ["reactflow"],
                    charts: ["recharts"],
                },
            },
        },
    },
});
