import { defineConfig } from "vite";
import { resolve } from "node:path";

// `provider.js` is registered as a MAIN-world content script
// (`content-registration.ts`), which runs as a classic script in the page's own
// global scope. An IIFE keeps its top-level names out of that scope — an ES
// module bundle's top-level `var`s would become, and clobber, page globals —
// and a single file, since a content script cannot import a chunk.
export default defineConfig({
  build: {
    outDir: "dist",
    emptyOutDir: false,
    target: "es2022",
    rollupOptions: {
      input: { provider: resolve(import.meta.dirname, "src/provider.ts") },
      output: {
        entryFileNames: "provider.js",
        format: "iife",
        codeSplitting: false,
      },
    },
  },
});
