import { defineConfig } from "oxfmt";

export default defineConfig({
    printWidth: 80,
    tabWidth: 4,
    sortImports: true,
    sortPackageJson: true,
    // The fixtures' bytes are the sniffer's test input.
    ignorePatterns: ["src/__fixtures__/"],
});
