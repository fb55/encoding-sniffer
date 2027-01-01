import { defineConfig } from "oxlint";

import manifest from "./package.json" with { type: "json" };

const publishedImports = [
    "**",
    "!./**",
    "!../**",
    "!node:*{,/**}",
    ...[manifest.name, ...Object.keys(manifest.dependencies)].map(
        (name) => `!${name}{,/**}`,
    ),
];
const toolingImports = [
    ...publishedImports,
    ...Object.keys(manifest.devDependencies).map((name) => `!${name}{,/**}`),
];

/**
 * Rules turned off (each group says why they do not fit this code).
 *
 * @param rules - The names of the rules.
 * @returns The rules, each turned off.
 */
function off(...rules: string[]): Record<string, "off"> {
    return Object.fromEntries(rules.map((rule) => [rule, "off"]));
}

export default defineConfig({
    plugins: [
        "eslint",
        "typescript",
        "unicorn",
        "oxc",
        "import",
        "jsdoc",
        "node",
        "promise",
        "vitest",
    ],
    // Enable these categories broadly and opt in to restriction rules individually.
    categories: {
        correctness: "error",
        suspicious: "error",
        pedantic: "error",
        perf: "error",
        style: "error",
    },
    options: { typeAware: true, reportUnusedDisableDirectives: "error" },
    rules: {
        "no-restricted-imports": [
            "error",
            {
                patterns: [
                    {
                        group: toolingImports,
                        message:
                            "Declare tooling dependencies in package.json before importing them.",
                    },
                ],
            },
        ],
        eqeqeq: ["error", "smart"],
        "one-var": ["error", "never"],
        "func-style": ["error", "declaration", { allowTypeAnnotation: true }],
        "prefer-arrow-callback": ["error", { allowNamedFunctions: true }],
        "prefer-destructuring": ["error", { object: true, array: false }],
        "capitalized-comments": [
            "error",
            "always",
            // (Lines continuing a comment continue its sentence.)
            { ignorePattern: "oxfmt-ignore", ignoreConsecutiveComments: true },
        ],
        yoda: ["error", "never"],
        curly: ["error", "multi-line"],
        "no-unused-vars": [
            "error",
            { argsIgnorePattern: "^_", varsIgnorePattern: "^_" },
        ],
        "unicorn/numeric-separators-style": [
            "error",
            { hexadecimal: { onlyIfContainsSeparator: true } },
        ],
        "typescript/explicit-function-return-type": "error",
        "typescript/explicit-member-accessibility": [
            "error",
            { accessibility: "no-public" },
        ],
        "typescript/no-confusing-void-expression": [
            "error",
            { ignoreArrowShorthand: true },
        ],
        "typescript/no-unnecessary-condition": [
            "error",
            { allowConstantLoopConditions: "only-allowed-literals" },
        ],
        "typescript/switch-exhaustiveness-check": [
            "error",
            { considerDefaultExhaustiveForUnions: true },
        ],
        "vitest/consistent-test-filename": [
            "error",
            { pattern: String.raw`\.spec\.ts$` },
        ],
        "vitest/consistent-test-it": ["error", { fn: "it" }],

        // Opt in to individual restriction rules.
        "no-alert": "error",
        "no-console": "error",
        "no-div-regex": "error",
        "no-empty": "error",
        "no-empty-function": "error",
        "no-implicit-globals": "error",
        "no-proto": "error",
        "no-regex-spaces": "error",
        "no-sequences": "error",
        "no-var": "error",
        "no-void": "error",
        "unicode-bom": "error",
        "import/extensions": "error",
        "import/no-amd": "error",
        "import/no-commonjs": "error",
        "import/no-cycle": "error",
        "import/no-dynamic-require": "error",
        "import/no-webpack-loader-syntax": "error",
        "import/unambiguous": "error",
        "jsdoc/check-access": "error",
        "jsdoc/empty-tags": "error",
        "node/handle-callback-err": "error",
        "node/no-new-require": "error",
        "node/no-path-concat": "error",
        "node/no-process-env": "error",
        "oxc/bad-bitwise-operator": "error",
        "oxc/no-barrel-file": "error",
        "promise/catch-or-return": "error",
        "promise/spec-only": "error",
        "typescript/explicit-module-boundary-types": "error",
        "typescript/no-dynamic-delete": "error",
        "typescript/no-empty-object-type": "error",
        "typescript/no-explicit-any": "error",
        "typescript/no-import-type-side-effects": "error",
        "typescript/no-invalid-void-type": "error",
        "typescript/no-namespace": "error",
        "typescript/no-non-null-assertion": "error",
        "typescript/no-require-imports": "error",
        "typescript/no-var-requires": "error",
        "typescript/prefer-literal-enum-member": "error",
        "typescript/prefer-optional-chain": "error",
        "typescript/use-unknown-in-catch-callback-variable": "error",
        "unicorn/import-style": "error",
        "unicorn/no-abusive-eslint-disable": "error",
        "unicorn/no-anonymous-default-export": "error",
        "unicorn/no-array-for-each": "error",
        "unicorn/no-array-reduce": ["error", { allowSimpleOperations: true }],
        "unicorn/no-document-cookie": "error",
        "unicorn/no-length-as-slice-end": "error",
        "unicorn/no-magic-array-flat-depth": "error",
        "unicorn/no-process-exit": "error",
        "unicorn/no-useless-iterator-to-array": "error",
        "unicorn/prefer-modern-math-apis": "error",
        "unicorn/prefer-module": "error",
        "unicorn/prefer-node-protocol": "error",
        "unicorn/prefer-number-properties": "error",

        // Byte values, offsets and sizes are intentional literals, and `c` names the current byte.
        ...off("no-magic-numbers", "id-length"),
        // Encoding names are spelled as in the WHATWG Encoding Standard (`UTF-8`), Node.js options included.
        ...off("unicorn/text-encoding-identifier-case"),
        // Contradicts unicorn/prefer-ternary.
        ...off("no-ternary"),
        // The package runs in Node.js.
        ...off("import/no-nodejs-modules"),
        // The type-aware rule below also accepts functions that return a promise.
        "require-await": "off",
        "typescript/require-await": "error",
        // Files over 500 lines need a strong reason.
        "max-lines": [
            "error",
            { max: 500, skipBlankLines: true, skipComments: true },
        ],
        // Sizes, and orders that do not follow the code's structure.
        ...off("max-statements", "sort-keys"),
        // Title capitalization and test padding do not affect assertions.
        ...off(
            "vitest/prefer-lowercase-title",
            "vitest/padding-around-all",
            "vitest/padding-around-expect-groups",
        ),
        "import/consistent-type-specifier-style": [
            "error",
            "prefer-top-level-if-only-type-imports",
        ],
        // Contradicts oxfmt, which sorts the imports.
        ...off("sort-imports"),
        // The public API is named exports, declared where they are defined.
        ...off(
            "import/no-named-export",
            "import/prefer-default-export",
            "import/group-exports",
            "import/exports-last",
        ),
        // The formatter writes hex digits in lowercase.
        ...off("unicorn/number-literal-case"),
        // TypeScript declares types for parameters and returns.
        ...off("jsdoc/require-param-type", "jsdoc/require-returns-type"),
        // Keep existing parameter types.
        ...off("typescript/prefer-readonly-parameter-types"),
        // Would add `expect.assertions()` to every test.
        ...off("vitest/prefer-expect-assertions"),
        // Contradicts vitest/prefer-importing-vitest-globals.
        ...off("vitest/no-importing-vitest-globals"),
        // Contradicts vitest/valid-title.
        ...off("vitest/prefer-describe-function-title"),
    },
    overrides: [
        {
            // The published package may import only its dependencies and Node.js modules.
            files: ["src/**/*.ts"],
            excludeFiles: ["**/*.spec.ts"],
            rules: {
                "no-restricted-imports": [
                    "error",
                    {
                        patterns: [
                            {
                                group: publishedImports,
                                message:
                                    "Published source may only import runtime dependencies.",
                            },
                        ],
                    },
                ],
            },
        },
        {
            // Node.js streams pass callbacks to `_transform` and `_flush`.
            files: ["src/index.ts"],
            rules: { "promise/prefer-await-to-callbacks": "off" },
        },
        {
            files: ["src/sniffer.ts"],
            rules: {
                // The attribute types are numbered in order; their values do not matter.
                "typescript/prefer-enum-initializers": "off",
                // `Chars` names byte values, which the sniffer compares with the bytes it reads.
                "typescript/no-unsafe-enum-comparison": "off",
                "typescript/strict-boolean-expressions": [
                    "error",
                    // An empty encoding label counts as no label.
                    { allowNullableString: true },
                ],
                // The current state is stored as a method and only called as `this.state(c)`, which keeps `this`.
                "typescript/unbound-method": "off",
                // Strings of bytes map to and from UTF-16 code units one to one.
                "unicorn/prefer-code-point": "off",
            },
        },
    ],
});
