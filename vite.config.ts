import { defineConfig } from 'vite-plus';

export default defineConfig({
    lint: {
        ignorePatterns: ['target/**'],
        // No leftovers: debug output, TODO notes and silenced checks without a reason.
        rules: {
            'no-console': 'error',
            'no-warning-comments': 'error',
            'typescript/ban-ts-comment': 'error',
            'unicorn/no-abusive-eslint-disable': 'error',
        },
        options: { denyWarnings: true, typeAware: true, typeCheck: true },
    },
    fmt: {
        printWidth: 120,
        tabWidth: 4,
        singleQuote: true,
        ignorePatterns: ['**/*.md', 'target/**', 'skills-lock.json'],
    },
    test: {
        environment: 'happy-dom',
        include: ['resources/js/tests/**/*.test.{ts,tsx}'],
        setupFiles: ['resources/js/tests/setup.ts'],
        // In an application `@/components/ui` holds its shadcn/ui components; here plain stand-ins.
        alias: { '@/components/ui': '/resources/js/tests/shadcn' },
    },
});
