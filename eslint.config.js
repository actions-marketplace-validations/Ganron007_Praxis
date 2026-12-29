/**
 * ESLint flat config — covers `cli/**\/*.js`.
 *
 * Conservative rules for now: error on undeclared globals and unused
 * imports, warn on most stylistic issues. Tighten over time.
 */

import js from '@eslint/js';
import globals from 'globals';

export default [
  js.configs.recommended,
  {
    files: ['cli/**/*.js'],
    languageOptions: {
      ecmaVersion: 'latest',
      sourceType: 'module',
      globals: {
        ...globals.node,
        fetch: 'readonly',
        Response: 'readonly',
        Request: 'readonly',
        Headers: 'readonly',
        URL: 'readonly',
        URLSearchParams: 'readonly',
      },
    },
    rules: {
      'no-unused-vars': ['error', { argsIgnorePattern: '^_', varsIgnorePattern: '^_' }],
      'no-empty': ['error', { allowEmptyCatch: true }],
      'no-constant-condition': ['error', { checkLoops: false }],
      'no-prototype-builtins': 'off',
      'no-useless-escape': 'error',
    },
  },
  {
    // UI-01 browser frontend: native ES modules served to the browser,
    // executed only there — DOM/window globals are legitimate here.
    files: ['cli/core/web/public/**/*.js'],
    languageOptions: {
      globals: {
        ...globals.browser,
      },
    },
  },
  {
    files: ['cli/__tests__/**/*.js', 'cli/__tests__/**/*.test.js'],
    languageOptions: {
      globals: {
        ...globals.node,
        fetch: 'readonly',
        Response: 'readonly',
      },
    },
    rules: {
      'no-unused-vars': 'off',
    },
  },
  {
    ignores: ['node_modules/', 'cli/data/', 'configs/', 'checklists/', 'snippets/', 'ai-defense/'],
  },
];
