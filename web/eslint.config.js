import js from '@eslint/js'
import { defineConfig, globalIgnores } from 'eslint/config'
import pluginVue from 'eslint-plugin-vue'
import tseslint from 'typescript-eslint'

// F01 lint 基线：JS 推荐 + TypeScript 推荐 + Vue 3 推荐（flat config）。
export default defineConfig([
  globalIgnores(['dist/**']),
  js.configs.recommended,
  ...tseslint.configs.recommended,
  ...pluginVue.configs['flat/recommended'],
  {
    files: ['**/*.vue'],
    languageOptions: {
      parserOptions: {
        // <script lang="ts"> 交由 TypeScript 解析器处理。
        parser: tseslint.parser,
      },
    },
  },
  {
    // typescript-eslint 官方建议：TypeScript 覆盖的文件关闭 no-undef
    //（未定义变量由 TS 编译器检查；浏览器全局如 navigator/crypto 不在 JS recommended  globals 内）。
    files: ['**/*.ts', '**/*.vue'],
    rules: {
      'no-undef': 'off',
    },
  },
])
