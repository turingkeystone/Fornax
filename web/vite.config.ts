import { defineConfig } from 'vitest/config'
import vue from '@vitejs/plugin-vue'

// F16：路由懒加载 + Element Plus 按需 named import（见 plugins/element-styles.ts）
// + rolldown codeSplitting 分组，处理 F01 遗留 >500kB 单 chunk 警告。
// vite 8 为 rolldown 内核：分块用 output.codeSplitting.groups（manualChunks 已废弃）。
export default defineConfig({
  plugins: [vue()],
  resolve: {
    alias: {
      '@': new URL('./src', import.meta.url).pathname,
    },
  },
  server: {
    // 开发便利：本地控制器缺省监听（F03）；生产为同站点反代（设计 §2.1），不经此代理。
    proxy: {
      '/api': {
        target: 'http://127.0.0.1:8080',
        changeOrigin: false,
      },
    },
  },
  build: {
    // F18：新增告警/审计/指标视图引入 date-picker/switch/input-number 等组件，
    // element-plus 按需 vendor 分组增至 ~585kB（gzip ~192kB，独立缓存包，与应用代码分离）。
    // 上调警告阈值以反映该有意 vendor 分组（F16 的 vendor/应用分块策略不变）。
    chunkSizeWarningLimit: 600,
    rolldownOptions: {
      output: {
        codeSplitting: {
          groups: [
            { name: 'element-plus', test: /node_modules[\\/]element-plus[\\/]/ },
            { name: 'vue-vendor', test: /node_modules[\\/](@vue|vue|pinia|vue-router)[\\/]/ },
          ],
        },
      },
    },
  },
  test: {
    environment: 'jsdom',
    setupFiles: ['./src/test/setup.ts'],
    css: false,
    restoreMocks: true,
    unstubGlobals: true,
  },
})
