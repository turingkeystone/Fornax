<script setup lang="ts">
// 实例列表：运行状态（后端按 F04 可见性过滤）；创建入口按权限显示。
// 列表端点 GET /api/instances 已由 F16-fix 补齐（含 GPU 分配/观测摘要/SSH 地址）。
import { computed, onMounted } from 'vue'
import { useRouter } from 'vue-router'
import { ElButton, ElCard, ElOption, ElSelect, ElTable, ElTableColumn } from 'element-plus'
import { storeToRefs } from 'pinia'
import { useInstancesStore } from '@/stores/instances'
import { useCatalogStore } from '@/stores/catalog'
import { useSessionStore } from '@/stores/session'
import { usePermission } from '@/composables/usePermission'
import { lifecycleDisplay } from '@/utils/status'
import { formatTime, shortId } from '@/utils/format'
import StatusTag from '@/components/StatusTag.vue'
import ErrorAlert from '@/components/ErrorAlert.vue'
import PageHeader from '@/components/PageHeader.vue'
import StatStrip from '@/components/StatStrip.vue'
import EmptyState from '@/components/EmptyState.vue'

const instances = useInstancesStore()
const catalog = useCatalogStore()
const session = useSessionStore()
const router = useRouter()
const { canAnyProject } = usePermission()
const { list, filterProjectId, offset, limit, hasMore, hasPrev } = storeToRefs(instances)

const projectOptions = computed(() => {
  if (catalog.projects.data) {
    return catalog.projects.data.map((p) => ({ value: p.id, label: `${p.incus_name}（${shortId(p.id)}）` }))
  }
  return (session.permissions?.projects ?? []).map((p) => ({ value: p.project_id, label: p.project_id }))
})

const canCreate = computed(() => canAnyProject('instance_create'))

// 统计条：仅统计当前页已加载数据，无数据时不渲染。
const stats = computed(() => {
  const rows = list.value.data
  if (!rows || rows.length === 0) return []
  const count = (states: string[]) => rows.filter((i) => states.includes(i.lifecycle_state)).length
  return [
    { label: '运行中', value: count(['running']), tone: 'success' as const },
    { label: '已停机', value: count(['stopped']), tone: 'neutral' as const },
    { label: '变更中', value: count(['pending', 'creating', 'rebuilding', 'deleting']), tone: 'warning' as const },
    { label: '失败', value: count(['failed']), tone: 'danger' as const },
  ]
})

onMounted(() => {
  void instances.fetchList()
  void catalog.fetchProjects()
})

function applyFilter() {
  void instances.fetchList()
}
</script>

<template>
  <div class="list-view">
    <PageHeader
      title="实例"
      description="查看您有权限的实例及其运行状态，在这里创建新实例。"
    >
      <ElSelect
        v-model="filterProjectId"
        placeholder="按 Project 过滤"
        clearable
        filterable
        allow-create
        default-first-option
        size="small"
        class="filter-select"
        @change="applyFilter"
      >
        <ElOption
          v-for="opt in projectOptions"
          :key="opt.value"
          :label="opt.label"
          :value="opt.value"
        />
      </ElSelect>
      <ElButton
        size="small"
        @click="instances.fetchList()"
      >
        刷新
      </ElButton>
      <ElButton
        v-if="canCreate"
        type="primary"
        size="small"
        @click="router.push({ name: 'instance-create' })"
      >
        创建实例
      </ElButton>
    </PageHeader>

    <StatStrip
      :items="stats"
      note="统计范围：当前页"
    />

    <ElCard class="list-card">
      <ErrorAlert :error="list.error" />

      <ElTable
        height="100%"
        v-loading="list.loading"
        :data="list.data ?? []"
      >
        <template #empty>
          <EmptyState description="暂无可见实例">
            <ElButton
              v-if="canCreate"
              type="primary"
              size="small"
              @click="router.push({ name: 'instance-create' })"
            >
              创建实例
            </ElButton>
          </EmptyState>
        </template>
        <ElTableColumn
          label="名称"
          min-width="140"
        >
          <template #default="{ row }">
            <ElButton
              link
              type="primary"
              @click="router.push({ name: 'instance-detail', params: { id: row.id } })"
            >
              {{ row.name }}
            </ElButton>
          </template>
        </ElTableColumn>
        <ElTableColumn
          label="运行状态"
          width="100"
        >
          <template #default="{ row }">
            <StatusTag :display="lifecycleDisplay(row.lifecycle_state)" />
          </template>
        </ElTableColumn>
        <ElTableColumn
          label="节点"
          width="120"
        >
          <template #default="{ row }">
            {{ shortId(row.node_id, 12) }}
          </template>
        </ElTableColumn>
        <ElTableColumn
          label="Project"
          width="120"
        >
          <template #default="{ row }">
            {{ shortId(row.project_id, 12) }}
          </template>
        </ElTableColumn>
        <ElTableColumn
          label="配置版本"
          width="90"
          prop="config_version"
        />
        <ElTableColumn
          label="更新时间"
          width="170"
        >
          <template #default="{ row }">
            {{ formatTime(row.updated_at) }}
          </template>
        </ElTableColumn>
      </ElTable>

      <div class="pager">
        <ElButton
          size="small"
          :disabled="!hasPrev"
          @click="instances.prevPage()"
        >
          上一页
        </ElButton>
        <span class="pager-info">偏移 {{ offset }} / 每页 {{ limit }}</span>
        <ElButton
          size="small"
          :disabled="!hasMore"
          @click="instances.nextPage()"
        >
          下一页
        </ElButton>
      </div>
    </ElCard>
  </div>
</template>

<style scoped>
.list-view {
  display: flex;
  flex-direction: column;
  flex: 1;
  min-height: 0;
}
.list-card {
  flex: 1;
  min-height: 0;
  display: flex;
  flex-direction: column;
}
.list-card :deep(.el-card__body) {
  flex: 1;
  min-height: 0;
  display: flex;
  flex-direction: column;
}
.list-card :deep(.el-table) {
  flex: 1;
  min-height: 0;
}
.filter-select {
  width: 240px;
}
.pager {
  margin-top: 12px;
  display: flex;
  align-items: center;
  gap: 12px;
  justify-content: flex-end;
}
.pager-info {
  color: var(--el-text-color-secondary);
  font-size: 13px;
}
</style>
