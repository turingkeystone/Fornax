<script setup lang="ts">
// 任务列表（F05）：按节点/状态/目标过滤；自动刷新（10s 轮询，页面隐藏暂停）。
import { computed, onMounted, onUnmounted, ref, watch } from 'vue'
import { useRouter } from 'vue-router'
import {
  ElButton,
  ElCard,
  ElInput,
  ElOption,
  ElSelect,
  ElSwitch,
  ElTable,
  ElTableColumn,
} from 'element-plus'
import { storeToRefs } from 'pinia'
import { useJobsStore } from '@/stores/jobs'
import { useNodesStore } from '@/stores/nodes'
import { useSessionStore } from '@/stores/session'
import { usePermission } from '@/composables/usePermission'
import type { JobStatus } from '@/api/types'
import { jobStatusDisplay, jobKindLabel, resourceKindLabel } from '@/utils/status'
import { formatTime, shortId } from '@/utils/format'
import StatusTag from '@/components/StatusTag.vue'
import ErrorAlert from '@/components/ErrorAlert.vue'
import PageHeader from '@/components/PageHeader.vue'
import StatStrip from '@/components/StatStrip.vue'
import EmptyState from '@/components/EmptyState.vue'

const jobs = useJobsStore()
const nodes = useNodesStore()
const session = useSessionStore()
const router = useRouter()
const { isAdmin } = usePermission()
const { list, filterStatus, filterNodeId, filterTargetKind, filterTargetId, filterActorId, offset, limit, hasMore, hasPrev } =
  storeToRefs(jobs)

const autoRefresh = ref(false)
const mineOnly = ref(false)
let timer: ReturnType<typeof setInterval> | null = null

const STATUS_OPTIONS: { value: JobStatus; label: string }[] = [
  { value: 'queued', label: '排队中' },
  { value: 'claimed', label: '已领取' },
  { value: 'dispatched', label: '已分发' },
  { value: 'running', label: '执行中' },
  { value: 'succeeded', label: '成功' },
  { value: 'failed', label: '失败' },
  { value: 'cancelled', label: '已取消' },
  { value: 'pending_verification', label: '待核对' },
]

const TARGET_KINDS = ['instance', 'volume', 'project', 'node']

const nodeOptions = computed(() => nodes.list.data ?? [])

// 统计条：仅统计当前页已加载数据，无数据时不渲染。
const stats = computed(() => {
  const rows = list.value.data
  if (!rows || rows.length === 0) return []
  const count = (states: JobStatus[]) => rows.filter((j) => states.includes(j.status)).length
  return [
    { label: '进行中', value: count(['queued', 'claimed', 'dispatched', 'running']), tone: 'warning' as const },
    { label: '待核对', value: count(['pending_verification']), tone: 'danger' as const },
    { label: '成功', value: count(['succeeded']), tone: 'success' as const },
    { label: '失败', value: count(['failed']), tone: 'danger' as const },
  ]
})

function apply() {
  jobs.applyFilter({
    status: filterStatus.value,
    nodeId: filterNodeId.value,
    targetKind: filterTargetKind.value,
    targetId: filterTargetId.value,
    actorId: mineOnly.value ? (session.user?.user_id ?? '') : filterActorId.value,
  })
  void jobs.fetchList()
}

watch(mineOnly, apply)

function tick() {
  if (!document.hidden) void jobs.fetchList()
}

watch(autoRefresh, (on) => {
  if (timer) {
    clearInterval(timer)
    timer = null
  }
  if (on) timer = setInterval(tick, 10_000)
})

onMounted(() => {
  void jobs.fetchList()
  if (isAdmin.value) void nodes.fetchList()
})

onUnmounted(() => {
  if (timer) clearInterval(timer)
})
</script>

<template>
  <div class="list-view">
    <PageHeader
      title="操作任务"
      description="创建、删除、调整等操作在后台按任务执行，在这里过滤并跟踪进度。"
    >
      <ElSelect
        v-model="filterStatus"
        placeholder="状态"
        clearable
        size="small"
        class="filter-status"
        @change="apply"
      >
        <ElOption
          v-for="opt in STATUS_OPTIONS"
          :key="opt.value"
          :label="opt.label"
          :value="opt.value"
        />
      </ElSelect>
      <ElSelect
        v-if="isAdmin"
        v-model="filterNodeId"
        placeholder="节点"
        clearable
        filterable
        size="small"
        class="filter-node"
        @change="apply"
      >
        <ElOption
          v-for="n in nodeOptions"
          :key="n.id"
          :label="n.name"
          :value="n.id"
        />
      </ElSelect>
      <ElInput
        v-else
        v-model="filterNodeId"
        placeholder="节点 UUID"
        clearable
        size="small"
        class="filter-node"
        @change="apply"
      />
      <ElSelect
        v-model="filterTargetKind"
        placeholder="目标种类"
        clearable
        size="small"
        class="filter-kind"
        @change="apply"
      >
        <ElOption
          v-for="k in TARGET_KINDS"
          :key="k"
          :label="resourceKindLabel(k)"
          :value="k"
        />
      </ElSelect>
      <ElInput
        v-model="filterTargetId"
        placeholder="目标 UUID"
        clearable
        size="small"
        class="filter-target"
        @change="apply"
      />
      <span class="mine-toggle">
        <ElSwitch
          v-model="mineOnly"
          size="small"
        />
        仅本人
      </span>
      <span class="mine-toggle">
        <ElSwitch
          v-model="autoRefresh"
          size="small"
        />
        自动刷新
      </span>
      <ElButton
        size="small"
        @click="jobs.fetchList()"
      >
        刷新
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
          <EmptyState description="暂无任务记录" />
        </template>
        <ElTableColumn
          label="种类"
          width="130"
        >
          <template #default="{ row }">
            {{ jobKindLabel(row.kind) }}
          </template>
        </ElTableColumn>
        <ElTableColumn
          label="状态"
          width="100"
        >
          <template #default="{ row }">
            <StatusTag :display="jobStatusDisplay(row.status)" />
          </template>
        </ElTableColumn>
        <ElTableColumn
          label="目标"
          min-width="150"
        >
          <template #default="{ row }">
            <ElButton
              v-if="row.target_id && (row.target_kind === 'instance' || row.target_kind === 'volume')"
              link
              type="primary"
              @click="router.push({ name: row.target_kind === 'instance' ? 'instance-detail' : 'volume-detail', params: { id: row.target_id } })"
            >
              {{ resourceKindLabel(row.target_kind) }} {{ shortId(row.target_id, 12) }}
            </ElButton>
            <span v-else>{{ resourceKindLabel(row.target_kind) }} {{ shortId(row.target_id, 12) }}</span>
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
          label="尝试"
          width="60"
          prop="attempts"
        />
        <ElTableColumn
          label="创建时间"
          width="170"
        >
          <template #default="{ row }">
            {{ formatTime(row.created_at) }}
          </template>
        </ElTableColumn>
        <ElTableColumn
          label="错误"
          min-width="160"
          show-overflow-tooltip
        >
          <template #default="{ row }">
            {{ row.error ?? '—' }}
          </template>
        </ElTableColumn>
        <ElTableColumn
          label="操作"
          width="80"
          fixed="right"
        >
          <template #default="{ row }">
            <ElButton
              link
              type="primary"
              size="small"
              @click="router.push({ name: 'job-detail', params: { id: row.id } })"
            >
              详情
            </ElButton>
          </template>
        </ElTableColumn>
      </ElTable>

      <div class="pager">
        <ElButton
          size="small"
          :disabled="!hasPrev"
          @click="jobs.prevPage()"
        >
          上一页
        </ElButton>
        <span class="pager-info">偏移 {{ offset }} / 每页 {{ limit }}</span>
        <ElButton
          size="small"
          :disabled="!hasMore"
          @click="jobs.nextPage()"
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
.filter-status {
  width: 120px;
}
.filter-node {
  width: 160px;
}
.filter-kind {
  width: 110px;
}
.filter-target {
  width: 170px;
}
.mine-toggle {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  font-size: 13px;
  color: var(--el-text-color-regular);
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
