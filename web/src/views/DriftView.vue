<script setup lang="ts">
// 配置漂移（F09 §6）：列表（后端按授权过滤可见性）与处置（采纳实际/恢复期望）。
// 处置授权：platform_admin 或资源 resize（instance）/ volume_manage（volume 归属 Project）。
import { computed, onMounted, ref, watch } from 'vue'
import { useRouter } from 'vue-router'
import {
  ElButton,
  ElCard,
  ElDialog,
  ElInput,
  ElMessage,
  ElMessageBox,
  ElOption,
  ElSelect,
  ElTable,
  ElTableColumn,
} from 'element-plus'
import { useNodesStore } from '@/stores/nodes'
import { usePermission } from '@/composables/usePermission'
import { ApiError } from '@/api/errors'
import { asApiError } from '@/stores/async'
import type { DriftRecord } from '@/api/types'
import { driftSnapshots, driftStatusDisplay, resourceKindLabel } from '@/utils/status'
import { formatTime, isUuid, shortId } from '@/utils/format'
import StatusTag from '@/components/StatusTag.vue'
import ErrorAlert from '@/components/ErrorAlert.vue'
import JsonViewer from '@/components/JsonViewer.vue'
import PageHeader from '@/components/PageHeader.vue'
import EmptyState from '@/components/EmptyState.vue'

const nodes = useNodesStore()
const router = useRouter()
const { isAdmin, canInstance, canProject } = usePermission()

const selectedNode = ref('')
const manualNode = ref('')
const statusFilter = ref<'open' | 'resolved' | 'all'>('open')
const actionError = ref<ApiError | null>(null)
const snapshotDrift = ref<DriftRecord | null>(null)

const effectiveNode = computed(() => (isAdmin.value ? selectedNode.value : manualNode.value.trim()))
const drifts = computed(() => (effectiveNode.value ? nodes.drifts[effectiveNode.value] : undefined))

onMounted(() => {
  if (isAdmin.value) void nodes.fetchList()
})

watch([effectiveNode, statusFilter], () => {
  if (effectiveNode.value && isUuid(effectiveNode.value)) {
    void nodes.fetchDrifts(effectiveNode.value, statusFilter.value)
  }
})

function canResolve(row: DriftRecord): boolean {
  if (isAdmin.value) return true
  if (row.resource_kind === 'instance') return canInstance(row.resource_id, 'resize')
  // 卷漂移按漂移行附带的归属 Project 直接判定（M4：与后端 authorizeResolve
  // 的 volume_manage 授权一致），不依赖分页卷列表反查；缺失时 fail-closed。
  if (row.resource_kind === 'volume') {
    return row.project_id ? canProject(row.project_id, 'volume_manage') : false
  }
  return false
}

async function resolve(row: DriftRecord, resolution: 'adopt_actual' | 'restore_desired') {
  const text =
    resolution === 'adopt_actual'
      ? '平台记录将更新为节点当前的配置，节点无需在线。确认执行？'
      : '将向节点下发恢复任务，把节点配置改回平台记录。节点离线或同步中时无法执行。确认执行？'
  try {
    await ElMessageBox.confirm(text, '处理配置差异', { type: 'warning', confirmButtonText: '确认执行', cancelButtonText: '取消' })
  } catch {
    return
  }
  actionError.value = null
  try {
    const res = await nodes.resolveDrift(row.node_id, row.id, resolution)
    if (res.job_id) {
      ElMessage.success(`恢复任务已提交：${shortId(res.job_id, 12)}`)
    } else {
      ElMessage.success('已按节点当前配置更新平台记录')
    }
  } catch (err) {
    actionError.value = asApiError(err)
  }
}
</script>

<template>
  <div class="list-view">
    <PageHeader
      title="配置漂移"
      description="平台记录与节点当前配置不一致时，在这里查看差异并选择处理方式。"
    >
      <ElSelect
        v-if="isAdmin"
        v-model="selectedNode"
        placeholder="选择节点"
        filterable
        size="small"
        class="node-select"
      >
        <ElOption
          v-for="n in nodes.list.data ?? []"
          :key="n.id"
          :label="n.name"
          :value="n.id"
        />
      </ElSelect>
      <ElInput
        v-else
        v-model="manualNode"
        placeholder="节点 UUID"
        size="small"
        class="node-select"
      />
      <ElSelect
        v-model="statusFilter"
        size="small"
        class="status-select"
      >
        <ElOption
          label="待处理"
          value="open"
        />
        <ElOption
          label="已处理"
          value="resolved"
        />
        <ElOption
          label="全部"
          value="all"
        />
      </ElSelect>
    </PageHeader>

    <ElCard class="list-card">
      <ErrorAlert :error="actionError ?? drifts?.error ?? null" />

      <ElTable
        height="100%"
        v-loading="drifts?.loading"
        :data="drifts?.data ?? []"
      >
        <template #empty>
          <EmptyState :description="effectiveNode ? '该节点暂无配置差异记录' : '选择或输入节点后，这里会列出配置差异（仅显示您有权限的资源）'" />
        </template>
        <ElTableColumn
          label="资源"
          min-width="170"
        >
          <template #default="{ row }">
            <ElButton
              v-if="row.resource_kind === 'instance' || row.resource_kind === 'volume'"
              link
              type="primary"
              @click="router.push({ name: row.resource_kind === 'instance' ? 'instance-detail' : 'volume-detail', params: { id: row.resource_id } })"
            >
              {{ resourceKindLabel(row.resource_kind) }} {{ shortId(row.resource_id, 12) }}
            </ElButton>
            <span v-else>{{ resourceKindLabel(row.resource_kind) }} {{ shortId(row.resource_id, 12) }}</span>
          </template>
        </ElTableColumn>
        <ElTableColumn
          label="发现时间"
          width="170"
        >
          <template #default="{ row }">
            {{ formatTime(row.detected_at) }}
          </template>
        </ElTableColumn>
        <ElTableColumn
          label="状态"
          width="90"
        >
          <template #default="{ row }">
            <StatusTag :display="driftStatusDisplay(row.status)" />
          </template>
        </ElTableColumn>
        <ElTableColumn
          label="处理方式"
          width="130"
        >
          <template #default="{ row }">
            {{ row.resolution === 'adopt_actual' ? '以节点当前为准' : row.resolution === 'restore_desired' ? '恢复为平台记录' : '—' }}
          </template>
        </ElTableColumn>
        <ElTableColumn
          label="处理时间"
          width="170"
        >
          <template #default="{ row }">
            {{ formatTime(row.resolved_at) }}
          </template>
        </ElTableColumn>
        <ElTableColumn
          label="操作"
          width="340"
          fixed="right"
        >
          <template #default="{ row }">
            <ElButton
              link
              type="primary"
              size="small"
              @click="snapshotDrift = row as DriftRecord"
            >
              配置对比
            </ElButton>
            <template v-if="row.status === 'open' && canResolve(row as DriftRecord)">
              <ElButton
                link
                type="primary"
                size="small"
                @click="resolve(row as DriftRecord, 'adopt_actual')"
              >
                以节点当前配置为准
              </ElButton>
              <ElButton
                link
                type="warning"
                size="small"
                @click="resolve(row as DriftRecord, 'restore_desired')"
              >
                恢复为平台记录
              </ElButton>
            </template>
            <ElButton
              v-if="row.resolution_job_id"
              link
              type="primary"
              size="small"
              @click="router.push({ name: 'job-detail', params: { id: row.resolution_job_id } })"
            >
              恢复任务
            </ElButton>
          </template>
        </ElTableColumn>
      </ElTable>

      <ElDialog
        append-to-body
        :model-value="snapshotDrift !== null"
        title="配置对比"
        width="760px"
        @update:model-value="snapshotDrift = null"
      >
        <template v-if="snapshotDrift">
          <h4 class="snapshot-title">
            平台记录
          </h4>
          <JsonViewer :value="driftSnapshots(snapshotDrift).platform" />
          <h4 class="snapshot-title">
            节点当前
          </h4>
          <JsonViewer :value="driftSnapshots(snapshotDrift).node" />
        </template>
        <template #footer>
          <ElButton @click="snapshotDrift = null">
            关闭
          </ElButton>
        </template>
      </ElDialog>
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
.node-select {
  width: 240px;
}
.status-select {
  width: 110px;
}
.snapshot-title {
  margin: var(--fx-space-3) 0 var(--fx-space-2);
  font-size: var(--fx-text-sm);
}
</style>
