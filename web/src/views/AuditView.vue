<script setup lang="ts">
// 管理操作审计（F18，设计 §10.1）：过滤表格（操作者/节点/目标/动作/时间）+ 详情。
// 仅 platform_admin（audit_view）；后端记录操作者、节点、目标资源、动作、授权结果与任务结果。
import { onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import {
  ElButton,
  ElCard,
  ElDatePicker,
  ElDialog,
  ElInput,
  ElOption,
  ElSelect,
  ElTable,
  ElTableColumn,
} from 'element-plus'
import { storeToRefs } from 'pinia'
import { useAuditStore } from '@/stores/audit'
import { useNodesStore } from '@/stores/nodes'
import { usePermission } from '@/composables/usePermission'
import type { AuditEvent } from '@/api/types'
import { auditActionLabel, auditAuthResultDisplay, jobStatusDisplay, resourceKindLabel } from '@/utils/status'
import { formatTime, shortId } from '@/utils/format'
import StatusTag from '@/components/StatusTag.vue'
import ErrorAlert from '@/components/ErrorAlert.vue'
import JsonViewer from '@/components/JsonViewer.vue'
import PageHeader from '@/components/PageHeader.vue'
import EmptyState from '@/components/EmptyState.vue'

const audit = useAuditStore()
const nodes = useNodesStore()
const router = useRouter()
const { isAdmin } = usePermission()
const {
  list,
  filterActorId,
  filterNodeId,
  filterTargetKind,
  filterTargetId,
  filterAction,
  filterSince,
  filterUntil,
  hasMore,
  hasPrev,
} = storeToRefs(audit)

const detailEvent = ref<AuditEvent | null>(null)

onMounted(() => {
  if (isAdmin.value) void nodes.fetchList()
  void audit.fetchList()
})

function applyFilters() {
  void audit.fetchList()
}

function resetFilters() {
  audit.applyFilter({ actorId: '', nodeId: '', targetKind: '', targetId: '', action: '', since: '', until: '' })
  void audit.fetchList()
}

function nodeName(id: string | null): string {
  if (!id) return '—'
  return nodes.list.data?.find((n) => n.id === id)?.name ?? shortId(id, 12)
}
</script>

<template>
  <div class="list-view">
    <PageHeader
      title="管理操作审计"
      description="记录平台上的管理操作，可按操作者、节点、目标、动作与时间查询。"
    >
      <ElButton
        size="small"
        @click="audit.fetchList()"
      >
        刷新
      </ElButton>
    </PageHeader>

    <ElCard class="list-card">
      <div class="filters">
        <ElSelect
          v-model="filterNodeId"
          placeholder="节点"
          filterable
          clearable
          size="small"
          class="filter-node"
          @change="applyFilters"
        >
          <ElOption
            v-for="n in nodes.list.data ?? []"
            :key="n.id"
            :label="n.name"
            :value="n.id"
          />
        </ElSelect>
        <ElInput
          v-model="filterActorId"
          placeholder="操作者 UUID"
          size="small"
          clearable
          class="filter-input"
          @change="applyFilters"
        />
        <ElInput
          v-model="filterAction"
          placeholder="动作（如 job_accept）"
          size="small"
          clearable
          class="filter-input"
          @change="applyFilters"
        />
        <ElSelect
          v-model="filterTargetKind"
          placeholder="目标种类"
          clearable
          size="small"
          class="filter-kind"
          @change="applyFilters"
        >
          <ElOption
            label="节点"
            value="node"
          />
          <ElOption
            label="实例"
            value="instance"
          />
          <ElOption
            label="数据卷"
            value="volume"
          />
          <ElOption
            label="Project"
            value="project"
          />
          <ElOption
            label="平台"
            value="platform"
          />
        </ElSelect>
        <ElInput
          v-model="filterTargetId"
          placeholder="目标 UUID"
          size="small"
          clearable
          class="filter-input"
          @change="applyFilters"
        />
        <ElDatePicker
          v-model="filterSince"
          type="datetime"
          placeholder="起始时间"
          size="small"
          value-format="YYYY-MM-DDTHH:mm:ssZ"
          class="filter-date"
        />
        <ElDatePicker
          v-model="filterUntil"
          type="datetime"
          placeholder="截止时间"
          size="small"
          value-format="YYYY-MM-DDTHH:mm:ssZ"
          class="filter-date"
        />
        <ElButton
          size="small"
          type="primary"
          @click="applyFilters"
        >
          查询
        </ElButton>
        <ElButton
          size="small"
          @click="resetFilters"
        >
          重置
        </ElButton>
      </div>

      <ErrorAlert :error="list.error" />

      <ElTable
        height="100%"
        v-loading="list.loading"
        :data="list.data ?? []"
      >
        <template #empty>
          <EmptyState description="暂无审计事件" />
        </template>
        <ElTableColumn
          label="时间"
          width="170"
        >
          <template #default="{ row }">
            {{ formatTime(row.created_at) }}
          </template>
        </ElTableColumn>
        <ElTableColumn
          label="动作"
          width="140"
        >
          <template #default="{ row }">
            {{ auditActionLabel(row.action) }}
          </template>
        </ElTableColumn>
        <ElTableColumn
          label="操作者"
          width="120"
        >
          <template #default="{ row }">
            {{ row.actor_id ? shortId(row.actor_id, 12) : '系统' }}
          </template>
        </ElTableColumn>
        <ElTableColumn
          label="节点"
          min-width="120"
        >
          <template #default="{ row }">
            {{ nodeName(row.node_id) }}
          </template>
        </ElTableColumn>
        <ElTableColumn
          label="目标"
          min-width="150"
        >
          <template #default="{ row }">
            <span v-if="row.target_kind">{{ resourceKindLabel(row.target_kind) }} {{ shortId(row.target_id, 12) }}</span>
            <span v-else>—</span>
          </template>
        </ElTableColumn>
        <ElTableColumn
          label="授权结果"
          width="100"
        >
          <template #default="{ row }">
            <StatusTag :display="auditAuthResultDisplay(row.authorization_result)" />
          </template>
        </ElTableColumn>
        <ElTableColumn
          label="任务结果"
          width="110"
        >
          <template #default="{ row }">
            <StatusTag
              v-if="row.job_result"
              :display="jobStatusDisplay(row.job_result)"
            />
            <span v-else>—</span>
          </template>
        </ElTableColumn>
        <ElTableColumn
          label="操作"
          width="130"
          fixed="right"
        >
          <template #default="{ row }">
            <ElButton
              link
              type="primary"
              size="small"
              @click="detailEvent = row as AuditEvent"
            >
              详情
            </ElButton>
            <ElButton
              v-if="row.job_id"
              link
              type="primary"
              size="small"
              @click="router.push({ name: 'job-detail', params: { id: row.job_id } })"
            >
              任务
            </ElButton>
          </template>
        </ElTableColumn>
      </ElTable>

      <div class="pager">
        <ElButton
          size="small"
          :disabled="!hasPrev"
          @click="audit.prevPage()"
        >
          上一页
        </ElButton>
        <ElButton
          size="small"
          :disabled="!hasMore"
          @click="audit.nextPage()"
        >
          下一页
        </ElButton>
      </div>

      <ElDialog
        append-to-body
        :model-value="detailEvent !== null"
        title="审计事件详情"
        width="720px"
        @update:model-value="detailEvent = null"
      >
        <template v-if="detailEvent">
          <p class="detail-line">
            动作：{{ auditActionLabel(detailEvent.action) }}
            <span class="detail-raw">{{ detailEvent.action }}</span>
          </p>
          <p class="detail-line">
            时间：{{ formatTime(detailEvent.created_at) }}
          </p>
          <p class="detail-line">
            操作者：{{ detailEvent.actor_id ?? '系统（节点侧事件）' }}
          </p>
          <p class="detail-line">
            节点：{{ nodeName(detailEvent.node_id) }}
            <span
              v-if="detailEvent.node_id"
              class="detail-raw"
            >{{ detailEvent.node_id }}</span>
          </p>
          <p class="detail-line">
            目标：{{ detailEvent.target_kind ? resourceKindLabel(detailEvent.target_kind) : '—' }} {{ detailEvent.target_id ?? '' }}
          </p>
          <p class="detail-line">
            授权结果：{{ auditAuthResultDisplay(detailEvent.authorization_result).label }}
          </p>
          <p
            v-if="detailEvent.job_id"
            class="detail-line"
          >
            任务：{{ detailEvent.job_id }}（结果：{{ jobStatusDisplay(detailEvent.job_result).label }}）
          </p>
          <h4 class="detail-title">
            详情摘要
          </h4>
          <JsonViewer :value="detailEvent.details" />
        </template>
        <template #footer>
          <ElButton @click="detailEvent = null">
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
.filters {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  margin-bottom: 12px;
  align-items: center;
}
.filter-node {
  width: 180px;
}
.filter-input {
  width: 180px;
}
.filter-kind {
  width: 130px;
}
.filter-date {
  width: 200px;
}
.pager {
  margin-top: 12px;
  display: flex;
  gap: 8px;
}
.detail-line {
  margin: 4px 0;
  font-size: 13px;
}
.detail-raw {
  margin-left: 6px;
  color: var(--fx-text-3);
  font-size: var(--fx-text-xs);
  font-family: var(--fx-font-mono);
}
.detail-title {
  margin: 12px 0 6px;
  font-size: 13px;
}
</style>
