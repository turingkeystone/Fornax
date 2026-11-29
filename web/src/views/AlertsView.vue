<script setup lang="ts">
// 压力告警（F18，设计 §10.1）：列表/确认/处置（附备注）+ 阈值配置（管理员，全局/节点级）。
// 达到压力条件生成告警，由管理员处置；条件恢复自动解除。仅 platform_admin。
import { computed, onMounted, ref } from 'vue'
import {
  ElButton,
  ElCard,
  ElDialog,
  ElForm,
  ElFormItem,
  ElInput,
  ElInputNumber,
  ElMessage,
  ElOption,
  ElPopconfirm,
  ElSelect,
  ElSwitch,
  ElTable,
  ElTableColumn,
} from 'element-plus'
import { storeToRefs } from 'pinia'
import { useAlertsStore } from '@/stores/alerts'
import { useNodesStore } from '@/stores/nodes'
import { ApiError } from '@/api/errors'
import { asApiError } from '@/stores/async'
import type { Alert, AlertComparator, AlertStatus } from '@/api/types'
import { alertStatusDisplay, metricTypeLabel } from '@/utils/status'
import { formatTime, shortId } from '@/utils/format'
import StatusTag from '@/components/StatusTag.vue'
import ErrorAlert from '@/components/ErrorAlert.vue'
import PageHeader from '@/components/PageHeader.vue'
import StatStrip from '@/components/StatStrip.vue'
import EmptyState from '@/components/EmptyState.vue'

const alerts = useAlertsStore()
const nodes = useNodesStore()
const { list, thresholds, filterStatus, filterNodeId, filterMetricType, hasMore, hasPrev } = storeToRefs(alerts)

const actionError = ref<ApiError | null>(null)
const resolveTarget = ref<Alert | null>(null)
const resolveNote = ref('')
const resolveBusy = ref(false)

const configOpen = ref(false)
const configBusy = ref(false)
const cfgNodeId = ref('')
const cfgMetricType = ref('cpu_pressure')
const cfgMetricField = ref('some_avg10')
const cfgComparator = ref<AlertComparator>('gte')
const cfgValue = ref<number>(80)
const cfgEnabled = ref(true)

const METRIC_TYPES = ['cpu_pressure', 'memory_pressure', 'io_pressure', 'memory', 'oom', 'storage_pool', 'gpu']
const FIELD_OPTIONS: Record<string, string[]> = {
  cpu_pressure: ['some_avg10', 'some_avg60', 'some_avg300', 'full_avg10', 'full_avg60', 'full_avg300'],
  memory_pressure: ['some_avg10', 'some_avg60', 'some_avg300', 'full_avg10', 'full_avg60', 'full_avg300'],
  io_pressure: ['some_avg10', 'some_avg60', 'some_avg300', 'full_avg10', 'full_avg60', 'full_avg300'],
  memory: ['used_percent', 'used_bytes', 'available_bytes'],
  oom: ['kill_count'],
  storage_pool: ['used_percent', 'used_bytes'],
  gpu: ['memory_used_percent', 'memory_used_bytes'],
}
const COMPARATORS: { value: AlertComparator; label: string }[] = [
  { value: 'gt', label: '> 大于' },
  { value: 'gte', label: '≥ 大于等于' },
  { value: 'lt', label: '< 小于' },
  { value: 'lte', label: '≤ 小于等于' },
]
const fieldOptions = computed(() => FIELD_OPTIONS[cfgMetricType.value] ?? [])

// 指标字段 → 中文（原始字段名仅在配置下拉里作次要文本保留）。
const FIELD_LABELS: Record<string, string> = {
  some_avg10: '部分受阻 10 秒均值',
  some_avg60: '部分受阻 60 秒均值',
  some_avg300: '部分受阻 300 秒均值',
  full_avg10: '完全受阻 10 秒均值',
  full_avg60: '完全受阻 60 秒均值',
  full_avg300: '完全受阻 300 秒均值',
  used_percent: '使用率',
  used_bytes: '已用容量',
  available_bytes: '可用容量',
  kill_count: '累计终止次数',
  memory_used_percent: '显存使用率',
  memory_used_bytes: '显存占用',
}

function fieldLabel(field: string): string {
  return FIELD_LABELS[field] ?? field
}

function comparatorLabel(value: string): string {
  return COMPARATORS.find((c) => c.value === value)?.label ?? value
}

// 统计条：仅统计当前页已加载数据，无数据时不渲染。
const stats = computed(() => {
  const rows = list.value.data
  if (!rows || rows.length === 0) return []
  const count = (s: AlertStatus) => rows.filter((a) => a.status === s).length
  return [
    { label: '触发中', value: count('firing'), tone: 'danger' as const },
    { label: '已确认', value: count('acknowledged'), tone: 'warning' as const },
    { label: '已恢复', value: count('resolved'), tone: 'success' as const },
  ]
})

const STATUS_OPTIONS: { value: AlertStatus; label: string }[] = [
  { value: 'firing', label: '触发中' },
  { value: 'acknowledged', label: '已确认' },
  { value: 'resolved', label: '已恢复' },
]

onMounted(() => {
  void nodes.fetchList()
  void alerts.fetchList()
  void alerts.fetchThresholds()
})

function onMetricTypeChange() {
  const opts = FIELD_OPTIONS[cfgMetricType.value] ?? []
  cfgMetricField.value = opts[0] ?? ''
}

function nodeName(id: string): string {
  return nodes.list.data?.find((n) => n.id === id)?.name ?? shortId(id, 12)
}

async function ack(row: Alert) {
  actionError.value = null
  try {
    await alerts.ack(row.id)
    ElMessage.success('告警已确认')
  } catch (err) {
    actionError.value = asApiError(err)
  }
}

async function doResolve() {
  if (!resolveTarget.value) return
  resolveBusy.value = true
  actionError.value = null
  try {
    await alerts.resolve(resolveTarget.value.id, resolveNote.value)
    resolveTarget.value = null
    resolveNote.value = ''
    ElMessage.success('告警已处理')
  } catch (err) {
    actionError.value = asApiError(err)
  } finally {
    resolveBusy.value = false
  }
}

async function saveThreshold() {
  configBusy.value = true
  actionError.value = null
  try {
    await alerts.configureThreshold({
      node_id: cfgNodeId.value || undefined,
      metric_type: cfgMetricType.value,
      metric_field: cfgMetricField.value,
      comparator: cfgComparator.value,
      threshold_value: cfgValue.value,
      enabled: cfgEnabled.value,
    })
    configOpen.value = false
    ElMessage.success('阈值已配置')
  } catch (err) {
    actionError.value = asApiError(err)
  } finally {
    configBusy.value = false
  }
}

async function removeThreshold(id: string) {
  actionError.value = null
  try {
    await alerts.deleteThreshold(id)
    ElMessage.success('阈值已删除')
  } catch (err) {
    actionError.value = asApiError(err)
  }
}
</script>

<template>
  <div>
    <ErrorAlert :error="actionError" />

    <PageHeader
      title="压力告警"
      description="节点资源压力超过阈值时产生告警，在这里确认并处理。"
    >
      <ElSelect
        v-model="filterNodeId"
        placeholder="节点"
        filterable
        clearable
        size="small"
        class="filter-node"
        @change="alerts.fetchList()"
      >
        <ElOption
          v-for="n in nodes.list.data ?? []"
          :key="n.id"
          :label="n.name"
          :value="n.id"
        />
      </ElSelect>
      <ElSelect
        v-model="filterStatus"
        placeholder="状态"
        clearable
        size="small"
        class="filter-status"
        @change="alerts.fetchList()"
      >
        <ElOption
          v-for="opt in STATUS_OPTIONS"
          :key="opt.value"
          :label="opt.label"
          :value="opt.value"
        />
      </ElSelect>
      <ElSelect
        v-model="filterMetricType"
        placeholder="指标"
        clearable
        size="small"
        class="filter-status"
        @change="alerts.fetchList()"
      >
        <ElOption
          v-for="m in METRIC_TYPES"
          :key="m"
          :label="metricTypeLabel(m)"
          :value="m"
        />
      </ElSelect>
      <ElButton
        size="small"
        @click="alerts.fetchList()"
      >
        刷新
      </ElButton>
    </PageHeader>

    <StatStrip
      :items="stats"
      note="统计范围：当前页"
    />

    <ElCard class="section">
      <ErrorAlert :error="list.error" />
      <ElTable
        v-loading="list.loading"
        :data="list.data ?? []"
      >
        <template #empty>
          <EmptyState description="暂无告警" />
        </template>
        <ElTableColumn
          label="触发时间"
          width="170"
        >
          <template #default="{ row }">
            {{ formatTime(row.fired_at) }}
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
          label="指标"
          width="160"
        >
          <template #default="{ row }">
            {{ metricTypeLabel(row.metric_type) }} · {{ fieldLabel(row.metric_field) }}
          </template>
        </ElTableColumn>
        <ElTableColumn
          label="当前 / 阈值"
          width="150"
        >
          <template #default="{ row }">
            {{ row.value.toFixed(2) }} / {{ row.threshold_value.toFixed(2) }}
          </template>
        </ElTableColumn>
        <ElTableColumn
          label="状态"
          width="100"
        >
          <template #default="{ row }">
            <StatusTag :display="alertStatusDisplay(row.status)" />
          </template>
        </ElTableColumn>
        <ElTableColumn
          label="说明"
          min-width="200"
          show-overflow-tooltip
        >
          <template #default="{ row }">
            {{ row.message }}
          </template>
        </ElTableColumn>
        <ElTableColumn
          label="操作"
          width="160"
          fixed="right"
        >
          <template #default="{ row }">
            <ElButton
              v-if="row.status === 'firing'"
              link
              type="primary"
              size="small"
              @click="ack(row as Alert)"
            >
              确认
            </ElButton>
            <ElButton
              v-if="row.status !== 'resolved'"
              link
              type="warning"
              size="small"
              @click="resolveTarget = row as Alert"
            >
              处理
            </ElButton>
            <span v-if="row.status === 'resolved'">{{ row.resolution_note ?? '已恢复' }}</span>
          </template>
        </ElTableColumn>
      </ElTable>

      <div class="pager">
        <ElButton
          size="small"
          :disabled="!hasPrev"
          @click="alerts.prevPage()"
        >
          上一页
        </ElButton>
        <ElButton
          size="small"
          :disabled="!hasMore"
          @click="alerts.nextPage()"
        >
          下一页
        </ElButton>
      </div>
    </ElCard>

    <ElCard class="section">
      <template #header>
        <div class="card-header">
          <span>告警阈值（节点级覆盖同字段的全局阈值）</span>
          <ElButton
            size="small"
            type="primary"
            @click="configOpen = true"
          >
            配置阈值
          </ElButton>
        </div>
      </template>

      <ErrorAlert :error="thresholds.error" />
      <ElTable
        v-loading="thresholds.loading"
        :data="thresholds.data ?? []"
        empty-text="暂无阈值配置，未配置时不会产生告警"
      >
        <ElTableColumn
          label="作用域"
          width="140"
        >
          <template #default="{ row }">
            {{ row.node_id ? nodeName(row.node_id) : '全局' }}
          </template>
        </ElTableColumn>
        <ElTableColumn
          label="指标"
          width="130"
        >
          <template #default="{ row }">
            {{ metricTypeLabel(row.metric_type) }}
          </template>
        </ElTableColumn>
        <ElTableColumn
          label="字段"
          width="180"
        >
          <template #default="{ row }">
            {{ fieldLabel(row.metric_field) }}
          </template>
        </ElTableColumn>
        <ElTableColumn
          label="条件"
          width="160"
        >
          <template #default="{ row }">
            {{ comparatorLabel(row.comparator) }} {{ row.threshold_value }}
          </template>
        </ElTableColumn>
        <ElTableColumn
          label="启用"
          width="90"
        >
          <template #default="{ row }">
            <StatusTag :display="row.enabled ? { label: '启用', type: 'success' } : { label: '停用', type: 'info' }" />
          </template>
        </ElTableColumn>
        <ElTableColumn
          label="操作"
          width="90"
        >
          <template #default="{ row }">
            <ElPopconfirm
              title="删除该阈值配置？"
              @confirm="removeThreshold(row.id)"
            >
              <template #reference>
                <ElButton
                  link
                  type="danger"
                  size="small"
                >
                  删除
                </ElButton>
              </template>
            </ElPopconfirm>
          </template>
        </ElTableColumn>
      </ElTable>
    </ElCard>

    <!-- 处置备注 -->
    <ElDialog
      append-to-body
      :model-value="resolveTarget !== null"
      title="处理告警"
      width="460px"
      @update:model-value="resolveTarget = null"
    >
      <ElForm label-width="90px">
        <ElFormItem label="告警">
          <span>{{ resolveTarget?.message }}</span>
        </ElFormItem>
        <ElFormItem label="处理备注">
          <ElInput
            v-model="resolveNote"
            type="textarea"
            :rows="3"
            placeholder="如：已扩容 / 已迁移负载 / 误报忽略"
            maxlength="1024"
          />
        </ElFormItem>
      </ElForm>
      <template #footer>
        <ElButton @click="resolveTarget = null">
          取消
        </ElButton>
        <ElButton
          type="primary"
          :loading="resolveBusy"
          @click="doResolve"
        >
          确认处理
        </ElButton>
      </template>
    </ElDialog>

    <!-- 阈值配置 -->
    <ElDialog
      append-to-body
      v-model="configOpen"
      title="配置告警阈值"
      width="520px"
    >
      <ElForm label-width="100px">
        <ElFormItem label="节点（可选）">
          <ElSelect
            v-model="cfgNodeId"
            placeholder="留空为全局阈值"
            filterable
            clearable
            class="full-width"
          >
            <ElOption
              v-for="n in nodes.list.data ?? []"
              :key="n.id"
              :label="n.name"
              :value="n.id"
            />
          </ElSelect>
        </ElFormItem>
        <ElFormItem label="指标类型">
          <ElSelect
            v-model="cfgMetricType"
            class="full-width"
            @change="onMetricTypeChange"
          >
            <ElOption
              v-for="m in METRIC_TYPES"
              :key="m"
              :label="metricTypeLabel(m)"
              :value="m"
            />
          </ElSelect>
        </ElFormItem>
        <ElFormItem label="字段">
          <ElSelect
            v-model="cfgMetricField"
            class="full-width"
          >
            <ElOption
              v-for="f in fieldOptions"
              :key="f"
              :label="`${fieldLabel(f)}（${f}）`"
              :value="f"
            />
          </ElSelect>
        </ElFormItem>
        <ElFormItem label="比较器">
          <ElSelect
            v-model="cfgComparator"
            class="full-width"
          >
            <ElOption
              v-for="c in COMPARATORS"
              :key="c.value"
              :label="c.label"
              :value="c.value"
            />
          </ElSelect>
        </ElFormItem>
        <ElFormItem label="阈值">
          <ElInputNumber
            v-model="cfgValue"
            :min="0"
            class="full-width"
          />
        </ElFormItem>
        <ElFormItem label="启用">
          <ElSwitch v-model="cfgEnabled" />
        </ElFormItem>
      </ElForm>
      <template #footer>
        <ElButton @click="configOpen = false">
          取消
        </ElButton>
        <ElButton
          type="primary"
          :loading="configBusy"
          @click="saveThreshold"
        >
          保存
        </ElButton>
      </template>
    </ElDialog>
  </div>
</template>

<style scoped>
.section {
  margin-bottom: 16px;
}
.card-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
}
.filter-node {
  width: 160px;
}
.filter-status {
  width: 130px;
}
.pager {
  margin-top: 12px;
  display: flex;
  gap: 8px;
}
.full-width {
  width: 100%;
}
</style>
