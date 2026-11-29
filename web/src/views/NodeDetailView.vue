<script setup lang="ts">
// 节点详情（admin）：状态/健康/同步/观测；池、GPU、证书、SSH、漂移；
// JWT 轮换（一次性展示）、启用/禁用、恢复批准、默认根盘池、独占、入口登记。
import { computed, onMounted, ref, watch } from 'vue'
import { useRoute } from 'vue-router'
import {
  ElButton,
  ElCard,
  ElDescriptions,
  ElDescriptionsItem,
  ElDialog,
  ElForm,
  ElFormItem,
  ElInput,
  ElInputNumber,
  ElMessage,
  ElMessageBox,
  ElPopconfirm,
  ElTabPane,
  ElTable,
  ElTableColumn,
  ElTabs,
  ElAlert,
} from 'element-plus'
import { useNodesStore } from '@/stores/nodes'
import { useCatalogStore } from '@/stores/catalog'
import { useGPUsStore } from '@/stores/gpus'
import { ApiError } from '@/api/errors'
import { asApiError } from '@/stores/async'
import { formatBytes, formatTime } from '@/utils/format'
import {
  appHealthDisplay,
  certStatusDisplay,
  componentHealthDisplay,
  connectionDisplay,
  driftStatusDisplay,
  exclusiveDisplay,
  metricTypeLabel,
  nodeMgmtDisplay,
  reconcileDisplay,
  resourceKindLabel,
  syncDisplay,
} from '@/utils/status'
import StatusTag from '@/components/StatusTag.vue'
import ErrorAlert from '@/components/ErrorAlert.vue'
import JsonViewer from '@/components/JsonViewer.vue'
import UsageMeter from '@/components/UsageMeter.vue'
import PageHeader from '@/components/PageHeader.vue'

const route = useRoute()
const nodeId = computed(() => String(route.params.id))
const nodes = useNodesStore()
const catalog = useCatalogStore()
const gpus = useGPUsStore()

const actionError = ref<ApiError | null>(null)
const rotatedKey = ref<{ jwt_key_b64: string; key_version: number } | null>(null)
const revokeTarget = ref<{ serial: string } | null>(null)
const revokeReason = ref('')
const revokeBusy = ref(false)
const endpointHost = ref('')
const endpointPort = ref<number>(22)
const endpointBusy = ref(false)
const driftFilter = ref<'open' | 'resolved' | 'all'>('open')

interface HealthSummary {
  appHealthy?: boolean
  components?: { name?: string; healthy?: boolean }[]
}

const detail = computed(() => nodes.detail[nodeId.value])
const status = computed(() => nodes.status[nodeId.value])
const health = computed<HealthSummary>(() => (status.value?.data?.health_summary as HealthSummary) ?? {})
const capabilities = computed(() => (status.value?.data?.capabilities as Record<string, unknown>) ?? {})
const pools = computed(() => catalog.pools[nodeId.value])
const nodeGPUs = computed(() => gpus.byNode[nodeId.value])
const certs = computed(() => nodes.certs[nodeId.value])
const sshStatus = computed(() => nodes.sshStatus[nodeId.value])
const drifts = computed(() => nodes.drifts[nodeId.value])
const metrics = computed(() => nodes.metrics[nodeId.value])

// 指标采样按类型索引（payload 为 F08 protojson：uint64 字符串、double 数字）。
const sampleByType = computed<Record<string, Record<string, unknown>>>(() => {
  const out: Record<string, Record<string, unknown>> = {}
  for (const s of metrics.value?.data?.samples ?? []) {
    out[s.metric_type] = s.payload
  }
  return out
})

function psiAvg(metricType: string, level: 'some' | 'full', window: 'avg10' | 'avg60' | 'avg300'): number | null {
  const sub = sampleByType.value[metricType]?.[level] as Record<string, unknown> | undefined
  const v = sub?.[window]
  return typeof v === 'number' ? v : null
}

function memBytes(field: 'totalBytes' | 'usedBytes' | 'availableBytes'): number | null {
  const v = sampleByType.value.memory?.[field]
  if (typeof v === 'number') return v
  if (typeof v === 'string') return Number(v)
  return null
}

function oomKills(): number | null {
  const v = sampleByType.value.oom?.killCount
  if (typeof v === 'number') return v
  if (typeof v === 'string') return Number(v)
  return null
}

function refreshAll() {
  void nodes.fetchDetail(nodeId.value)
  void nodes.fetchStatus(nodeId.value)
  void catalog.fetchPools(nodeId.value)
  void gpus.fetchNodeGPUs(nodeId.value)
  void nodes.fetchCerts(nodeId.value)
  void nodes.fetchSSHStatus(nodeId.value)
  void nodes.fetchDrifts(nodeId.value, driftFilter.value)
  void nodes.fetchMetrics(nodeId.value)
}

onMounted(refreshAll)
watch(nodeId, refreshAll)
watch(driftFilter, (f) => void nodes.fetchDrifts(nodeId.value, f))

async function run(fn: () => Promise<unknown>, okMsg?: string) {
  actionError.value = null
  try {
    await fn()
    if (okMsg) ElMessage.success(okMsg)
  } catch (err) {
    actionError.value = asApiError(err)
  }
}

async function toggleState() {
  const current = detail.value?.data
  if (!current) return
  const target = current.state === 'enabled' ? 'disabled' : 'enabled'
  await run(() => nodes.setState(nodeId.value, target), target === 'disabled' ? '节点已禁用' : '节点已启用')
}

async function rotateKey() {
  try {
    await ElMessageBox.confirm(
      '轮换后旧 JWT Key 立即失效，节点须使用新 Key 恢复接入。新 Key 明文仅此次展示。确认轮换？',
      'JWT Key 轮换',
      { type: 'warning', confirmButtonText: '轮换', cancelButtonText: '取消' },
    )
  } catch {
    return
  }
  actionError.value = null
  try {
    rotatedKey.value = await nodes.rotateKey(nodeId.value)
  } catch (err) {
    actionError.value = asApiError(err)
  }
}

async function approveRecovery() {
  try {
    await ElMessageBox.confirm('批准该节点的凭据恢复请求？恢复将撤销旧证书并签发新证书。', '恢复批准', {
      type: 'warning',
      confirmButtonText: '批准',
      cancelButtonText: '取消',
    })
  } catch {
    return
  }
  await run(() => nodes.approveRecovery(nodeId.value), '已批准恢复')
}

async function doRevokeCert() {
  if (!revokeTarget.value) return
  revokeBusy.value = true
  actionError.value = null
  try {
    await nodes.revokeCert(nodeId.value, revokeTarget.value.serial, revokeReason.value)
    revokeTarget.value = null
    revokeReason.value = ''
    ElMessage.success('证书已撤销，相应管理连接将关闭')
  } catch (err) {
    actionError.value = asApiError(err)
  } finally {
    revokeBusy.value = false
  }
}

async function saveEndpoint() {
  endpointBusy.value = true
  actionError.value = null
  try {
    await nodes.setSSHEndpoint(nodeId.value, endpointHost.value.trim(), endpointPort.value)
    ElMessage.success('Warpgate SSH 入口已登记')
  } catch (err) {
    actionError.value = asApiError(err)
  } finally {
    endpointBusy.value = false
  }
}

async function resolveDrift(driftId: string, resolution: 'adopt_actual' | 'restore_desired') {
  const text =
    resolution === 'adopt_actual'
      ? '平台记录将更新为节点当前的配置，节点无需在线。确认执行？'
      : '将向节点下发恢复任务，把节点配置改回平台记录。节点离线或同步中时无法执行。确认执行？'
  try {
    await ElMessageBox.confirm(text, '处理配置差异', { type: 'warning', confirmButtonText: '确认执行', cancelButtonText: '取消' })
  } catch {
    return
  }
  await run(async () => {
    const res = await nodes.resolveDrift(nodeId.value, driftId, resolution)
    if (res.job_id) ElMessage.success(`恢复任务已提交：${res.job_id}`)
  }, '漂移已处理')
}

async function copyText(text: string) {
  try {
    await navigator.clipboard.writeText(text)
    ElMessage.success('已复制')
  } catch {
    ElMessage.warning('复制失败，请手动选择复制')
  }
}
</script>

<template>
  <div>
    <PageHeader
      :title="status?.data?.name ?? '节点详情'"
      description="查看节点的连接与健康状态，管理存储池、GPU、证书、SSH 入口与配置差异。"
    >
      <ElButton
        size="small"
        @click="refreshAll"
      >
        刷新
      </ElButton>
      <ElPopconfirm
        :title="detail?.data?.state === 'enabled' ? '禁用节点？现存管理连接将关闭。' : '启用节点？'"
        @confirm="toggleState"
      >
        <template #reference>
          <ElButton
            size="small"
            :type="detail?.data?.state === 'enabled' ? 'danger' : 'success'"
          >
            {{ detail?.data?.state === 'enabled' ? '禁用节点' : '启用节点' }}
          </ElButton>
        </template>
      </ElPopconfirm>
      <ElButton
        size="small"
        type="warning"
        @click="rotateKey"
      >
        JWT 轮换
      </ElButton>
      <ElButton
        size="small"
        @click="approveRecovery"
      >
        恢复批准
      </ElButton>
    </PageHeader>

    <ErrorAlert :error="actionError" />

    <ElCard class="section">
      <ErrorAlert :error="detail?.error ?? status?.error ?? null" />
      <ElDescriptions
        v-if="status?.data"
        :column="3"
        border
        size="small"
      >
        <ElDescriptionsItem label="名称">
          {{ status.data.name }}
        </ElDescriptionsItem>
        <ElDescriptionsItem label="管理状态">
          <StatusTag :display="nodeMgmtDisplay(status.data.mgmt_state)" />
        </ElDescriptionsItem>
        <ElDescriptionsItem label="登记状态">
          {{ status.data.state === 'enabled' ? '启用' : '禁用' }}
        </ElDescriptionsItem>
        <ElDescriptionsItem label="连接">
          <StatusTag :display="connectionDisplay(status.data.connection_status)" />
        </ElDescriptionsItem>
        <ElDescriptionsItem label="同步">
          <StatusTag :display="syncDisplay(status.data.sync_status)" />
        </ElDescriptionsItem>
        <ElDescriptionsItem label="数据核对">
          <StatusTag :display="reconcileDisplay(status.data.reconcile_status)" />
        </ElDescriptionsItem>
        <ElDescriptionsItem label="连接代次">
          {{ status.data.connection_generation }}
        </ElDescriptionsItem>
        <ElDescriptionsItem label="最近心跳">
          {{ formatTime(status.data.last_seen_at) }}
        </ElDescriptionsItem>
        <ElDescriptionsItem label="最近观测">
          {{ formatTime(status.data.last_observed_at) }}
        </ElDescriptionsItem>
        <ElDescriptionsItem label="架构">
          {{ String(capabilities.architecture ?? '未知') }}
        </ElDescriptionsItem>
        <ElDescriptionsItem label="应用健康">
          <StatusTag :display="appHealthDisplay(health.appHealthy)" />
        </ElDescriptionsItem>
        <ElDescriptionsItem label="更新时间">
          {{ formatTime(status.data.updated_at) }}
        </ElDescriptionsItem>
      </ElDescriptions>

      <div
        v-if="health.components?.length"
        class="components"
      >
        <span class="components-label">依赖组件：</span>
        <StatusTag
          v-for="c in health.components"
          :key="c.name"
          :display="componentHealthDisplay(c.name ?? '', c.healthy)"
          class="component-tag"
        />
      </div>
    </ElCard>

    <ElCard class="section">
      <ElTabs>
        <ElTabPane label="存储池">
          <ErrorAlert :error="pools?.error ?? null" />
          <ElTable
            v-loading="pools?.loading"
            :data="pools?.data ?? []"
            empty-text="暂无已登记池（经对账报告自动发现）"
          >
            <ElTableColumn
              prop="name"
              label="池名"
              min-width="120"
            />
            <ElTableColumn
              prop="driver"
              label="驱动"
              width="90"
            />
            <ElTableColumn
              label="总容量"
              width="110"
            >
              <template #default="{ row }">
                {{ formatBytes(row.total_bytes) }}
              </template>
            </ElTableColumn>
            <ElTableColumn
              label="已用"
              width="110"
            >
              <template #default="{ row }">
                {{ formatBytes(row.used_bytes) }}
              </template>
            </ElTableColumn>
            <ElTableColumn
              label="可用"
              width="110"
            >
              <template #default="{ row }">
                {{ formatBytes(row.available_bytes) }}
              </template>
            </ElTableColumn>
            <ElTableColumn
              label="默认根盘"
              width="100"
            >
              <template #default="{ row }">
                <StatusTag
                  v-if="row.is_default_root"
                  :display="{ label: '默认', type: 'success' }"
                />
                <ElButton
                  v-else
                  link
                  type="primary"
                  size="small"
                  @click="run(() => catalog.setDefaultRoot(nodeId, row.id), '默认根盘池已更新')"
                >
                  设为默认
                </ElButton>
              </template>
            </ElTableColumn>
            <ElTableColumn
              label="观测时间"
              width="170"
            >
              <template #default="{ row }">
                {{ formatTime(row.observed_at) }}
              </template>
            </ElTableColumn>
          </ElTable>
        </ElTabPane>

        <ElTabPane label="GPU">
          <ErrorAlert :error="nodeGPUs?.error ?? null" />
          <ElTable
            v-loading="nodeGPUs?.loading"
            :data="nodeGPUs?.data ?? []"
            empty-text="暂无已登记 GPU"
          >
            <ElTableColumn
              prop="device_id"
              label="稳定标识"
              min-width="220"
              show-overflow-tooltip
            />
            <ElTableColumn
              label="当前 PCI"
              width="140"
            >
              <template #default="{ row }">
                {{ row.pci_address ?? '—' }}
              </template>
            </ElTableColumn>
            <ElTableColumn
              label="独占"
              width="90"
            >
              <template #default="{ row }">
                <StatusTag :display="exclusiveDisplay(row.exclusive)" />
              </template>
            </ElTableColumn>
            <ElTableColumn
              label="观测时间"
              width="170"
            >
              <template #default="{ row }">
                {{ formatTime(row.observed_at) }}
              </template>
            </ElTableColumn>
            <ElTableColumn
              label="操作"
              width="120"
            >
              <template #default="{ row }">
                <ElPopconfirm
                  :title="row.exclusive ? '取消独占？恢复多实例共享。' : '设为独占？有效分配多于一个时将被拒绝，须先处理分配。'"
                  @confirm="run(() => gpus.setExclusive(row.id, !row.exclusive, nodeId), '独占设置已更新')"
                >
                  <template #reference>
                    <ElButton
                      link
                      type="primary"
                      size="small"
                    >
                      {{ row.exclusive ? '取消独占' : '设为独占' }}
                    </ElButton>
                  </template>
                </ElPopconfirm>
              </template>
            </ElTableColumn>
          </ElTable>
        </ElTabPane>

        <ElTabPane label="证书">
          <ErrorAlert :error="certs?.error ?? null" />
          <ElTable
            v-loading="certs?.loading"
            :data="certs?.data ?? []"
            empty-text="暂无证书记录"
          >
            <ElTableColumn
              prop="serial_number"
              label="序列号"
              min-width="160"
              show-overflow-tooltip
            />
            <ElTableColumn
              prop="kind"
              label="用途"
              width="90"
            />
            <ElTableColumn
              label="状态"
              width="90"
            >
              <template #default="{ row }">
                <StatusTag :display="certStatusDisplay(row.status)" />
              </template>
            </ElTableColumn>
            <ElTableColumn
              label="生效"
              width="170"
            >
              <template #default="{ row }">
                {{ formatTime(row.not_before) }}
              </template>
            </ElTableColumn>
            <ElTableColumn
              label="到期"
              width="170"
            >
              <template #default="{ row }">
                {{ formatTime(row.not_after) }}
              </template>
            </ElTableColumn>
            <ElTableColumn
              label="操作"
              width="90"
            >
              <template #default="{ row }">
                <ElButton
                  v-if="row.status === 'active'"
                  link
                  type="danger"
                  size="small"
                  @click="revokeTarget = { serial: row.serial_number }"
                >
                  撤销
                </ElButton>
                <span v-else>—</span>
              </template>
            </ElTableColumn>
          </ElTable>
        </ElTabPane>

        <ElTabPane label="SSH">
          <ErrorAlert :error="sshStatus?.error ?? null" />
          <ElDescriptions
            v-if="sshStatus?.data"
            :column="3"
            border
            size="small"
            class="ssh-desc"
          >
            <ElDescriptionsItem label="最新版本">
              {{ sshStatus.data.desired_version }}
            </ElDescriptionsItem>
            <ElDescriptionsItem label="已应用版本">
              {{ sshStatus.data.applied_version ?? '未应用' }}
            </ElDescriptionsItem>
            <ElDescriptionsItem label="最后有效版本">
              {{ sshStatus.data.last_valid_version ?? '从未生效' }}
            </ElDescriptionsItem>
          </ElDescriptions>
          <ElAlert
            v-if="sshStatus?.data && sshStatus.data.desired_version !== sshStatus.data.applied_version"
            type="warning"
            :closable="false"
            show-icon
            title="最新授权尚未在节点生效（节点离线或同步中），节点恢复连接后自动应用。"
            class="ssh-alert"
          />
          <ElForm
            label-width="110px"
            class="endpoint-form"
          >
            <ElFormItem label="Warpgate 主机">
              <ElInput
                v-model="endpointHost"
                placeholder="节点 SSH 入口的主机名或地址"
              />
            </ElFormItem>
            <ElFormItem label="SSH 端口">
              <ElInputNumber
                v-model="endpointPort"
                :min="1"
                :max="65535"
              />
            </ElFormItem>
            <ElFormItem>
              <ElButton
                type="primary"
                :loading="endpointBusy"
                :disabled="!endpointHost.trim()"
                @click="saveEndpoint"
              >
                登记入口
              </ElButton>
            </ElFormItem>
          </ElForm>
        </ElTabPane>

        <ElTabPane label="配置漂移">
          <div class="drift-toolbar">
            <ElButton
              v-for="f in (['open', 'resolved', 'all'] as const)"
              :key="f"
              size="small"
              :type="driftFilter === f ? 'primary' : 'default'"
              @click="driftFilter = f"
            >
              {{ f === 'open' ? '待处理' : f === 'resolved' ? '已处理' : '全部' }}
            </ElButton>
          </div>
          <ErrorAlert :error="drifts?.error ?? null" />
          <ElTable
            v-loading="drifts?.loading"
            :data="drifts?.data ?? []"
            empty-text="暂无漂移记录"
          >
            <ElTableColumn
              label="资源"
              min-width="180"
            >
              <template #default="{ row }">
                {{ resourceKindLabel(row.resource_kind) }} {{ row.resource_id.slice(0, 8) }}…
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
              label="操作"
              width="250"
            >
              <template #default="{ row }">
                <template v-if="row.status === 'open'">
                  <ElButton
                    link
                    type="primary"
                    size="small"
                    @click="resolveDrift(row.id, 'adopt_actual')"
                  >
                    以节点当前配置为准
                  </ElButton>
                  <ElButton
                    link
                    type="warning"
                    size="small"
                    @click="resolveDrift(row.id, 'restore_desired')"
                  >
                    恢复为平台记录
                  </ElButton>
                </template>
                <span v-else>—</span>
              </template>
            </ElTableColumn>
          </ElTable>
        </ElTabPane>

        <ElTabPane label="资源监控">
          <ErrorAlert :error="metrics?.error ?? null" />
          <div
            v-loading="metrics?.loading"
            class="metrics-pane"
          >
            <p class="metrics-observed">
              最近观测：{{ formatTime(metrics?.data?.last_observed_at) }}
              <span class="metrics-hint">（数据由节点定期上报）</span>
            </p>

            <h4 class="metrics-title">
              资源压力（受阻时间占比，百分比）
            </h4>
            <ElTable
              :data="[{ kind: 'cpu_pressure' }, { kind: 'memory_pressure' }, { kind: 'io_pressure' }]"
              size="small"
              empty-text="暂无压力采样"
            >
              <ElTableColumn
                label="资源"
                width="120"
              >
                <template #default="{ row }">
                  {{ metricTypeLabel(row.kind) }}
                </template>
              </ElTableColumn>
              <ElTableColumn label="部分受阻 10 秒">
                <template #default="{ row }">
                  {{ psiAvg(row.kind, 'some', 'avg10') ?? '—' }}
                </template>
              </ElTableColumn>
              <ElTableColumn label="部分受阻 60 秒">
                <template #default="{ row }">
                  {{ psiAvg(row.kind, 'some', 'avg60') ?? '—' }}
                </template>
              </ElTableColumn>
              <ElTableColumn label="部分受阻 300 秒">
                <template #default="{ row }">
                  {{ psiAvg(row.kind, 'some', 'avg300') ?? '—' }}
                </template>
              </ElTableColumn>
              <ElTableColumn label="完全受阻 10 秒">
                <template #default="{ row }">
                  {{ psiAvg(row.kind, 'full', 'avg10') ?? '—' }}
                </template>
              </ElTableColumn>
            </ElTable>

            <h4 class="metrics-title">
              内存（总量与实际使用）
            </h4>
            <UsageMeter
              label="内存"
              kind="bytes"
              :limit="memBytes('totalBytes')"
              :actual="memBytes('usedBytes')"
              :observed-at="metrics?.data?.last_observed_at"
            />
            <p class="metrics-line">
              可用：{{ formatBytes(memBytes('availableBytes')) }} · 内存耗尽累计终止进程：{{ oomKills() ?? '—' }}
            </p>

            <h4 class="metrics-title">
              存储池实际使用
            </h4>
            <ElTable
              :data="metrics?.data?.storage_pools ?? []"
              size="small"
              empty-text="暂无已登记池"
            >
              <ElTableColumn
                prop="name"
                label="池名"
                min-width="120"
              />
              <ElTableColumn
                label="已用 / 总容量"
                min-width="180"
              >
                <template #default="{ row }">
                  {{ formatBytes(row.used_bytes) }} / {{ formatBytes(row.total_bytes) }}
                </template>
              </ElTableColumn>
              <ElTableColumn
                label="使用率"
                width="100"
              >
                <template #default="{ row }">
                  {{ row.used_percent !== null ? `${row.used_percent.toFixed(1)}%` : '—' }}
                </template>
              </ElTableColumn>
              <ElTableColumn
                label="观测时间"
                width="170"
              >
                <template #default="{ row }">
                  {{ formatTime(row.observed_at) }}
                </template>
              </ElTableColumn>
            </ElTable>

            <h4 class="metrics-title">
              GPU 显存占用
            </h4>
            <ElTable
              :data="metrics?.data?.gpus ?? []"
              size="small"
              empty-text="暂无已登记 GPU"
            >
              <ElTableColumn
                prop="device_id"
                label="稳定标识"
                min-width="200"
                show-overflow-tooltip
              />
              <ElTableColumn
                label="显存占用 / 总量"
                min-width="180"
              >
                <template #default="{ row }">
                  {{ formatBytes(row.memory_used_bytes) }} / {{ formatBytes(row.memory_total_bytes) }}
                </template>
              </ElTableColumn>
              <ElTableColumn
                label="使用率"
                width="100"
              >
                <template #default="{ row }">
                  {{ row.memory_used_percent !== null ? `${row.memory_used_percent.toFixed(1)}%` : '—' }}
                </template>
              </ElTableColumn>
              <ElTableColumn
                label="观测时间"
                width="170"
              >
                <template #default="{ row }">
                  {{ formatTime(row.observed_at) }}
                </template>
              </ElTableColumn>
            </ElTable>
          </div>
        </ElTabPane>

        <ElTabPane label="能力记录">
          <JsonViewer
            :value="status?.data?.capabilities"
            empty-text="暂无能力记录"
          />
        </ElTabPane>
      </ElTabs>
    </ElCard>

    <!-- JWT 轮换一次性展示 -->
    <ElDialog
      append-to-body
      :model-value="rotatedKey !== null"
      title="新 JWT Key（仅此次展示）"
      width="560px"
      :close-on-click-modal="false"
      @update:model-value="rotatedKey = null"
    >
      <template v-if="rotatedKey">
        <ElAlert
          type="warning"
          :closable="false"
          show-icon
          title="请立即保存；关闭后无法再次查看。"
          class="key-warning"
        />
        <ElForm label-width="90px">
          <ElFormItem label="Key 版本">
            <ElInput
              :model-value="String(rotatedKey.key_version)"
              readonly
            />
          </ElFormItem>
          <ElFormItem label="JWT Key">
            <ElInput
              :model-value="rotatedKey.jwt_key_b64"
              readonly
            />
          </ElFormItem>
        </ElForm>
        <ElButton
          size="small"
          type="warning"
          @click="copyText(rotatedKey.jwt_key_b64)"
        >
          复制 JWT Key
        </ElButton>
      </template>
      <template #footer>
        <ElButton
          type="primary"
          @click="rotatedKey = null"
        >
          我已保存，关闭
        </ElButton>
      </template>
    </ElDialog>

    <!-- 证书撤销 -->
    <ElDialog
      append-to-body
      :model-value="revokeTarget !== null"
      title="撤销证书"
      width="460px"
      @update:model-value="revokeTarget = null"
    >
      <ElAlert
        type="warning"
        :closable="false"
        show-icon
        title="撤销后相应管理连接将关闭；节点可经 JWT 恢复流程重新接入。"
        class="key-warning"
      />
      <ElForm label-width="90px">
        <ElFormItem label="序列号">
          <ElInput
            :model-value="revokeTarget?.serial ?? ''"
            readonly
          />
        </ElFormItem>
        <ElFormItem label="撤销原因">
          <ElInput
            v-model="revokeReason"
            placeholder="如：凭据泄露 / 运维轮换"
            maxlength="128"
          />
        </ElFormItem>
      </ElForm>
      <template #footer>
        <ElButton @click="revokeTarget = null">
          取消
        </ElButton>
        <ElButton
          type="danger"
          :loading="revokeBusy"
          @click="doRevokeCert"
        >
          确认撤销
        </ElButton>
      </template>
    </ElDialog>
  </div>
</template>

<style scoped>
.section {
  margin-bottom: 16px;
}
.components {
  margin-top: 12px;
}
.components-label {
  color: var(--el-text-color-secondary);
}
.component-tag {
  margin-right: 6px;
}
.ssh-desc {
  margin-bottom: 12px;
}
.ssh-alert {
  margin-bottom: 12px;
}
.endpoint-form {
  max-width: 520px;
}
.drift-toolbar {
  margin-bottom: 12px;
  display: flex;
  gap: 8px;
}
.key-warning {
  margin-bottom: 12px;
}
.metrics-pane {
  min-height: 60px;
}
.metrics-observed {
  font-size: 13px;
  margin: 0 0 8px;
}
.metrics-hint {
  color: var(--el-text-color-secondary);
}
.metrics-title {
  margin: 16px 0 6px;
  font-size: 13px;
}
.metrics-line {
  font-size: 13px;
  margin: 4px 0;
}
</style>
