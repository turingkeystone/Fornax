<script setup lang="ts">
// 实例详情：运行状态、上限 vs 实际用量、SSH 就绪与连接信息（分别展示，设计 §2.1/§7.2）；
// 启停/重启/重建（power）、资源调整（resize）、删除（instance_delete）、GPU 附加/移除（resize）。
// 详情端点 GET /api/instances/{id} 已实现（F16-fix，含 GPU 分配/观测摘要/SSH 地址）；
// 实例实际用量经节点侧采样写入 observed_state（F18-fix，初始 10s 一次）。
import { computed, onMounted, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import {
  ElButton,
  ElCard,
  ElDescriptions,
  ElDescriptionsItem,
  ElDialog,
  ElForm,
  ElFormItem,
  ElInputNumber,
  ElMessage,
  ElMessageBox,
  ElOption,
  ElPopconfirm,
  ElSelect,
  ElTable,
  ElTableColumn,
  ElAlert,
} from 'element-plus'
import { api } from '@/api'
import { ApiError, reasonLabel } from '@/api/errors'
import { asApiError } from '@/stores/async'
import { useInstancesStore } from '@/stores/instances'
import { useVolumesStore } from '@/stores/volumes'
import { useSSHStore } from '@/stores/ssh'
import { useGPUsStore } from '@/stores/gpus'
import { usePermission } from '@/composables/usePermission'
import type { InstanceInfo, Job, JobSubmitResult } from '@/api/types'
import { lifecycleDisplay, sshReadyDisplay, jobStatusDisplay, jobKindLabel } from '@/utils/status'
import { bytesToGib, formatBytes, formatTime, gibToBytes, isUuid, shortId } from '@/utils/format'
import { parseObservedState, cpuCoreSeconds } from '@/utils/observed'
import StatusTag from '@/components/StatusTag.vue'
import ErrorAlert from '@/components/ErrorAlert.vue'
import UsageMeter from '@/components/UsageMeter.vue'
import PageHeader from '@/components/PageHeader.vue'

const route = useRoute()
const router = useRouter()
const instanceId = computed(() => String(route.params.id))
const instances = useInstancesStore()
const volumes = useVolumesStore()
const ssh = useSSHStore()
const gpus = useGPUsStore()
const { canInstance } = usePermission()

const actionError = ref<ApiError | null>(null)
const busy = ref(false)
const recentJobs = ref<Job[]>([])
const recentJobsError = ref<ApiError | null>(null)

const detail = computed(() => instances.detail[instanceId.value])
const sshInfo = computed(() => ssh.instanceInfo[instanceId.value])
const instance = computed<InstanceInfo | null>(() => detail.value?.data ?? null)

/** 降级模式：详情接口缺口时以 SSH 端点的 lifecycle_state 表达运行状态。 */
const lifecycle = computed(() => instance.value?.lifecycle_state ?? sshInfo.value?.data?.lifecycle_state ?? '')
const nodeId = computed(() => instance.value?.node_id ?? sshInfo.value?.data?.node_id ?? '')
const projectId = computed(() => instance.value?.project_id ?? '')
const desired = computed(() => instance.value?.desired_config ?? null)
const usageMetrics = computed(() => instances.metrics[instanceId.value])

// 实例观测摘要（F18-fix：observed_state 为节点侧 InstanceObservation protojson）。
const observed = computed(() => parseObservedState(usageMetrics.value?.data?.observed_state))
const memoryActual = computed(() => observed.value?.usage?.memoryUsageBytes ?? null)
const rootDiskActual = computed(() => observed.value?.diskUsageBytes.root ?? null)
const cpuSeconds = computed(() => cpuCoreSeconds(observed.value?.usage?.cpuUsageNs ?? null))
const diskUsageRows = computed(() =>
  Object.entries(observed.value?.diskUsageBytes ?? {}).map(([device, usage]) => ({ device, usage })),
)

const canPower = computed(() => canInstance(instanceId.value, 'power'))
const canResize = computed(() => canInstance(instanceId.value, 'resize'))
const canDelete = computed(() => canInstance(instanceId.value, 'instance_delete'))
const canSSH = computed(() => canInstance(instanceId.value, 'ssh'))

const attachedVolume = computed(() => {
  const list = volumes.list.data
  if (!list) return null
  return list.find((v) => v.attached_instance_id === instanceId.value) ?? null
})

// 能否断言「未关联独立卷」（M5：未知不得断言为无）：仅当卷列表成功加载、
// 过滤与实例归属一致、首页未满（无分页截断）且无在途请求时，未命中才等于无。
const volumeListComplete = computed(() => {
  const e = volumes.list
  if (e.error || e.loading || e.data === null) return false
  if (volumes.offset !== 0 || e.data.length >= volumes.limit) return false
  if (!projectId.value || volumes.filterProjectId !== projectId.value) return false
  if (volumes.filterNodeId && volumes.filterNodeId !== nodeId.value) return false
  return true
})

const nodeGPUs = computed(() => (nodeId.value ? gpus.byNode[nodeId.value] : undefined))

function refresh() {
  void instances.fetchDetail(instanceId.value)
  void instances.fetchMetrics(instanceId.value)
  void ssh.fetchInstanceSSH(instanceId.value)
  void loadRecentJobs()
  if (projectId.value) {
    volumes.filterProjectId = projectId.value
    void volumes.fetchList()
  }
}

async function loadRecentJobs() {
  recentJobsError.value = null
  try {
    const res = await api.listJobs({ target_kind: 'instance', target_id: instanceId.value, limit: 10 })
    recentJobs.value = res.jobs
  } catch (err) {
    recentJobsError.value = asApiError(err)
  }
}

onMounted(refresh)
watch(instanceId, refresh)
watch(projectId, (p) => {
  if (p) {
    volumes.filterProjectId = p
    void volumes.fetchList()
  }
})
watch(nodeId, (n) => {
  if (n && canResize.value) void gpus.fetchNodeGPUs(n)
})

async function submit(fn: () => Promise<JobSubmitResult>, okMsg: string) {
  busy.value = true
  actionError.value = null
  try {
    const res = await fn()
    ElMessage.success(`${okMsg}：任务 ${shortId(res.job.id, 12)}${res.replayed ? '（重复提交，返回此前的任务）' : ''}`)
    refresh()
  } catch (err) {
    actionError.value = asApiError(err)
  } finally {
    busy.value = false
  }
}

async function confirmDanger(message: string, title: string): Promise<boolean> {
  try {
    await ElMessageBox.confirm(message, title, { type: 'warning', confirmButtonText: '确认执行', cancelButtonText: '取消' })
    return true
  } catch {
    return false
  }
}

const doStart = () => submit(() => instances.action(instanceId.value, 'start'), '启动请求已提交')
const doStop = () => submit(() => instances.action(instanceId.value, 'stop'), '停止请求已提交')
const doRestart = () => submit(() => instances.action(instanceId.value, 'restart'), '重启请求已提交')

async function doRebuild() {
  if (!(await confirmDanger('重建将停机后以原镜像重新初始化根盘（系统盘数据丢失），保留独立卷与资源上限。确认重建？', '重建实例'))) return
  await submit(() => instances.action(instanceId.value, 'rebuild'), '重建请求已提交')
}

async function doDelete() {
  if (!(await confirmDanger('删除实例将移除容器与根盘（不可恢复）；独立卷保留并解除关联。确认删除？', '删除实例'))) return
  await submit(() => instances.remove(instanceId.value), '删除请求已提交')
}

// --- 资源调整对话框 ---
const resizeVisible = ref(false)
const resizeCpu = ref<number | null>(null)
const resizeMemoryGib = ref<number | null>(null)
const resizeRootGib = ref<number | null>(null)

function openResize() {
  resizeCpu.value = desired.value?.cpu_limit ?? null
  resizeMemoryGib.value = desired.value?.memory_limit_bytes ? bytesToGib(desired.value.memory_limit_bytes) : null
  resizeRootGib.value = desired.value?.root_disk?.size_bytes ? bytesToGib(desired.value.root_disk.size_bytes) : null
  resizeVisible.value = true
}

async function doResize() {
  const body: { cpu_limit?: number; memory_limit_bytes?: number; root_disk_size_bytes?: number } = {}
  if (resizeCpu.value !== null) body.cpu_limit = resizeCpu.value
  if (resizeMemoryGib.value !== null) body.memory_limit_bytes = gibToBytes(resizeMemoryGib.value)
  if (resizeRootGib.value !== null) body.root_disk_size_bytes = gibToBytes(resizeRootGib.value)
  if (Object.keys(body).length === 0) {
    ElMessage.warning('至少填写一项调整值')
    return
  }
  resizeVisible.value = false
  await submit(() => instances.resize(instanceId.value, body), '资源调整请求已提交')
}

// --- GPU 附加/移除 ---
const attachVisible = ref(false)
const attachGpuId = ref('')

function openAttach() {
  attachGpuId.value = ''
  attachVisible.value = true
  if (nodeId.value) void gpus.fetchNodeGPUs(nodeId.value)
}

async function doAttach() {
  if (!isUuid(attachGpuId.value)) return
  attachVisible.value = false
  await submit(() => instances.attachGPU(instanceId.value, attachGpuId.value), 'GPU 附加请求已提交')
}

async function doDetach(gpuId: string) {
  await submit(() => instances.detachGPU(instanceId.value, gpuId), 'GPU 移除请求已提交')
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
      :title="instance?.name ?? shortId(instanceId, 12)"
      description="管理实例的运行状态、资源上限、SSH 接入与 GPU 分配。"
    >
      <StatusTag :display="lifecycleDisplay(lifecycle)" />
      <ElButton
        size="small"
        @click="refresh"
      >
        刷新
      </ElButton>
      <template v-if="canPower">
        <ElButton
          size="small"
          type="success"
          :disabled="lifecycle !== 'stopped' || busy"
          @click="doStart"
        >
          启动
        </ElButton>
        <ElButton
          size="small"
          type="warning"
          :disabled="lifecycle !== 'running' || busy"
          @click="doStop"
        >
          停止
        </ElButton>
        <ElButton
          size="small"
          :disabled="lifecycle !== 'running' || busy"
          @click="doRestart"
        >
          重启
        </ElButton>
        <ElButton
          size="small"
          type="danger"
          :disabled="lifecycle !== 'stopped' || busy"
          @click="doRebuild"
        >
          重建
        </ElButton>
      </template>
      <ElButton
        v-if="canResize"
        size="small"
        type="primary"
        :disabled="busy"
        @click="openResize"
      >
        资源调整
      </ElButton>
      <ElButton
        v-if="canDelete"
        size="small"
        type="danger"
        :disabled="busy || lifecycle === 'deleted'"
        @click="doDelete"
      >
        删除
      </ElButton>
    </PageHeader>

    <ErrorAlert :error="actionError" />

    <ElCard class="section">
      <ErrorAlert :error="detail?.error ?? null" />

      <ElDescriptions
        :column="3"
        border
        size="small"
      >
        <ElDescriptionsItem label="实例 ID">
          {{ instanceId }}
        </ElDescriptionsItem>
        <ElDescriptionsItem label="节点">
          {{ nodeId || '—' }}
        </ElDescriptionsItem>
        <ElDescriptionsItem label="Project">
          {{ projectId || '—' }}
        </ElDescriptionsItem>
        <ElDescriptionsItem label="配置版本">
          {{ instance?.config_version ?? '—' }}
        </ElDescriptionsItem>
        <ElDescriptionsItem label="容器地址">
          {{ instance?.ssh_address ?? '—' }}
        </ElDescriptionsItem>
        <ElDescriptionsItem label="Linux 账户">
          {{ desired?.account ? `${desired.account.username}（UID ${desired.account.uid} / GID ${desired.account.gid}）` : '—' }}
        </ElDescriptionsItem>
        <ElDescriptionsItem label="创建时间">
          {{ formatTime(instance?.created_at) }}
        </ElDescriptionsItem>
        <ElDescriptionsItem label="更新时间">
          {{ formatTime(instance?.updated_at) }}
        </ElDescriptionsItem>
        <ElDescriptionsItem label="镜像">
          {{ desired?.image ? `${shortId(desired.image.fingerprint, 16)}（${desired.image.architecture}）` : '—' }}
        </ElDescriptionsItem>
      </ElDescriptions>
    </ElCard>

    <ElCard
      v-if="instance"
      class="section"
      header="资源上限与实际用量"
    >
      <UsageMeter
        label="CPU（核时间配额）"
        :limit="desired?.cpu_limit"
        :actual="null"
        kind="count"
        missing-text="累计核时间见下方观测摘要"
      />
      <UsageMeter
        label="内存"
        :limit="desired?.memory_limit_bytes"
        :actual="memoryActual"
        kind="bytes"
      />
      <UsageMeter
        label="根盘"
        :limit="desired?.root_disk?.size_bytes"
        :actual="rootDiskActual"
        kind="bytes"
      />
      <ElAlert
        type="info"
        :closable="false"
        show-icon
        title="实际用量来自节点定期采样：CPU 显示累计核时间，内存、根盘与数据卷显示实际使用；停机时 CPU 与内存无法采样。各实例上限之和可以超过节点物理容量。下方为关联 GPU 显存与根盘池的实际使用。"
      />
      <template v-if="observed">
        <h4 class="usage-subtitle">
          实例观测（最近观测 {{ formatTime(usageMetrics?.data?.observed_at) }}）
        </h4>
        <p class="usage-line">
          实际状态：{{ observed.status ?? '—' }}
          <template v-if="cpuSeconds !== null">
            · CPU 累计核时间：{{ cpuSeconds.toFixed(1) }} 核秒
          </template>
          <template v-else>
            · CPU/内存：停机或暂无观测
          </template>
        </p>
        <ElTable
          v-if="diskUsageRows.length"
          :data="diskUsageRows"
          size="small"
        >
          <ElTableColumn
            prop="device"
            label="磁盘设备"
            min-width="140"
          >
            <template #default="{ row }">
              {{ row.device === 'root' ? 'root（根盘）' : row.device }}
            </template>
          </ElTableColumn>
          <ElTableColumn
            label="实际使用"
            min-width="120"
          >
            <template #default="{ row }">
              {{ formatBytes(row.usage) }}
            </template>
          </ElTableColumn>
        </ElTable>
      </template>
      <ErrorAlert :error="usageMetrics?.error ?? null" />
      <template v-if="usageMetrics?.data">
        <h4 class="usage-subtitle">
          关联 GPU 显存占用（最近观测 {{ formatTime(usageMetrics.data.observed_at) }}）
        </h4>
        <ElTable
          :data="usageMetrics.data.gpus"
          size="small"
          empty-text="无关联 GPU 或暂无显存采样"
        >
          <ElTableColumn
            prop="device_id"
            label="稳定标识"
            min-width="180"
            show-overflow-tooltip
          />
          <ElTableColumn
            label="显存占用 / 总量"
            min-width="160"
          >
            <template #default="{ row }">
              {{ formatBytes(row.memory_used_bytes) }} / {{ formatBytes(row.memory_total_bytes) }}
            </template>
          </ElTableColumn>
          <ElTableColumn
            label="使用率"
            width="90"
          >
            <template #default="{ row }">
              {{ row.memory_used_percent !== null ? `${row.memory_used_percent.toFixed(1)}%` : '—' }}
            </template>
          </ElTableColumn>
        </ElTable>
        <h4 class="usage-subtitle">
          根盘池实际使用
        </h4>
        <p
          v-if="usageMetrics.data.root_disk_pool"
          class="usage-line"
        >
          {{ usageMetrics.data.root_disk_pool.name }}：{{ formatBytes(usageMetrics.data.root_disk_pool.used_bytes) }} /
          {{ formatBytes(usageMetrics.data.root_disk_pool.total_bytes) }}
          <template v-if="usageMetrics.data.root_disk_pool.used_percent !== null">
            （{{ usageMetrics.data.root_disk_pool.used_percent.toFixed(1) }}%）
          </template>
          · 观测 {{ formatTime(usageMetrics.data.root_disk_pool.observed_at) }}
        </p>
        <p
          v-else
          class="usage-line"
        >
          暂无根盘池观测
        </p>
      </template>
    </ElCard>

    <ElCard
      class="section"
      header="SSH 接入"
    >
      <ErrorAlert :error="sshInfo?.error ?? null" />
      <template v-if="sshInfo?.data">
        <div class="ssh-line">
          <StatusTag :display="sshReadyDisplay(sshInfo.data.ready)" />
          <span class="ssh-versions">
            最新版本 {{ sshInfo.data.desired_version }} / 节点已应用 {{ sshInfo.data.applied_version ?? '未应用' }}
          </span>
        </div>
        <div
          v-if="!sshInfo.data.ready && sshInfo.data.reasons.length"
          class="ssh-reasons"
        >
          <div
            v-for="r in sshInfo.data.reasons"
            :key="r"
            class="ssh-reason"
          >
            · {{ reasonLabel(r) }}（{{ r }}）
          </div>
        </div>
        <ElDescriptions
          v-if="sshInfo.data.connection && canSSH"
          :column="2"
          border
          size="small"
          class="ssh-conn"
        >
          <ElDescriptionsItem label="节点入口">
            {{ sshInfo.data.connection.host }}:{{ sshInfo.data.connection.port }}
          </ElDescriptionsItem>
          <ElDescriptionsItem label="目标名">
            {{ sshInfo.data.connection.target_name }}
          </ElDescriptionsItem>
          <ElDescriptionsItem label="容器登录账户">
            {{ sshInfo.data.connection.username }}
          </ElDescriptionsItem>
          <ElDescriptionsItem label="连接方式">
            标准 SSH 客户端经节点 Warpgate 入口连接，选择上述目标
            <ElButton
              link
              type="primary"
              size="small"
              @click="copyText(`ssh -p ${sshInfo.data.connection!.port} ${sshInfo.data.connection!.host}`)"
            >
              复制入口
            </ElButton>
          </ElDescriptionsItem>
        </ElDescriptions>
        <ElAlert
          v-else-if="!canSSH"
          type="info"
          :closable="false"
          show-icon
          title="连接信息仅对该实例持有 SSH 授权的用户展示。"
          class="ssh-alert"
        />
        <ElAlert
          v-if="sshInfo.data.ready && lifecycle === 'stopped'"
          type="info"
          :closable="false"
          show-icon
          title="实例已停机：SSH 授权/配置就绪，实际连通性取决于运行状态（启动后恢复）。"
          class="ssh-alert"
        />
      </template>
    </ElCard>

    <ElCard
      v-if="canResize"
      class="section"
      header="GPU 分配"
    >
      <div class="gpu-toolbar">
        <ElButton
          size="small"
          type="primary"
          :disabled="busy || !nodeId"
          @click="openAttach"
        >
          附加 GPU
        </ElButton>
      </div>
      <ElTable
        :data="instance?.gpus ?? []"
        empty-text="暂无已附加 GPU"
        size="small"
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
          label="分配时间"
          width="170"
        >
          <template #default="{ row }">
            {{ formatTime(row.assigned_at) }}
          </template>
        </ElTableColumn>
        <ElTableColumn
          label="操作"
          width="90"
        >
          <template #default="{ row }">
            <ElPopconfirm
              title="移除该 GPU 设备？移除请求将在后台执行。"
              @confirm="doDetach(row.gpu_id)"
            >
              <template #reference>
                <ElButton
                  link
                  type="danger"
                  size="small"
                  :disabled="busy"
                >
                  移除
                </ElButton>
              </template>
            </ElPopconfirm>
          </template>
        </ElTableColumn>
      </ElTable>
    </ElCard>

    <ElCard
      class="section"
      header="关联数据卷（/home）"
    >
      <template v-if="attachedVolume">
        <ElButton
          link
          type="primary"
          @click="router.push({ name: 'volume-detail', params: { id: attachedVolume.id } })"
        >
          {{ attachedVolume.name }}
        </ElButton>
        （{{ formatBytes(attachedVolume.size_bytes) }}，一块卷同时只关联一个实例）
      </template>
      <span
        v-else-if="volumeListComplete"
        class="muted"
      >未关联独立卷。</span>
      <span
        v-else
        class="muted"
      >无法确认关联卷（卷列表不可用，或当前页未涵盖该 Project 的全部卷）。</span>
    </ElCard>

    <ElCard
      class="section"
      header="最近任务"
    >
      <ErrorAlert :error="recentJobsError" />
      <ElTable
        :data="recentJobs"
        empty-text="暂无任务"
        size="small"
      >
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
    </ElCard>

    <!-- 资源调整 -->
    <ElDialog
      append-to-body
      v-model="resizeVisible"
      title="资源调整"
      width="480px"
    >
      <ElForm label-width="110px">
        <ElFormItem label="CPU 上限">
          <ElInputNumber
            v-model="resizeCpu"
            :min="1"
            :precision="0"
            placeholder="留空不调整"
          />
          <span class="form-hint">运行中也可调整（按核数配额）</span>
        </ElFormItem>
        <ElFormItem label="内存（GiB）">
          <ElInputNumber
            v-model="resizeMemoryGib"
            :min="0.25"
            :step="0.5"
            placeholder="留空不调整"
          />
          <span class="form-hint">运行中也可调整，最终生效以节点为准</span>
        </ElFormItem>
        <ElFormItem label="根盘（GiB）">
          <ElInputNumber
            v-model="resizeRootGib"
            :min="1"
            :step="1"
            :disabled="lifecycle === 'running'"
            placeholder="留空不调整"
          />
          <span class="form-hint">{{ lifecycle === 'running' ? '磁盘调整须先停机' : '停机调整' }}</span>
        </ElFormItem>
      </ElForm>
      <template #footer>
        <ElButton @click="resizeVisible = false">
          取消
        </ElButton>
        <ElButton
          type="primary"
          :loading="busy"
          @click="doResize"
        >
          提交调整
        </ElButton>
      </template>
    </ElDialog>

    <!-- GPU 附加 -->
    <ElDialog
      append-to-body
      v-model="attachVisible"
      title="附加 GPU"
      width="480px"
    >
      <ElForm label-width="90px">
        <ElFormItem label="GPU">
          <ElSelect
            v-model="attachGpuId"
            filterable
            allow-create
            default-first-option
            placeholder="选择或输入 GPU UUID"
            class="gpu-select"
          >
            <ElOption
              v-for="g in nodeGPUs?.data ?? []"
              :key="g.id"
              :label="`${g.device_id}${g.exclusive ? '（独占）' : ''}`"
              :value="g.id"
            />
          </ElSelect>
        </ElFormItem>
      </ElForm>
      <ElAlert
        v-if="nodeGPUs?.gap || nodeGPUs?.error"
        type="info"
        :closable="false"
        show-icon
        title="GPU 下拉列表仅管理员可见；也可以直接输入 GPU 标识。提交时平台会检查 GPU 是否存在、是否在同一节点、有无独占冲突。"
      />
      <template #footer>
        <ElButton @click="attachVisible = false">
          取消
        </ElButton>
        <ElButton
          type="primary"
          :disabled="!isUuid(attachGpuId)"
          :loading="busy"
          @click="doAttach"
        >
          附加
        </ElButton>
      </template>
    </ElDialog>
  </div>
</template>

<style scoped>
.section {
  margin-bottom: 16px;
}
.ssh-line {
  display: flex;
  align-items: center;
  gap: 12px;
  margin-bottom: 8px;
}
.ssh-versions {
  color: var(--el-text-color-secondary);
  font-size: 13px;
}
.ssh-reasons {
  margin-bottom: 8px;
}
.ssh-reason {
  color: var(--el-color-warning);
  font-size: 13px;
  line-height: 1.8;
}
.ssh-conn {
  margin-top: 8px;
}
.ssh-alert {
  margin-top: 8px;
}
.gpu-toolbar {
  margin-bottom: 10px;
}
.gpu-select {
  width: 100%;
}
.form-hint {
  margin-left: 8px;
  color: var(--el-text-color-secondary);
  font-size: 12px;
}
.muted {
  color: var(--el-text-color-secondary);
}
.usage-subtitle {
  margin: 14px 0 6px;
  font-size: 13px;
}
.usage-line {
  font-size: 13px;
  margin: 4px 0;
}
</style>
