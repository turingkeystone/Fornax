<script setup lang="ts">
// 卷详情：容量上限/状态/关联实例/Linux 账户数字身份（设计 §6.3）；
// 调整（关联实例须停机）、删除（仅未被使用的卷）。权限经归属 Project volume_manage。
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
  ElTable,
  ElTableColumn,
} from 'element-plus'
import { api } from '@/api'
import { ApiError } from '@/api/errors'
import { asApiError } from '@/stores/async'
import { useVolumesStore } from '@/stores/volumes'
import { usePermission } from '@/composables/usePermission'
import type { Job, VolumeInfo } from '@/api/types'
import { volumeStateDisplay, jobStatusDisplay, jobKindLabel } from '@/utils/status'
import { bytesToGib, formatTime, gibToBytes, shortId } from '@/utils/format'
import StatusTag from '@/components/StatusTag.vue'
import ErrorAlert from '@/components/ErrorAlert.vue'
import UsageMeter from '@/components/UsageMeter.vue'
import PageHeader from '@/components/PageHeader.vue'

const route = useRoute()
const router = useRouter()
const volumeId = computed(() => String(route.params.id))
const volumes = useVolumesStore()
const { canProject } = usePermission()

const actionError = ref<ApiError | null>(null)
const busy = ref(false)
const recentJobs = ref<Job[]>([])
const resizeVisible = ref(false)
const resizeGib = ref<number | null>(null)

const detail = computed(() => volumes.detail[volumeId.value])
const volume = computed<VolumeInfo | null>(() => detail.value?.data ?? null)
const canManage = computed(() => (volume.value ? canProject(volume.value.project_id, 'volume_manage') : false))

function refresh() {
  void volumes.fetchDetail(volumeId.value)
  void loadRecentJobs()
}

async function loadRecentJobs() {
  try {
    const res = await api.listJobs({ target_kind: 'volume', target_id: volumeId.value, limit: 10 })
    recentJobs.value = res.jobs
  } catch {
    recentJobs.value = []
  }
}

onMounted(refresh)
watch(volumeId, refresh)

async function doResize() {
  if (resizeGib.value === null || resizeGib.value <= 0) return
  resizeVisible.value = false
  busy.value = true
  actionError.value = null
  try {
    const res = await volumes.resize(volumeId.value, gibToBytes(resizeGib.value))
    ElMessage.success(`容量调整请求已提交：任务 ${shortId(res.job.id, 12)}`)
    refresh()
  } catch (err) {
    actionError.value = asApiError(err)
  } finally {
    busy.value = false
  }
}

async function doDelete() {
  try {
    await ElMessageBox.confirm(
      '删除卷将移除其中全部数据（不可恢复）。只有未被实例使用的卷可删除。确认删除？',
      '删除卷',
      { type: 'warning', confirmButtonText: '确认删除', cancelButtonText: '取消' },
    )
  } catch {
    return
  }
  busy.value = true
  actionError.value = null
  try {
    const res = await volumes.remove(volumeId.value)
    ElMessage.success(`删除请求已提交：任务 ${shortId(res.job.id, 12)}`)
    refresh()
  } catch (err) {
    actionError.value = asApiError(err)
  } finally {
    busy.value = false
  }
}

function openResize() {
  resizeGib.value = volume.value ? bytesToGib(volume.value.size_bytes) : null
  resizeVisible.value = true
}
</script>

<template>
  <div>
    <PageHeader
      :title="volume?.name ?? shortId(volumeId, 12)"
      description="数据卷的容量、关联状态与最近任务。"
    >
      <StatusTag
        v-if="volume"
        :display="volumeStateDisplay(volume.state)"
      />
      <ElButton
        size="small"
        @click="refresh"
      >
        刷新
      </ElButton>
      <template v-if="canManage">
        <ElButton
          size="small"
          type="primary"
          :disabled="busy"
          @click="openResize"
        >
          调整容量
        </ElButton>
        <ElButton
          size="small"
          type="danger"
          :disabled="busy || (volume !== null && (volume.state !== 'available' || volume.attached_instance_id !== null))"
          @click="doDelete"
        >
          删除
        </ElButton>
      </template>
    </PageHeader>

    <ErrorAlert :error="actionError" />

    <ElCard class="section">
      <ErrorAlert :error="detail?.error ?? null" />

      <ElDescriptions
        v-if="volume"
        :column="3"
        border
        size="small"
      >
        <ElDescriptionsItem label="卷 ID">
          {{ volume.id }}
        </ElDescriptionsItem>
        <ElDescriptionsItem label="节点">
          {{ volume.node_id }}
        </ElDescriptionsItem>
        <ElDescriptionsItem label="Project">
          {{ volume.project_id }}
        </ElDescriptionsItem>
        <ElDescriptionsItem label="存储池">
          {{ volume.pool_id }}
        </ElDescriptionsItem>
        <ElDescriptionsItem label="配置版本">
          {{ volume.config_version }}
        </ElDescriptionsItem>
        <ElDescriptionsItem label="最近观测">
          {{ formatTime(volume.observed_at) }}
        </ElDescriptionsItem>
        <ElDescriptionsItem label="Linux 账户">
          {{ volume.linux_account ? `${volume.linux_account}（UID ${volume.linux_uid} / GID ${volume.linux_gid}）` : '—' }}
        </ElDescriptionsItem>
        <ElDescriptionsItem label="关联实例">
          <ElButton
            v-if="volume.attached_instance_id"
            link
            type="primary"
            @click="router.push({ name: 'instance-detail', params: { id: volume.attached_instance_id } })"
          >
            {{ shortId(volume.attached_instance_id, 12) }}
          </ElButton>
          <span v-else>未关联（可被实例创建选用）</span>
        </ElDescriptionsItem>
        <ElDescriptionsItem label="更新时间">
          {{ formatTime(volume.updated_at) }}
        </ElDescriptionsItem>
      </ElDescriptions>

      <div
        v-if="volume"
        class="usage"
      >
        <UsageMeter
          label="容量上限（含快照占用）"
          :limit="volume.size_bytes"
          :actual="null"
          kind="bytes"
        />
      </div>
    </ElCard>

    <ElCard
      class="section"
      header="最近任务"
    >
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

    <ElDialog
      append-to-body
      v-model="resizeVisible"
      title="调整卷容量"
      width="440px"
    >
      <ElForm label-width="100px">
        <ElFormItem label="新容量（GiB）">
          <ElInputNumber
            v-model="resizeGib"
            :min="1"
            :step="1"
          />
        </ElFormItem>
      </ElForm>
      <p class="resize-hint">
        已关联实例的卷须先停机再调整。缩容能否成功取决于存储后端（例如 ZFS 不允许缩到实际占用以下）。
        调整失败时平台记录会保留新容量，与节点的差异会出现在「配置漂移」中。
      </p>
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
  </div>
</template>

<style scoped>
.section {
  margin-bottom: 16px;
}
.usage {
  margin-top: 12px;
}
.resize-hint {
  color: var(--el-text-color-secondary);
  font-size: 12px;
  line-height: 1.7;
}
</style>
