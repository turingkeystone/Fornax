<script setup lang="ts">
// 独立数据卷列表 + 创建（获准池选择，设计 §6.1/§6.3）。
// 列表/详情与用户侧获准池目录已由 F16-fix 补齐（F16 §8.1/§8.3）。
import { computed, onMounted, reactive, ref } from 'vue'
import { useRouter } from 'vue-router'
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
  ElSelect,
  ElTable,
  ElTableColumn,
  ElAlert,
} from 'element-plus'
import { storeToRefs } from 'pinia'
import { useVolumesStore } from '@/stores/volumes'
import { useCatalogStore } from '@/stores/catalog'
import { useSessionStore } from '@/stores/session'
import { usePermission } from '@/composables/usePermission'
import { ApiError } from '@/api/errors'
import { asApiError } from '@/stores/async'
import { emptyVolumeForm, validateVolumeForm, type WizardCatalog } from '@/utils/wizard'
import { volumeStateDisplay } from '@/utils/status'
import { formatBytes, formatTime, gibToBytes, isUuid, shortId } from '@/utils/format'
import StatusTag from '@/components/StatusTag.vue'
import ErrorAlert from '@/components/ErrorAlert.vue'
import PageHeader from '@/components/PageHeader.vue'
import StatStrip from '@/components/StatStrip.vue'
import EmptyState from '@/components/EmptyState.vue'

const volumes = useVolumesStore()
const catalog = useCatalogStore()
const session = useSessionStore()
const router = useRouter()
const { canProject, canAnyProject } = usePermission()
const { list, filterProjectId, offset, limit, hasMore, hasPrev } = storeToRefs(volumes)

const createVisible = ref(false)
const createBusy = ref(false)
const createError = ref<ApiError | null>(null)
const form = reactive(emptyVolumeForm())
const sizeGib = ref<number | null>(10)
const formErrors = ref<Record<string, string>>({})

const projectOptions = computed(() => {
  if (catalog.projects.data) {
    return catalog.projects.data.map((p) => ({ value: p.id, label: `${p.incus_name}（${shortId(p.id)}）`, nodeId: p.node_id }))
  }
  return (session.permissions?.projects ?? []).map((p) => ({ value: p.project_id, label: p.project_id, nodeId: '' }))
})

const canManageAny = computed(() => canAnyProject('volume_manage'))

// 统计条：仅统计当前页已加载数据，无数据时不渲染。
const stats = computed(() => {
  const rows = list.value.data
  if (!rows || rows.length === 0) return []
  const count = (states: string[]) => rows.filter((v) => states.includes(v.state)).length
  return [
    { label: '可用', value: count(['available']), tone: 'success' as const },
    { label: '已关联', value: count(['attached']), tone: 'info' as const },
    { label: '变更中', value: count(['pending', 'creating', 'attaching', 'detaching', 'resizing', 'deleting']), tone: 'warning' as const },
    { label: '失败', value: count(['failed']), tone: 'danger' as const },
  ]
})
const selectedProject = computed(() => catalog.projects.data?.find((p) => p.id === form.projectId) ?? null)
const formNodeId = computed(() => selectedProject.value?.node_id ?? '')

// 用户侧获准池目录（F16-fix）：返回生效允许池详情，直接作为可选项与校验依据。
const projectPoolsData = computed(() => (form.projectId ? catalog.projectPools[form.projectId]?.data ?? null : null))

const formCatalog = computed<WizardCatalog>(() => ({
  volumes: [],
  pools: projectPoolsData.value?.pools ?? [],
  projectPoolIds: projectPoolsData.value ? projectPoolsData.value.pools.map((p) => p.id) : null,
  nodeId: formNodeId.value || null,
}))

const poolOptions = computed(() =>
  formCatalog.value.pools.map((p) => ({
    value: p.id,
    label: `${p.name}（${p.driver}，可用 ${formatBytes(p.available_bytes)}）`,
  })),
)

onMounted(() => {
  void volumes.fetchList()
  void catalog.fetchProjects()
})

function openCreate() {
  Object.assign(form, emptyVolumeForm())
  sizeGib.value = 10
  formErrors.value = {}
  createError.value = null
  createVisible.value = true
}

function onProjectChange() {
  if (form.projectId && isUuid(form.projectId)) {
    void catalog.fetchProjectPools(form.projectId)
  }
}

async function doCreate() {
  form.sizeBytes = sizeGib.value !== null ? gibToBytes(sizeGib.value) : null
  const errs = validateVolumeForm(form, formCatalog.value)
  formErrors.value = errs
  if (Object.keys(errs).length > 0) return
  createBusy.value = true
  createError.value = null
  try {
    const res = await volumes.create({
      project_id: form.projectId,
      name: form.name,
      pool_id: form.poolId,
      size_bytes: form.sizeBytes as number,
    })
    createVisible.value = false
    ElMessage.success(`创建请求已提交：任务 ${shortId(res.job.id, 12)}`)
    void volumes.fetchList()
    void router.push({ name: 'job-detail', params: { id: res.job.id } })
  } catch (err) {
    createError.value = asApiError(err)
  } finally {
    createBusy.value = false
  }
}

</script>

<template>
  <div class="list-view">
    <PageHeader
      title="数据卷"
      description="可挂载到实例 /home 的独立数据卷，在这里创建、关联与管理。"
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
        @change="volumes.fetchList()"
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
        @click="volumes.fetchList()"
      >
        刷新
      </ElButton>
      <ElButton
        v-if="canManageAny"
        type="primary"
        size="small"
        @click="openCreate"
      >
        创建卷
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
          <EmptyState description="暂无可见数据卷">
            <ElButton
              v-if="canManageAny"
              type="primary"
              size="small"
              @click="openCreate"
            >
              创建卷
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
              @click="router.push({ name: 'volume-detail', params: { id: row.id } })"
            >
              {{ row.name }}
            </ElButton>
          </template>
        </ElTableColumn>
        <ElTableColumn
          label="状态"
          width="100"
        >
          <template #default="{ row }">
            <StatusTag :display="volumeStateDisplay(row.state)" />
          </template>
        </ElTableColumn>
        <ElTableColumn
          label="容量上限"
          width="110"
        >
          <template #default="{ row }">
            {{ formatBytes(row.size_bytes) }}
          </template>
        </ElTableColumn>
        <ElTableColumn
          label="关联实例"
          width="130"
        >
          <template #default="{ row }">
            <ElButton
              v-if="row.attached_instance_id"
              link
              type="primary"
              @click="router.push({ name: 'instance-detail', params: { id: row.attached_instance_id } })"
            >
              {{ shortId(row.attached_instance_id, 12) }}
            </ElButton>
            <span v-else>未关联</span>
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
          @click="volumes.prevPage()"
        >
          上一页
        </ElButton>
        <span class="pager-info">偏移 {{ offset }} / 每页 {{ limit }}</span>
        <ElButton
          size="small"
          :disabled="!hasMore"
          @click="volumes.nextPage()"
        >
          下一页
        </ElButton>
      </div>

      <ElDialog
        append-to-body
        v-model="createVisible"
        title="创建独立卷"
        width="520px"
      >
        <ErrorAlert :error="createError" />
        <ElForm label-width="100px">
          <ElFormItem
            label="Project"
            :error="formErrors.projectId"
          >
            <ElSelect
              v-model="form.projectId"
              filterable
              allow-create
              default-first-option
              placeholder="选择或输入 Project UUID"
              class="wide"
              @change="onProjectChange"
            >
              <ElOption
                v-for="opt in projectOptions"
                :key="opt.value"
                :label="opt.label"
                :value="opt.value"
              />
            </ElSelect>
          </ElFormItem>
          <ElFormItem
            label="名称"
            :error="formErrors.name"
          >
            <ElInput
              v-model="form.name"
              placeholder="字母开头，字母/数字/连字符"
              maxlength="63"
            />
          </ElFormItem>
          <ElFormItem
            label="存储池"
            :error="formErrors.poolId"
          >
            <ElSelect
              v-model="form.poolId"
              filterable
              allow-create
              default-first-option
              placeholder="获准池（选择或输入 UUID）"
              class="wide"
            >
              <ElOption
                v-for="opt in poolOptions"
                :key="opt.value"
                :label="opt.label"
                :value="opt.value"
              />
            </ElSelect>
          </ElFormItem>
          <ElFormItem
            label="容量（GiB）"
            :error="formErrors.sizeBytes"
          >
            <ElInputNumber
              v-model="sizeGib"
              :min="1"
              :step="1"
            />
          </ElFormItem>
        </ElForm>
        <ElAlert
          v-if="form.projectId && !canProject(form.projectId, 'volume_manage')"
          type="warning"
          :closable="false"
          show-icon
          title="您没有该 Project 的卷管理权限，提交会被拒绝。"
          class="form-alert"
        />
        <ElAlert
          v-if="projectPoolsData && !projectPoolsData.configured"
          type="info"
          :closable="false"
          show-icon
          title="该 Project 未限定可用存储池，本节点已登记的池都可以选择。"
          class="form-alert"
        />
        <template #footer>
          <ElButton @click="createVisible = false">
            取消
          </ElButton>
          <ElButton
            type="primary"
            :loading="createBusy"
            @click="doCreate"
          >
            创建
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
.filter-select {
  width: 240px;
}
.manual-lookup {
  display: flex;
  gap: 8px;
  justify-content: center;
}
.manual-input {
  width: 340px;
}
.wide {
  width: 100%;
}
.form-alert {
  margin-top: 8px;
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
