<script setup lang="ts">
// 实例创建向导（设计 §7.2）：目标 Project/节点 → 受信任镜像 → 已建卷选择 → 资源上限 → 确认。
// 目录端点（Project/镜像/卷/用户侧池）已由 F16-fix 补齐；校验纯函数与后端受理矩阵同源（utils/wizard.ts）。
import { computed, reactive, ref, watch } from 'vue'
import { useRouter } from 'vue-router'
import {
  ElAlert,
  ElButton,
  ElCard,
  ElDescriptions,
  ElDescriptionsItem,
  ElForm,
  ElFormItem,
  ElInput,
  ElInputNumber,
  ElMessage,
  ElOption,
  ElSelect,
  ElStep,
  ElSteps,
} from 'element-plus'
import { useInstancesStore } from '@/stores/instances'
import { useVolumesStore } from '@/stores/volumes'
import { useCatalogStore } from '@/stores/catalog'
import { useSessionStore } from '@/stores/session'
import { ApiError } from '@/api/errors'
import { asApiError } from '@/stores/async'
import type { InstanceCreateRequest } from '@/api/types'
import {
  emptyInstanceForm,
  selectableVolumes,
  validateInstanceForm,
  volumeUnselectableReason,
  type WizardCatalog,
} from '@/utils/wizard'
import { formatBytes, gibToBytes, isUuid, shortId } from '@/utils/format'
import ErrorAlert from '@/components/ErrorAlert.vue'
import PageHeader from '@/components/PageHeader.vue'

const router = useRouter()
const instances = useInstancesStore()
const volumes = useVolumesStore()
const catalog = useCatalogStore()
const session = useSessionStore()

const step = ref(0)
const form = reactive(emptyInstanceForm())
const memoryGib = ref<number | null>(null)
const rootGib = ref<number | null>(10)
const errors = ref<Record<string, string>>({})
const submitError = ref<ApiError | null>(null)
const submitting = ref(false)
const idempotencyKey = ref(newKey())
// 上次提交载荷指纹（M7）：响应丢失后若修改表单再同键重提，后端按幂等键
// 重放旧任务，修改会静默丢失；载荷变更时重新生成键，未变更重试仍复用同键。
const lastSubmittedPayload = ref('')

function newKey(): string {
  return typeof crypto !== 'undefined' && 'randomUUID' in crypto ? crypto.randomUUID() : `k-${Date.now()}-${Math.random().toString(36).slice(2)}`
}

const projectOptions = computed(() => {
  if (catalog.projects.data) {
    return catalog.projects.data.map((p) => ({ value: p.id, label: `${p.incus_name}（${shortId(p.id)}）`, nodeId: p.node_id }))
  }
  return (session.permissions?.projects ?? []).map((p) => ({ value: p.project_id, label: p.project_id, nodeId: '' }))
})

const selectedProject = computed(() => catalog.projects.data?.find((p) => p.id === form.projectId) ?? null)
const nodeId = computed(() => selectedProject.value?.node_id ?? '')

// 用户侧获准池目录（F16-fix）：根盘池从中选择（缺省用节点默认根盘池）。
const projectPoolsData = computed(() => (form.projectId ? catalog.projectPools[form.projectId]?.data ?? null : null))

const wizardCatalog = computed<WizardCatalog>(() => ({
  volumes: volumes.list.data ?? [],
  pools: projectPoolsData.value?.pools ?? [],
  projectPoolIds: null,
  nodeId: nodeId.value || null,
}))

const volumeOptions = computed(() =>
  (volumes.list.data ?? [])
    .filter((v) => !form.projectId || v.project_id === form.projectId)
    .map((v) => ({
      value: v.id,
      label: `${v.name}（${formatBytes(v.size_bytes)}）`,
      disabled: volumeUnselectableReason(v, form.projectId) !== null,
      reason: volumeUnselectableReason(v, form.projectId),
    })),
)

const availableVolumes = computed(() => selectableVolumes(volumes.list.data ?? [], form.projectId))

watch(
  () => form.projectId,
  (p) => {
    if (p && isUuid(p)) {
      volumes.filterProjectId = p
      void volumes.fetchList()
      void catalog.fetchProjectPools(p)
    }
  },
)

watch(
  () => form.imageSourceId,
  (s) => {
    if (s && isUuid(s)) void catalog.fetchImages(s, form.imageArchitecture || undefined)
  },
)

watch(
  () => form.imageArchitecture,
  (a) => {
    if (form.imageSourceId && isUuid(form.imageSourceId)) void catalog.fetchImages(form.imageSourceId, a || undefined)
  },
)

function syncBytes() {
  form.memoryLimitBytes = memoryGib.value !== null ? gibToBytes(memoryGib.value) : null
  form.rootDiskSizeBytes = rootGib.value !== null ? gibToBytes(rootGib.value) : null
}

const STEP_FIELDS: string[][] = [
  ['projectId'],
  ['imageSourceId', 'imageFingerprint', 'imageArchitecture'],
  ['volumeId'],
  ['name', 'cpuLimit', 'memoryLimitBytes', 'rootDiskSizeBytes', 'rootDiskPoolId'],
]

function validateStep(index: number): boolean {
  syncBytes()
  const all = validateInstanceForm(form, wizardCatalog.value)
  errors.value = all
  return STEP_FIELDS[index].every((f) => !all[f])
}

function next() {
  if (!validateStep(step.value)) return
  step.value += 1
}

function prev() {
  step.value = Math.max(0, step.value - 1)
}

async function submit() {
  syncBytes()
  const all = validateInstanceForm(form, wizardCatalog.value)
  errors.value = all
  if (Object.keys(all).length > 0) {
    ElMessage.warning('请先修正表单错误')
    return
  }
  const body: InstanceCreateRequest = {
    project_id: form.projectId,
    name: form.name,
    image: {
      source_id: form.imageSourceId,
      fingerprint: form.imageFingerprint.trim(),
      architecture: form.imageArchitecture.trim(),
    },
    root_disk: {
      size_bytes: form.rootDiskSizeBytes as number,
      ...(form.rootDiskPoolId ? { pool_id: form.rootDiskPoolId } : {}),
    },
    ...(form.volumeId ? { volume_id: form.volumeId } : {}),
    ...(form.cpuLimit !== null ? { cpu_limit: form.cpuLimit } : {}),
    ...(form.memoryLimitBytes !== null ? { memory_limit_bytes: form.memoryLimitBytes } : {}),
  }
  const payload = JSON.stringify(body)
  if (payload !== lastSubmittedPayload.value) {
    idempotencyKey.value = newKey()
    lastSubmittedPayload.value = payload
  }
  submitting.value = true
  submitError.value = null
  try {
    const res = await instances.create(body, idempotencyKey.value)
    ElMessage.success(`创建请求已提交：任务 ${shortId(res.job.id, 12)}${res.replayed ? '（重复提交，返回此前创建的任务）' : ''}`)
    idempotencyKey.value = newKey()
    lastSubmittedPayload.value = ''
    await router.push({ name: 'job-detail', params: { id: res.job.id } })
  } catch (err) {
    submitError.value = asApiError(err)
  } finally {
    submitting.value = false
  }
}

void catalog.fetchProjects()
void catalog.fetchImageSources()
</script>

<template>
  <div>
    <PageHeader
      title="创建实例"
      description="按步骤选择 Project、镜像与资源，提交后可在任务页跟踪进度。"
    />

    <ElCard>
      <ElSteps
        :active="step"
        finish-status="success"
        class="wizard-steps"
      >
        <ElStep
          title="目标 Project"
          description="随 Project 确定"
        />
        <ElStep
          title="受信任镜像"
          description="来源/指纹/架构"
        />
        <ElStep
          title="独立卷"
          description="/home 挂载（可选）"
        />
        <ElStep
          title="资源上限"
          description="CPU / 内存 / 根盘"
        />
        <ElStep title="确认提交" />
      </ElSteps>

      <ErrorAlert :error="submitError" />

      <!-- 步骤 1：Project -->
      <div
        v-show="step === 0"
        class="step-body"
      >
        <ElForm label-width="110px">
          <ElFormItem
            label="目标 Project"
            :error="errors.projectId"
          >
            <ElSelect
              v-model="form.projectId"
              filterable
              allow-create
              default-first-option
              placeholder="选择或输入 Project UUID"
              class="wide"
            >
              <ElOption
                v-for="opt in projectOptions"
                :key="opt.value"
                :label="opt.label"
                :value="opt.value"
              />
            </ElSelect>
          </ElFormItem>
          <ElFormItem label="目标节点">
            <span>{{ nodeId || '由 Project 归属解析' }}</span>
          </ElFormItem>
        </ElForm>
      </div>

      <!-- 步骤 2：镜像 -->
      <div
        v-show="step === 1"
        class="step-body"
      >
        <ElForm label-width="110px">
          <ElFormItem
            label="镜像来源"
            :error="errors.imageSourceId"
          >
            <ElSelect
              v-model="form.imageSourceId"
              filterable
              allow-create
              default-first-option
              placeholder="受信任来源（选择或输入 UUID）"
              class="wide"
            >
              <ElOption
                v-for="s in catalog.imageSources.data ?? []"
                :key="s.id"
                :label="`${s.name}（${s.protocol}）`"
                :value="s.id"
                :disabled="!s.enabled"
              />
            </ElSelect>
          </ElFormItem>
          <ElFormItem
            label="架构"
            :error="errors.imageArchitecture"
          >
            <ElSelect
              v-model="form.imageArchitecture"
              filterable
              allow-create
              default-first-option
              placeholder="如 x86_64 / aarch64"
              class="wide"
            >
              <ElOption
                label="x86_64"
                value="x86_64"
              />
              <ElOption
                label="aarch64"
                value="aarch64"
              />
            </ElSelect>
          </ElFormItem>
          <ElFormItem
            label="镜像"
            :error="errors.imageFingerprint"
          >
            <ElSelect
              v-model="form.imageFingerprint"
              filterable
              allow-create
              default-first-option
              placeholder="选择镜像或输入指纹"
              class="wide"
            >
              <ElOption
                v-for="img in (form.imageSourceId ? catalog.images[form.imageSourceId]?.data : null) ?? []"
                :key="img.fingerprint"
                :label="`${img.distribution} ${img.release} ${img.version}（${img.architecture}/${img.type}，${shortId(img.fingerprint, 16)}）`"
                :value="img.fingerprint"
              />
            </ElSelect>
          </ElFormItem>
        </ElForm>
        <ElAlert
          type="info"
          :closable="false"
          show-icon
          title="镜像来自平台登记的受信任来源；架构需要与目标节点一致，否则无法创建。"
        />
      </div>

      <!-- 步骤 3：独立卷 -->
      <div
        v-show="step === 2"
        class="step-body"
      >
        <ElForm label-width="110px">
          <ElFormItem
            label="独立卷"
            :error="errors.volumeId"
          >
            <ElSelect
              v-model="form.volumeId"
              clearable
              filterable
              allow-create
              default-first-option
              placeholder="不挂载可留空；选择或输入卷 UUID"
              class="wide"
            >
              <ElOption
                v-for="opt in volumeOptions"
                :key="opt.value"
                :label="opt.reason ? `${opt.label} — ${opt.reason}` : opt.label"
                :value="opt.value"
                :disabled="opt.disabled"
              />
            </ElSelect>
          </ElFormItem>
        </ElForm>
        <ElAlert
          type="info"
          :closable="false"
          show-icon
          :title="`只能选择与实例同节点、同 Project、已创建完成且未关联其他实例的卷。当前可选 ${availableVolumes.length} 块。`"
          class="step-alert"
        />
      </div>

      <!-- 步骤 4：资源上限 -->
      <div
        v-show="step === 3"
        class="step-body"
      >
        <ElForm label-width="110px">
          <ElFormItem
            label="实例名称"
            :error="errors.name"
          >
            <ElInput
              v-model="form.name"
              placeholder="字母开头，字母/数字/连字符，1–63 字符"
              maxlength="63"
              class="wide"
            />
          </ElFormItem>
          <ElFormItem
            label="CPU 上限"
            :error="errors.cpuLimit"
          >
            <ElInputNumber
              v-model="form.cpuLimit"
              :min="1"
              :precision="0"
              placeholder="留空不设上限"
            />
            <span class="hint">按核数配额，运行中可调整</span>
          </ElFormItem>
          <ElFormItem
            label="内存（GiB）"
            :error="errors.memoryLimitBytes"
          >
            <ElInputNumber
              v-model="memoryGib"
              :min="0.25"
              :step="0.5"
              placeholder="留空不设上限"
            />
            <span class="hint">内存使用的硬上限，交换分区沿用系统默认</span>
          </ElFormItem>
          <ElFormItem
            label="根盘（GiB）"
            :error="errors.rootDiskSizeBytes"
          >
            <ElInputNumber
              v-model="rootGib"
              :min="1"
              :step="1"
            />
            <span class="hint">必填；停机后方可调整</span>
          </ElFormItem>
          <ElFormItem
            label="根盘池"
            :error="errors.rootDiskPoolId"
          >
            <ElSelect
              v-model="form.rootDiskPoolId"
              clearable
              filterable
              allow-create
              default-first-option
              placeholder="留空用节点默认根盘池"
              class="wide"
            >
              <ElOption
                v-for="p in wizardCatalog.pools"
                :key="p.id"
                :label="`${p.name}（${p.driver}${p.is_default_root ? '，默认' : ''}）`"
                :value="p.id"
              />
            </ElSelect>
          </ElFormItem>
        </ElForm>
        <ElAlert
          type="info"
          :closable="false"
          show-icon
          title="根盘池可留空，使用节点的默认根盘池；手动选择时须属于目标节点。"
        />
      </div>

      <!-- 步骤 5：确认 -->
      <div
        v-show="step === 4"
        class="step-body"
      >
        <ElDescriptions
          :column="2"
          border
          size="small"
        >
          <ElDescriptionsItem label="Project">
            {{ form.projectId }}
          </ElDescriptionsItem>
          <ElDescriptionsItem label="节点">
            {{ nodeId || '由归属解析' }}
          </ElDescriptionsItem>
          <ElDescriptionsItem label="名称">
            {{ form.name }}
          </ElDescriptionsItem>
          <ElDescriptionsItem label="镜像">
            {{ shortId(form.imageFingerprint, 16) }}（{{ form.imageArchitecture }}）
          </ElDescriptionsItem>
          <ElDescriptionsItem label="独立卷">
            {{ form.volumeId || '不挂载' }}
          </ElDescriptionsItem>
          <ElDescriptionsItem label="根盘">
            {{ formatBytes(form.rootDiskSizeBytes) }}{{ form.rootDiskPoolId ? `（池 ${shortId(form.rootDiskPoolId)}）` : '（默认根盘池）' }}
          </ElDescriptionsItem>
          <ElDescriptionsItem label="CPU 上限">
            {{ form.cpuLimit ?? '不设上限' }}
          </ElDescriptionsItem>
          <ElDescriptionsItem label="内存上限">
            {{ formatBytes(form.memoryLimitBytes) }}
          </ElDescriptionsItem>
        </ElDescriptions>
        <ElAlert
          type="info"
          :closable="false"
          show-icon
          title="提交后创建在后台执行，可在任务页查看进度；SSH 接入就绪情况在实例详情页单独展示。同一 Project 的创建请求按顺序处理。"
          class="step-alert"
        />
      </div>

      <div class="wizard-footer">
        <ElButton
          v-if="step > 0"
          @click="prev"
        >
          上一步
        </ElButton>
        <ElButton
          v-if="step < 4"
          type="primary"
          @click="next"
        >
          下一步
        </ElButton>
        <ElButton
          v-else
          type="primary"
          :loading="submitting"
          @click="submit"
        >
          提交创建
        </ElButton>
      </div>
    </ElCard>
  </div>
</template>

<style scoped>
.wizard-steps {
  margin-bottom: 24px;
}
.step-body {
  max-width: 720px;
}
.wide {
  width: 100%;
}
.hint {
  margin-left: 8px;
  color: var(--el-text-color-secondary);
  font-size: 12px;
}
.step-alert {
  margin-top: 8px;
}
.wizard-footer {
  margin-top: 24px;
  display: flex;
  gap: 8px;
}
</style>
