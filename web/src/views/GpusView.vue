<script setup lang="ts">
// GPU 视图：库存列表与独占设置（admin，F13 §6.2）；分配至实例（按实例 resize 授权）。
// 每卡分配明细读取属契约缺口（F16 §8.5）；独占冲突由后端 409 + conflict_keys 表达。
import { computed, onMounted, ref, watch } from 'vue'
import { useRouter } from 'vue-router'
import {
  ElAlert,
  ElButton,
  ElCard,
  ElDialog,
  ElForm,
  ElFormItem,
  ElMessage,
  ElOption,
  ElPopconfirm,
  ElSelect,
  ElTable,
  ElTableColumn,
} from 'element-plus'
import { useNodesStore } from '@/stores/nodes'
import { useGPUsStore } from '@/stores/gpus'
import { useInstancesStore } from '@/stores/instances'
import { usePermission } from '@/composables/usePermission'
import { ApiError } from '@/api/errors'
import { asApiError } from '@/stores/async'
import type { GPUInfo } from '@/api/types'
import { exclusiveDisplay } from '@/utils/status'
import { formatTime, isUuid, shortId } from '@/utils/format'
import StatusTag from '@/components/StatusTag.vue'
import ErrorAlert from '@/components/ErrorAlert.vue'
import PageHeader from '@/components/PageHeader.vue'
import EmptyState from '@/components/EmptyState.vue'

const nodes = useNodesStore()
const gpus = useGPUsStore()
const instances = useInstancesStore()
const router = useRouter()
const { isAdmin, canInstance } = usePermission()

const selectedNode = ref('')
const actionError = ref<ApiError | null>(null)
const assignVisible = ref(false)
const assignGpu = ref<{ id: string; device_id: string } | null>(null)
const assignInstanceId = ref('')
const assignBusy = ref(false)

const gpuList = computed(() => (selectedNode.value ? gpus.byNode[selectedNode.value] : undefined))

onMounted(() => {
  if (isAdmin.value) void nodes.fetchList()
})

watch(selectedNode, (n) => {
  if (n) void gpus.fetchNodeGPUs(n)
})

async function toggleExclusive(gpuId: string, current: boolean) {
  actionError.value = null
  try {
    await gpus.setExclusive(gpuId, !current, selectedNode.value)
    ElMessage.success('独占设置已更新')
  } catch (err) {
    actionError.value = asApiError(err)
  }
}

function openAssign(gpu: { id: string; device_id: string }) {
  assignGpu.value = gpu
  assignInstanceId.value = ''
  assignVisible.value = true
  void instances.fetchList()
}

async function doAssign() {
  if (!assignGpu.value || !isUuid(assignInstanceId.value)) return
  if (!canInstance(assignInstanceId.value, 'resize')) {
    ElMessage.warning('您对该实例无资源调整授权')
    return
  }
  assignBusy.value = true
  actionError.value = null
  try {
    const res = await instances.attachGPU(assignInstanceId.value, assignGpu.value.id)
    assignVisible.value = false
    ElMessage.success(`GPU 附加请求已提交：任务 ${shortId(res.job.id, 12)}`)
    void router.push({ name: 'job-detail', params: { id: res.job.id } })
  } catch (err) {
    actionError.value = asApiError(err)
  } finally {
    assignBusy.value = false
  }
}
</script>

<template>
  <div class="list-view">
    <PageHeader
      title="GPU"
      description="查看各节点的 GPU 库存，设置共享或独占，并把 GPU 分配给实例。"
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
    </PageHeader>

    <ElCard class="list-card">
      <ErrorAlert :error="actionError" />

      <template v-if="isAdmin">
        <ElAlert
          type="info"
          :closable="false"
          show-icon
          title="GPU 默认多实例共享；设为独占后平台分配关系中只授予一个实例（已有分配冲突须先处理）。显存/算力由驱动按实际负载分配。"
          class="gpu-alert"
        />
        <ErrorAlert :error="gpuList?.error ?? null" />
        <ElTable
          height="100%"
          v-loading="gpuList?.loading"
          :data="gpuList?.data ?? []"
          empty-text="选择节点后展示 GPU 库存（经对账报告自动登记）"
        >
          <ElTableColumn
            prop="device_id"
            label="稳定标识（NVIDIA UUID / PCI）"
            min-width="240"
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
            label="分配模式"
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
            width="190"
          >
            <template #default="{ row }">
              <ElPopconfirm
                :title="row.exclusive ? '取消独占？恢复多实例共享。' : '设为独占？该 GPU 已分配给多个实例时无法设为独占，请先移除多余分配。'"
                @confirm="toggleExclusive(row.id, row.exclusive)"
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
              <ElButton
                link
                type="primary"
                size="small"
                @click="openAssign(row as GPUInfo)"
              >
                分配至实例
              </ElButton>
            </template>
          </ElTableColumn>
        </ElTable>
      </template>

      <EmptyState
        v-else
        description="GPU 库存管理仅管理员可见。实例 GPU 的附加与移除，请在实例详情页操作（须有该实例的资源调整权限）。"
      >
        <ElButton
          type="primary"
          @click="router.push({ name: 'instances' })"
        >
          前往实例列表
        </ElButton>
      </EmptyState>

      <ElDialog
        append-to-body
        v-model="assignVisible"
        title="分配 GPU 至实例"
        width="480px"
      >
        <ErrorAlert :error="actionError" />
        <ElForm label-width="90px">
          <ElFormItem label="GPU">
            <span>{{ assignGpu?.device_id }}</span>
          </ElFormItem>
          <ElFormItem label="目标实例">
            <ElSelect
              v-model="assignInstanceId"
              filterable
              allow-create
              default-first-option
              placeholder="选择或输入实例 UUID（须有该实例的资源调整权限）"
              class="wide"
            >
              <ElOption
                v-for="i in instances.list.data ?? []"
                :key="i.id"
                :label="`${i.name}（${shortId(i.id, 12)}）`"
                :value="i.id"
              />
            </ElSelect>
          </ElFormItem>
        </ElForm>
        <template #footer>
          <ElButton @click="assignVisible = false">
            取消
          </ElButton>
          <ElButton
            type="primary"
            :disabled="!isUuid(assignInstanceId)"
            :loading="assignBusy"
            @click="doAssign"
          >
            提交附加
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
  width: 220px;
}
.gpu-alert {
  margin-bottom: 12px;
}
.wide {
  width: 100%;
}
</style>
