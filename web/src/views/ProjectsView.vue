<script setup lang="ts">
// 受管 Project 列表（admin）：为用户在指定节点开通 Project（容器与数据卷的
// 隔离边界）。开通为异步任务，受理后列表即可见，进度在操作任务页跟踪。
import { computed, onMounted, ref, watch } from 'vue'
import {
  ElButton,
  ElCard,
  ElDialog,
  ElForm,
  ElFormItem,
  ElInputNumber,
  ElMessage,
  ElOption,
  ElSelect,
  ElTable,
  ElTableColumn,
} from 'element-plus'
import { storeToRefs } from 'pinia'
import { useCatalogStore } from '@/stores/catalog'
import { useNodesStore } from '@/stores/nodes'
import type { ProjectProvisionRequest } from '@/api/types'
import { ApiError } from '@/api/errors'
import { asApiError } from '@/stores/async'
import { formatTime } from '@/utils/format'
import ErrorAlert from '@/components/ErrorAlert.vue'
import PageHeader from '@/components/PageHeader.vue'
import EmptyState from '@/components/EmptyState.vue'

const catalog = useCatalogStore()
const nodes = useNodesStore()
const { projects, users } = storeToRefs(catalog)
const { list: nodeList } = storeToRefs(nodes)

onMounted(() => {
  void catalog.fetchProjects()
  void catalog.fetchUsers()
  void nodes.fetchList()
})

const nodeName = (id: string) => nodeList.value.data?.find((n) => n.id === id)?.name ?? id
const userName = (id: string) => users.value.data?.find((u) => u.id === id)?.username ?? id

// --- 开通对话框 ---

const visible = ref(false)
const busy = ref(false)
const error = ref<ApiError | null>(null)
const nodeId = ref('')
const userId = ref('')
const instanceLimit = ref<number | undefined>(undefined)
const poolIds = ref<string[]>([])

const pools = computed(() => (nodeId.value ? catalog.pools[nodeId.value] : undefined))

// 切换节点时清空已选池并加载该节点存储池目录。
watch(nodeId, (id) => {
  poolIds.value = []
  if (id) void catalog.fetchPools(id)
})

function openDialog() {
  error.value = null
  visible.value = true
}

async function submit() {
  busy.value = true
  error.value = null
  try {
    const body: ProjectProvisionRequest = { node_id: nodeId.value, user_id: userId.value }
    if (instanceLimit.value != null) body.instance_limit = instanceLimit.value
    if (poolIds.value.length > 0) body.pool_ids = poolIds.value
    await catalog.provisionProject(body)
    visible.value = false
    nodeId.value = ''
    userId.value = ''
    instanceLimit.value = undefined
    poolIds.value = []
    ElMessage.success('开通请求已受理，可在操作任务页查看进度')
  } catch (err) {
    error.value = asApiError(err)
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <div class="list-view">
    <PageHeader
      title="Project 管理"
      description="为用户在指定节点开通受管 Project：容器与数据卷的隔离边界，名称由平台按用户标识自动生成。"
    >
      <ElButton
        size="small"
        @click="catalog.fetchProjects()"
      >
        刷新
      </ElButton>
      <ElButton
        type="primary"
        size="small"
        @click="openDialog"
      >
        开通 Project
      </ElButton>
    </PageHeader>

    <ElCard class="list-card">
      <ErrorAlert :error="projects.error" />

      <ElTable
        v-loading="projects.loading"
        :data="projects.data ?? []"
        height="100%"
      >
        <template #empty>
          <EmptyState description="还没有开通的 Project">
            <ElButton
              type="primary"
              size="small"
              @click="openDialog"
            >
              开通 Project
            </ElButton>
          </EmptyState>
        </template>
        <ElTableColumn
          label="Project 名称"
          min-width="260"
          prop="incus_name"
        />
        <ElTableColumn
          label="节点"
          min-width="120"
        >
          <template #default="{ row }">
            {{ nodeName(row.node_id) }}
          </template>
        </ElTableColumn>
        <ElTableColumn
          label="用户"
          min-width="120"
        >
          <template #default="{ row }">
            {{ userName(row.user_id) }}
          </template>
        </ElTableColumn>
        <ElTableColumn
          label="容器数量上限"
          min-width="110"
        >
          <template #default="{ row }">
            {{ row.instance_limit ?? '不限' }}
          </template>
        </ElTableColumn>
        <ElTableColumn
          label="开通时间"
          min-width="150"
        >
          <template #default="{ row }">
            {{ formatTime(row.created_at) }}
          </template>
        </ElTableColumn>
      </ElTable>

      <!-- 开通对话框 -->
      <ElDialog
        append-to-body
        v-model="visible"
        title="开通 Project"
        width="520px"
      >
        <ErrorAlert :error="error" />
        <ElForm label-width="110px">
          <ElFormItem label="节点">
            <ElSelect
              v-model="nodeId"
              filterable
              placeholder="选择节点"
              class="form-select"
            >
              <ElOption
                v-for="n in nodeList.data ?? []"
                :key="n.id"
                :label="n.name"
                :value="n.id"
              />
            </ElSelect>
          </ElFormItem>
          <ElFormItem label="用户">
            <ElSelect
              v-model="userId"
              filterable
              placeholder="选择用户"
              class="form-select"
            >
              <ElOption
                v-for="u in users.data ?? []"
                :key="u.id"
                :label="u.username"
                :value="u.id"
              />
            </ElSelect>
          </ElFormItem>
          <ElFormItem label="容器数量上限">
            <ElInputNumber
              v-model="instanceLimit"
              :min="1"
              :precision="0"
              placeholder="不限"
              class="form-number"
            />
          </ElFormItem>
          <ElFormItem label="获准存储池">
            <ElSelect
              v-model="poolIds"
              multiple
              filterable
              :disabled="!nodeId"
              :placeholder="nodeId ? '不选则沿用既有清单（首次开通为全部已登记池）' : '请先选择节点'"
              class="form-select"
            >
              <ElOption
                v-for="p in pools?.data ?? []"
                :key="p.id"
                :label="p.name"
                :value="p.id"
              />
            </ElSelect>
          </ElFormItem>
        </ElForm>
        <template #footer>
          <ElButton @click="visible = false">
            取消
          </ElButton>
          <ElButton
            type="primary"
            :loading="busy"
            :disabled="!nodeId || !userId"
            @click="submit"
          >
            开通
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
.form-select {
  width: 100%;
}
.form-number {
  width: 180px;
}
</style>
