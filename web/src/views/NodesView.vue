<script setup lang="ts">
// 节点列表（admin，F07）：连接/健康/同步/最近观测；登记（配置包一次性展示）。
import { computed, onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import {
  ElButton,
  ElCard,
  ElDialog,
  ElForm,
  ElFormItem,
  ElInput,
  ElPopconfirm,
  ElTable,
  ElTableColumn,
  ElAlert,
  ElMessage,
} from 'element-plus'
import { useNodesStore } from '@/stores/nodes'
import { ApiError } from '@/api/errors'
import { asApiError } from '@/stores/async'
import { storeToRefs } from 'pinia'
import type { NodeConfigPackage, NodeInfo } from '@/api/types'
import { connectionDisplay, syncDisplay } from '@/utils/status'
import { formatTime } from '@/utils/format'
import StatusTag from '@/components/StatusTag.vue'
import ErrorAlert from '@/components/ErrorAlert.vue'
import PageHeader from '@/components/PageHeader.vue'
import StatStrip from '@/components/StatStrip.vue'
import EmptyState from '@/components/EmptyState.vue'

const nodes = useNodesStore()
const router = useRouter()
const { list } = storeToRefs(nodes)

// 统计条：仅统计已加载的节点列表，无数据时不渲染。
const stats = computed(() => {
  const rows = list.value.data
  if (!rows || rows.length === 0) return []
  return [
    { label: '在线', value: rows.filter((n) => n.connection_status === 'online').length, tone: 'success' as const },
    { label: '连接中', value: rows.filter((n) => n.connection_status === 'connecting').length, tone: 'warning' as const },
    { label: '离线', value: rows.filter((n) => n.connection_status === 'offline').length, tone: 'neutral' as const },
    { label: '已禁用', value: rows.filter((n) => n.state === 'disabled').length, tone: 'danger' as const },
  ]
})

const registerVisible = ref(false)
const registerName = ref('')
const registerBusy = ref(false)
const registerError = ref<ApiError | null>(null)
const configPackage = ref<NodeConfigPackage | null>(null)
const stateError = ref<ApiError | null>(null)

onMounted(() => nodes.fetchList())

async function doRegister() {
  registerBusy.value = true
  registerError.value = null
  try {
    const res = await nodes.register(registerName.value.trim())
    registerVisible.value = false
    registerName.value = ''
    configPackage.value = res.config
  } catch (err) {
    registerError.value = asApiError(err)
  } finally {
    registerBusy.value = false
  }
}

async function toggleState(node: NodeInfo) {
  stateError.value = null
  try {
    await nodes.setState(node.id, node.state === 'enabled' ? 'disabled' : 'enabled')
    ElMessage.success(node.state === 'enabled' ? '节点已禁用，现存管理连接将关闭' : '节点已启用')
  } catch (err) {
    stateError.value = asApiError(err)
  }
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
  <div class="list-view">
    <PageHeader
      title="节点"
      description="管理接入平台的物理服务器：登记新节点、启用或禁用、查看连接与同步状态。"
    >
      <ElButton
        size="small"
        @click="nodes.fetchList()"
      >
        刷新
      </ElButton>
      <ElButton
        type="primary"
        size="small"
        @click="registerVisible = true"
      >
        登记节点
      </ElButton>
    </PageHeader>

    <StatStrip :items="stats" />

    <ElCard class="list-card">
      <ErrorAlert :error="list.error ?? stateError" />

      <ElTable
        v-loading="list.loading"
        :data="list.data ?? []"
        height="100%"
      >
        <template #empty>
          <EmptyState description="还没有登记的节点">
            <ElButton
              type="primary"
              size="small"
              @click="registerVisible = true"
            >
              登记节点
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
              @click="router.push({ name: 'node-detail', params: { id: row.id } })"
            >
              {{ row.name }}
            </ElButton>
          </template>
        </ElTableColumn>
        <ElTableColumn
          label="登记状态"
          min-width="80"
        >
          <template #default="{ row }">
            <StatusTag :display="row.state === 'enabled' ? { label: '启用', type: 'success' } : { label: '禁用', type: 'danger' }" />
          </template>
        </ElTableColumn>
        <ElTableColumn
          label="连接"
          min-width="80"
        >
          <template #default="{ row }">
            <StatusTag :display="connectionDisplay(row.connection_status)" />
          </template>
        </ElTableColumn>
        <ElTableColumn
          label="同步"
          min-width="80"
        >
          <template #default="{ row }">
            <StatusTag :display="syncDisplay(row.sync_status)" />
          </template>
        </ElTableColumn>
        <ElTableColumn
          label="最近心跳"
          min-width="150"
        >
          <template #default="{ row }">
            {{ formatTime(row.last_seen_at) }}
          </template>
        </ElTableColumn>
        <ElTableColumn
          label="最近观测"
          min-width="150"
        >
          <template #default="{ row }">
            {{ formatTime(row.last_observed_at) }}
          </template>
        </ElTableColumn>
        <ElTableColumn
          label="连接代次"
          min-width="70"
          prop="connection_generation"
        />
        <ElTableColumn
          label="操作"
          min-width="120"
          fixed="right"
        >
          <template #default="{ row }">
            <ElButton
              link
              type="primary"
              size="small"
              @click="router.push({ name: 'node-detail', params: { id: row.id } })"
            >
              详情
            </ElButton>
            <ElPopconfirm
              :title="row.state === 'enabled' ? '禁用节点？现存管理连接将关闭，拒绝一切管理写入。' : '启用节点？'"
              @confirm="toggleState(row as NodeInfo)"
            >
              <template #reference>
                <ElButton
                  link
                  :type="row.state === 'enabled' ? 'danger' : 'success'"
                  size="small"
                >
                  {{ row.state === 'enabled' ? '禁用' : '启用' }}
                </ElButton>
              </template>
            </ElPopconfirm>
          </template>
        </ElTableColumn>
      </ElTable>

      <!-- 登记对话框 -->
      <ElDialog
        append-to-body
        v-model="registerVisible"
        title="登记节点"
        width="460px"
      >
        <ErrorAlert :error="registerError" />
        <ElForm label-width="90px">
          <ElFormItem label="节点名称">
            <ElInput
              v-model="registerName"
              placeholder="如 node-01"
              maxlength="64"
            />
          </ElFormItem>
        </ElForm>
        <template #footer>
          <ElButton @click="registerVisible = false">
            取消
          </ElButton>
          <ElButton
            type="primary"
            :loading="registerBusy"
            :disabled="!registerName.trim()"
            @click="doRegister"
          >
            登记
          </ElButton>
        </template>
      </ElDialog>

      <!-- 一次性配置包（设计 §3.2 步骤 1；JWT Key 明文仅此次展示） -->
      <ElDialog
        append-to-body
        :model-value="configPackage !== null"
        title="节点配置包（仅此次展示）"
        width="640px"
        :close-on-click-modal="false"
        @update:model-value="configPackage = null"
      >
        <template v-if="configPackage">
          <ElAlert
            type="warning"
            :closable="false"
            show-icon
            title="JWT Key 明文仅此次与轮换时返回，请立即妥善保存；关闭后无法再次查看。凭据不得写入代码仓库。"
            class="config-warning"
          />
          <ElForm label-width="120px">
            <ElFormItem label="节点标识">
              <ElInput
                :model-value="configPackage.node_id"
                readonly
              />
            </ElFormItem>
            <ElFormItem label="Controller 地址">
              <ElInput
                :model-value="configPackage.controller_addr"
                readonly
              />
            </ElFormItem>
            <ElFormItem label="CA 公共证书">
              <ElInput
                :model-value="configPackage.ca_cert_pem"
                type="textarea"
                :rows="6"
                readonly
              />
            </ElFormItem>
            <ElFormItem label="JWT Key（base64）">
              <ElInput
                :model-value="configPackage.jwt_key_b64"
                readonly
              />
            </ElFormItem>
          </ElForm>
          <div class="config-actions">
            <ElButton
              size="small"
              @click="copyText(configPackage.ca_cert_pem)"
            >
              复制 CA 证书
            </ElButton>
            <ElButton
              size="small"
              type="warning"
              @click="copyText(configPackage.jwt_key_b64)"
            >
              复制 JWT Key
            </ElButton>
          </div>
        </template>
        <template #footer>
          <ElButton
            type="primary"
            @click="configPackage = null"
          >
            我已保存，关闭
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
.config-warning {
  margin-bottom: 12px;
}
.config-actions {
  display: flex;
  gap: 8px;
  justify-content: flex-end;
}
</style>
