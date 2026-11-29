<script setup lang="ts">
// 我的 SSH 公钥（F15 自助 API）：登记/撤销即时触发快照刷新。
// 指纹全局唯一（含已撤销/他人同材料 → 409）；撤销后同材料不可再登记。
import { onMounted, ref } from 'vue'
import {
  ElAlert,
  ElButton,
  ElCard,
  ElDialog,
  ElForm,
  ElFormItem,
  ElInput,
  ElMessage,
  ElPopconfirm,
  ElTable,
  ElTableColumn,
} from 'element-plus'
import { useSSHStore } from '@/stores/ssh'
import { ApiError } from '@/api/errors'
import { asApiError } from '@/stores/async'
import { keyStatusDisplay } from '@/utils/status'
import { formatTime } from '@/utils/format'
import StatusTag from '@/components/StatusTag.vue'
import ErrorAlert from '@/components/ErrorAlert.vue'
import PageHeader from '@/components/PageHeader.vue'
import EmptyState from '@/components/EmptyState.vue'

const ssh = useSSHStore()
const addVisible = ref(false)
const publicKey = ref('')
const comment = ref('')
const addBusy = ref(false)
const actionError = ref<ApiError | null>(null)

onMounted(() => ssh.fetchMyKeys())

async function doAdd() {
  addBusy.value = true
  actionError.value = null
  try {
    await ssh.addKey(publicKey.value.trim(), comment.value.trim() || undefined)
    addVisible.value = false
    publicKey.value = ''
    comment.value = ''
    ElMessage.success('公钥已登记，节点的 SSH 授权正在更新')
  } catch (err) {
    actionError.value = asApiError(err)
  } finally {
    addBusy.value = false
  }
}

async function doRevoke(id: string) {
  actionError.value = null
  try {
    await ssh.revokeKey(id)
    ElMessage.success('公钥已撤销，节点的 SSH 授权正在更新')
  } catch (err) {
    actionError.value = asApiError(err)
  }
}
</script>

<template>
  <div class="list-view">
    <PageHeader
      title="我的 SSH 公钥"
      description="登记用于 SSH 登录实例的公钥，私钥保留在您自己的电脑上。"
    >
      <ElButton
        size="small"
        @click="ssh.fetchMyKeys()"
      >
        刷新
      </ElButton>
      <ElButton
        type="primary"
        size="small"
        @click="addVisible = true"
      >
        登记公钥
      </ElButton>
    </PageHeader>

    <ElCard class="list-card">
      <ErrorAlert :error="actionError ?? ssh.myKeys.error" />
      <ElAlert
        type="info"
        :closable="false"
        show-icon
        title="登记或撤销后，平台会立即更新节点的 SSH 授权；离线节点在恢复连接后生效。"
        class="keys-alert"
      />

      <ElTable
        height="100%"
        v-loading="ssh.myKeys.loading"
        :data="ssh.myKeys.data ?? []"
      >
        <template #empty>
          <EmptyState description="还没有登记公钥">
            <ElButton
              type="primary"
              size="small"
              @click="addVisible = true"
            >
              登记公钥
            </ElButton>
          </EmptyState>
        </template>
        <ElTableColumn
          label="备注"
          min-width="120"
        >
          <template #default="{ row }">
            {{ row.comment || '—' }}
          </template>
        </ElTableColumn>
        <ElTableColumn
          label="指纹（SHA256）"
          min-width="280"
          show-overflow-tooltip
        >
          <template #default="{ row }">
            {{ row.fingerprint_sha256 }}
          </template>
        </ElTableColumn>
        <ElTableColumn
          label="状态"
          width="90"
        >
          <template #default="{ row }">
            <StatusTag :display="keyStatusDisplay(row.status)" />
          </template>
        </ElTableColumn>
        <ElTableColumn
          label="登记时间"
          width="170"
        >
          <template #default="{ row }">
            {{ formatTime(row.created_at) }}
          </template>
        </ElTableColumn>
        <ElTableColumn
          label="撤销时间"
          width="170"
        >
          <template #default="{ row }">
            {{ formatTime(row.revoked_at) }}
          </template>
        </ElTableColumn>
        <ElTableColumn
          label="操作"
          width="90"
        >
          <template #default="{ row }">
            <ElPopconfirm
              v-if="row.status === 'active'"
              title="撤销该公钥？节点应用更新后，这把密钥将无法再登录，且同一把密钥不能重新登记。"
              @confirm="doRevoke(row.id)"
            >
              <template #reference>
                <ElButton
                  link
                  type="danger"
                  size="small"
                >
                  撤销
                </ElButton>
              </template>
            </ElPopconfirm>
            <span v-else>—</span>
          </template>
        </ElTableColumn>
      </ElTable>

      <ElDialog
        append-to-body
        v-model="addVisible"
        title="登记 SSH 公钥"
        width="560px"
      >
        <ErrorAlert :error="actionError" />
        <ElForm label-width="90px">
          <ElFormItem label="公钥">
            <ElInput
              v-model="publicKey"
              type="textarea"
              :rows="4"
              placeholder="单行 <类型> <base64> [注释]，如 ssh-ed25519 AAAA… user@host"
            />
          </ElFormItem>
          <ElFormItem label="备注">
            <ElInput
              v-model="comment"
              maxlength="128"
              placeholder="可选，≤128 字符"
            />
          </ElFormItem>
        </ElForm>
        <ElAlert
          type="info"
          :closable="false"
          show-icon
          title="支持 ssh-ed25519 / ssh-rsa / ecdsa-sha2-nistp256/384/521 / sk-* 类型；不支持 ssh-dss 与带 options 前缀的密钥。同一把密钥全平台只能登记一次。"
        />
        <template #footer>
          <ElButton @click="addVisible = false">
            取消
          </ElButton>
          <ElButton
            type="primary"
            :loading="addBusy"
            :disabled="!publicKey.trim()"
            @click="doAdd"
          >
            登记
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
.keys-alert {
  margin-bottom: 12px;
}
</style>
