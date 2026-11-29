<script setup lang="ts">
// 授权管理（admin，F04）：作用域 × 权限单条授予 / 实例角色模板 / 精确撤销。
// 撤销即时生效（后端实时读库）；用户目录已由 F16-fix 补齐（GET /api/users）；
// 目标 ID（Project/实例）仍手动输入 UUID（无目标目录端点）。
import { computed, onMounted, reactive, ref } from 'vue'
import {
  ElAlert,
  ElButton,
  ElCard,
  ElDialog,
  ElForm,
  ElFormItem,
  ElInput,
  ElMessage,
  ElOption,
  ElPopconfirm,
  ElRadioButton,
  ElRadioGroup,
  ElSelect,
  ElTable,
  ElTableColumn,
} from 'element-plus'
import { storeToRefs } from 'pinia'
import { useGrantsStore } from '@/stores/grants'
import { useCatalogStore } from '@/stores/catalog'
import { ApiError } from '@/api/errors'
import { asApiError } from '@/stores/async'
import type { Grant, GrantScope, RoleTemplate } from '@/api/types'
import { formatTime, isUuid, shortId } from '@/utils/format'
import ErrorAlert from '@/components/ErrorAlert.vue'
import PageHeader from '@/components/PageHeader.vue'

const grants = useGrantsStore()
const catalog = useCatalogStore()
const { list, filterUserId, filterScope, filterTargetId } = storeToRefs(grants)

const createVisible = ref(false)
const createBusy = ref(false)
const actionError = ref<ApiError | null>(null)

const form = reactive({
  mode: 'permission' as 'permission' | 'role',
  userId: '',
  scope: 'instance' as GrantScope,
  targetId: '',
  permission: 'view',
  role: 'viewer' as RoleTemplate,
})

const SCOPE_LABELS: Record<GrantScope, string> = {
  platform: '平台',
  project: 'Project',
  instance: '实例',
}

// 权限标识 → 中文（原始标识作次要文本保留，供精确核对）。
const PERMISSION_LABELS: Record<string, string> = {
  platform_admin: '平台管理',
  view: '查看',
  instance_create: '创建实例',
  volume_manage: '卷管理',
  ssh: 'SSH 接入',
  power: '启停/重启/重建',
  resize: '资源调整（含 GPU 附加/移除）',
  instance_delete: '删除实例',
}

function permissionLabel(permission: string): string {
  return PERMISSION_LABELS[permission] ?? permission
}

const PERMISSION_OPTIONS: Record<GrantScope, { value: string; label: string }[]> = {
  platform: [{ value: 'platform_admin', label: '平台管理（platform_admin）' }],
  project: [
    { value: 'view', label: '查看（view，只读可见性）' },
    { value: 'instance_create', label: '创建实例（instance_create，单独授予）' },
    { value: 'volume_manage', label: '卷管理（volume_manage，单独授予）' },
  ],
  instance: [
    { value: 'view', label: '查看（view）' },
    { value: 'ssh', label: 'SSH 接入（ssh）' },
    { value: 'power', label: '启停/重启/重建（power）' },
    { value: 'resize', label: '资源调整，含 GPU 附加/移除（resize）' },
    { value: 'instance_delete', label: '删除实例（instance_delete，单独授予）' },
  ],
}

const ROLE_OPTIONS: { value: RoleTemplate; label: string }[] = [
  { value: 'viewer', label: '只读（viewer）：查看' },
  { value: 'operator', label: '运维（operator）：查看 + SSH 接入 + 启停' },
  { value: 'manager', label: '管理（manager）：查看 + SSH 接入 + 启停 + 资源调整' },
]

const permissionOptions = computed(() => PERMISSION_OPTIONS[form.scope])
const userOptions = computed(() => catalog.users.data ?? [])

const formValid = computed(() => {
  if (!isUuid(form.userId)) return false
  if (form.scope !== 'platform' && !isUuid(form.targetId)) return false
  if (form.mode === 'role' && form.scope !== 'instance') return false
  return true
})

onMounted(() => {
  void grants.fetchList()
  void catalog.fetchUsers()
})

function onScopeChange() {
  form.permission = PERMISSION_OPTIONS[form.scope][0].value
  if (form.scope === 'platform') form.targetId = ''
  if (form.scope !== 'instance') form.mode = 'permission'
}

function openCreate() {
  form.mode = 'permission'
  form.userId = ''
  form.scope = 'instance'
  form.targetId = ''
  form.permission = 'view'
  form.role = 'viewer'
  actionError.value = null
  createVisible.value = true
}

async function doCreate() {
  createBusy.value = true
  actionError.value = null
  try {
    if (form.mode === 'role') {
      await grants.grantRole(form.userId, form.targetId, form.role)
    } else {
      await grants.grant({
        user_id: form.userId,
        scope: form.scope,
        ...(form.scope !== 'platform' ? { target_id: form.targetId } : {}),
        permission: form.permission,
      })
    }
    createVisible.value = false
    ElMessage.success('已授予（重复授予不会产生多条记录）')
  } catch (err) {
    actionError.value = asApiError(err)
  } finally {
    createBusy.value = false
  }
}

async function doRevoke(row: Grant) {
  actionError.value = null
  try {
    await grants.revoke({
      user_id: row.user_id,
      scope: row.scope,
      permission: row.permission,
      ...(row.target_id ? { target_id: row.target_id } : {}),
    })
    ElMessage.success('已撤销，即时生效')
  } catch (err) {
    actionError.value = asApiError(err)
  }
}
</script>

<template>
  <div class="list-view">
    <PageHeader
      title="授权管理"
      description="为用户授予平台、Project 或实例的查看、操作与管理权限，撤销立即生效。"
    >
      <ElInput
        v-model="filterUserId"
        placeholder="用户 UUID"
        clearable
        size="small"
        class="filter-input"
        @change="grants.fetchList()"
      />
      <ElSelect
        v-model="filterScope"
        placeholder="作用域"
        clearable
        size="small"
        class="filter-scope"
        @change="grants.fetchList()"
      >
        <ElOption
          v-for="(label, value) in SCOPE_LABELS"
          :key="value"
          :label="label"
          :value="value"
        />
      </ElSelect>
      <ElInput
        v-model="filterTargetId"
        placeholder="目标 UUID"
        clearable
        size="small"
        class="filter-input"
        @change="grants.fetchList()"
      />
      <ElButton
        size="small"
        @click="grants.fetchList()"
      >
        刷新
      </ElButton>
      <ElButton
        type="primary"
        size="small"
        @click="openCreate"
      >
        授予
      </ElButton>
    </PageHeader>

    <ElCard class="list-card">
      <ErrorAlert :error="actionError ?? list.error" />
      <ElAlert
        type="info"
        :closable="false"
        show-icon
        title="角色模板只是预设的权限组合（仅实例目标）；创建、删除、卷管理需要单独授予。撤销立即生效；SSH 授权变化会立即同步到节点。"
        class="grants-alert"
      />

      <ElTable
        height="100%"
        v-loading="list.loading"
        :data="list.data ?? []"
        empty-text="暂无授权记录"
      >
        <ElTableColumn
          label="用户"
          min-width="130"
        >
          <template #default="{ row }">
            {{ shortId(row.user_id, 12) }}
          </template>
        </ElTableColumn>
        <ElTableColumn
          label="作用域"
          width="90"
        >
          <template #default="{ row }">
            {{ SCOPE_LABELS[row.scope as GrantScope] ?? row.scope }}
          </template>
        </ElTableColumn>
        <ElTableColumn
          label="目标"
          min-width="130"
        >
          <template #default="{ row }">
            {{ row.target_id ? shortId(row.target_id, 12) : '（平台）' }}
          </template>
        </ElTableColumn>
        <ElTableColumn
          label="权限"
          width="200"
        >
          <template #default="{ row }">
            {{ permissionLabel(row.permission) }}
            <span class="raw-value">{{ row.permission }}</span>
          </template>
        </ElTableColumn>
        <ElTableColumn
          label="授予时间"
          width="170"
        >
          <template #default="{ row }">
            {{ formatTime(row.created_at) }}
          </template>
        </ElTableColumn>
        <ElTableColumn
          label="操作"
          width="90"
        >
          <template #default="{ row }">
            <ElPopconfirm
              title="精确撤销该条授权？即时生效。"
              @confirm="doRevoke(row as Grant)"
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
          </template>
        </ElTableColumn>
      </ElTable>

      <ElDialog
        append-to-body
        v-model="createVisible"
        title="授予权限"
        width="540px"
      >
        <ErrorAlert :error="actionError" />
        <ElForm label-width="100px">
          <ElFormItem label="授予方式">
            <ElRadioGroup
              v-model="form.mode"
              :disabled="form.scope !== 'instance'"
            >
              <ElRadioButton value="permission">
                单项权限
              </ElRadioButton>
              <ElRadioButton value="role">
                角色模板（仅实例）
              </ElRadioButton>
            </ElRadioGroup>
          </ElFormItem>
          <ElFormItem label="用户">
            <ElSelect
              v-model="form.userId"
              filterable
              allow-create
              default-first-option
              placeholder="选择或输入用户 UUID"
              class="wide"
            >
              <ElOption
                v-for="u in userOptions"
                :key="u.id"
                :label="`${u.username}（${shortId(u.id, 12)}）`"
                :value="u.id"
              />
            </ElSelect>
          </ElFormItem>
          <ElFormItem label="作用域">
            <ElSelect
              v-model="form.scope"
              class="wide"
              @change="onScopeChange"
            >
              <ElOption
                v-for="(label, value) in SCOPE_LABELS"
                :key="value"
                :label="label"
                :value="value"
              />
            </ElSelect>
          </ElFormItem>
          <ElFormItem
            v-if="form.scope !== 'platform'"
            label="目标 ID"
          >
            <ElInput
              v-model="form.targetId"
              placeholder="Project / 实例 UUID"
            />
          </ElFormItem>
          <ElFormItem
            v-if="form.mode === 'permission'"
            label="权限"
          >
            <ElSelect
              v-model="form.permission"
              class="wide"
            >
              <ElOption
                v-for="opt in permissionOptions"
                :key="opt.value"
                :label="opt.label"
                :value="opt.value"
              />
            </ElSelect>
          </ElFormItem>
          <ElFormItem
            v-else
            label="角色模板"
          >
            <ElSelect
              v-model="form.role"
              class="wide"
            >
              <ElOption
                v-for="opt in ROLE_OPTIONS"
                :key="opt.value"
                :label="opt.label"
                :value="opt.value"
              />
            </ElSelect>
          </ElFormItem>
        </ElForm>
        <template #footer>
          <ElButton @click="createVisible = false">
            取消
          </ElButton>
          <ElButton
            type="primary"
            :disabled="!formValid"
            :loading="createBusy"
            @click="doCreate"
          >
            授予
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
.filter-input {
  width: 180px;
}
.filter-scope {
  width: 120px;
}
.grants-alert {
  margin-bottom: 12px;
}
.raw-value {
  margin-left: 6px;
  color: var(--fx-text-3);
  font-size: var(--fx-text-xs);
  font-family: var(--fx-font-mono);
}
.wide {
  width: 100%;
}
</style>
