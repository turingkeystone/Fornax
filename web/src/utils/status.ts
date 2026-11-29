// 状态颜色/标签约定（F16 规格 §6）。未知值一律 info + 原值（fail-safe）。

export type TagType = 'primary' | 'success' | 'warning' | 'info' | 'danger'

export interface StatusDisplay {
  label: string
  type: TagType
}

type StatusMap = Record<string, StatusDisplay>

const NODE_MGMT: StatusMap = {
  ready: { label: '就绪', type: 'success' },
  degraded: { label: '降级', type: 'warning' },
  syncing: { label: '同步中', type: 'warning' },
  connecting: { label: '连接中', type: 'info' },
  offline: { label: '离线', type: 'info' },
  disabled: { label: '禁用', type: 'danger' },
}

const CONNECTION: StatusMap = {
  online: { label: '在线', type: 'success' },
  connecting: { label: '连接中', type: 'warning' },
  offline: { label: '离线', type: 'info' },
}

const SYNC: StatusMap = {
  synced: { label: '已同步', type: 'success' },
  syncing: { label: '同步中', type: 'warning' },
  unknown: { label: '未知', type: 'info' },
  failed: { label: '同步失败', type: 'danger' },
}

const RECONCILE: StatusMap = {
  ready: { label: '就绪', type: 'success' },
  idle: { label: '空闲', type: 'info' },
  receipts: { label: '恢复回执', type: 'warning' },
  verify: { label: '核验状态', type: 'warning' },
  ssh_apply: { label: '应用授权', type: 'warning' },
  failed: { label: '核对失败', type: 'danger' },
}

const LIFECYCLE: StatusMap = {
  running: { label: '运行中', type: 'success' },
  stopped: { label: '已停机', type: 'info' },
  pending: { label: '待创建', type: 'info' },
  creating: { label: '创建中', type: 'warning' },
  rebuilding: { label: '重建中', type: 'warning' },
  deleting: { label: '删除中', type: 'warning' },
  failed: { label: '失败', type: 'danger' },
  deleted: { label: '已删除', type: 'info' },
}

const VOLUME_STATE: StatusMap = {
  available: { label: '可用', type: 'success' },
  attached: { label: '已关联', type: 'primary' },
  pending: { label: '待创建', type: 'info' },
  creating: { label: '创建中', type: 'warning' },
  attaching: { label: '关联中', type: 'warning' },
  detaching: { label: '解除中', type: 'warning' },
  resizing: { label: '调整中', type: 'warning' },
  deleting: { label: '删除中', type: 'warning' },
  failed: { label: '失败', type: 'danger' },
  deleted: { label: '已删除', type: 'info' },
}

const JOB_STATUS: StatusMap = {
  queued: { label: '排队中', type: 'info' },
  claimed: { label: '已领取', type: 'info' },
  dispatched: { label: '已分发', type: 'warning' },
  running: { label: '执行中', type: 'warning' },
  succeeded: { label: '成功', type: 'success' },
  failed: { label: '失败', type: 'danger' },
  cancelled: { label: '已取消', type: 'info' },
  pending_verification: { label: '待核对', type: 'danger' },
}

const DRIFT_STATUS: StatusMap = {
  open: { label: '待处理', type: 'warning' },
  resolved: { label: '已处理', type: 'success' },
}

const CERT_STATUS: StatusMap = {
  active: { label: '有效', type: 'success' },
  revoked: { label: '已撤销', type: 'danger' },
  superseded: { label: '已替换', type: 'info' },
  expired: { label: '已过期', type: 'info' },
}

const KEY_STATUS: StatusMap = {
  active: { label: '有效', type: 'success' },
  revoked: { label: '已撤销', type: 'info' },
}

const ALERT_STATUS: StatusMap = {
  firing: { label: '触发中', type: 'danger' },
  acknowledged: { label: '已确认', type: 'warning' },
  resolved: { label: '已恢复', type: 'success' },
}

const AUDIT_AUTH_RESULT: StatusMap = {
  allowed: { label: '获准', type: 'success' },
  denied: { label: '拒绝', type: 'danger' },
  not_applicable: { label: '不适用', type: 'info' },
}

export const JOB_KIND_LABELS: Record<string, string> = {
  instance_create: '创建实例',
  instance_delete: '删除实例',
  instance_power: '实例启停',
  instance_rebuild: '重建实例',
  instance_resize: '实例资源调整',
  volume_create: '创建卷',
  volume_delete: '删除卷',
  volume_resize: '卷容量调整',
  gpu_assign: 'GPU 附加',
  gpu_unassign: 'GPU 移除',
  drift_restore: '漂移恢复',
  ssh_apply: 'SSH 快照应用',
}

export const RESOURCE_KIND_LABELS: Record<string, string> = {
  instance: '实例',
  volume: '数据卷',
  project: 'Project',
  node: '节点',
}

function lookup(map: StatusMap, value: string | null | undefined): StatusDisplay {
  if (!value) return { label: '—', type: 'info' }
  return map[value] ?? { label: value, type: 'info' }
}

export const nodeMgmtDisplay = (v: string | null | undefined) => lookup(NODE_MGMT, v)
export const connectionDisplay = (v: string | null | undefined) => lookup(CONNECTION, v)
export const syncDisplay = (v: string | null | undefined) => lookup(SYNC, v)
export const reconcileDisplay = (v: string | null | undefined) => lookup(RECONCILE, v)
export const lifecycleDisplay = (v: string | null | undefined) => lookup(LIFECYCLE, v)
export const volumeStateDisplay = (v: string | null | undefined) => lookup(VOLUME_STATE, v)
export const jobStatusDisplay = (v: string | null | undefined) => lookup(JOB_STATUS, v)
export const driftStatusDisplay = (v: string | null | undefined) => lookup(DRIFT_STATUS, v)
export const certStatusDisplay = (v: string | null | undefined) => lookup(CERT_STATUS, v)
export const keyStatusDisplay = (v: string | null | undefined) => lookup(KEY_STATUS, v)
export const alertStatusDisplay = (v: string | null | undefined) => lookup(ALERT_STATUS, v)
export const auditAuthResultDisplay = (v: string | null | undefined) => lookup(AUDIT_AUTH_RESULT, v)

/** 审计动作 → 中文（F18，权威语义见 docs/specs/F18-observability.md 审计清单）。 */
export const AUDIT_ACTION_LABELS: Record<string, string> = {
  node_register: '登记节点',
  node_enable: '启用节点',
  node_disable: '禁用节点',
  jwt_key_rotate: '轮换 JWT Key',
  cert_revoke: '撤销证书',
  recovery_approve: '批准恢复',
  node_enroll: '节点注册',
  node_recover: '节点恢复',
  node_renew: '证书续期',
  grant_create: '授予权限',
  grant_role: '角色批量授予',
  grant_revoke: '撤销授权',
  job_accept: '接收任务',
  job_result: '任务结果',
  job_resolve: '任务核对明确',
  job_cancel_or_verify: '任务取消/转核对',
  node_offline_handling: '节点离线处理',
  drift_resolve: '漂移处理',
}

export function auditActionLabel(action: string): string {
  return AUDIT_ACTION_LABELS[action] ?? action
}

/** 指标类型 → 中文（F18）。 */
export const METRIC_TYPE_LABELS: Record<string, string> = {
  cpu_pressure: 'CPU 压力',
  memory_pressure: '内存压力',
  io_pressure: 'I/O 压力',
  memory: '内存',
  oom: 'OOM',
  storage_pool: '存储池',
  gpu: 'GPU',
}

export function metricTypeLabel(kind: string): string {
  return METRIC_TYPE_LABELS[kind] ?? kind
}

export function jobKindLabel(kind: string): string {
  return JOB_KIND_LABELS[kind] ?? kind
}

export function resourceKindLabel(kind: string): string {
  return RESOURCE_KIND_LABELS[kind] ?? kind
}

export function sshReadyDisplay(ready: boolean): StatusDisplay {
  return ready ? { label: 'SSH 就绪', type: 'success' } : { label: 'SSH 未就绪', type: 'warning' }
}

export function exclusiveDisplay(exclusive: boolean): StatusDisplay {
  return exclusive ? { label: '独占', type: 'warning' } : { label: '共享', type: 'info' }
}

/** 应用健康（M6）：无报告（undefined）→ 未知 info，不伪造「不健康」；仅 false 为不健康。 */
export function appHealthDisplay(healthy: boolean | undefined): StatusDisplay {
  if (healthy === undefined) return { label: '未知', type: 'info' }
  return healthy ? { label: '健康', type: 'success' } : { label: '不健康', type: 'danger' }
}

/** 依赖组件健康（M6）：同应用健康 fail-safe 约定。 */
export function componentHealthDisplay(name: string, healthy: boolean | undefined): StatusDisplay {
  if (healthy === undefined) return { label: `${name} 未知`, type: 'info' }
  return healthy ? { label: `${name} 健康`, type: 'success' } : { label: `${name} 不健康`, type: 'danger' }
}

/** 任务是否处于未决态（锁保留，资源新操作会被冲突拒绝）。 */
export function isJobPending(status: string): boolean {
  return ['queued', 'claimed', 'dispatched', 'running', 'pending_verification'].includes(status)
}

/** 漂移记录两侧配置快照：平台记录 / 节点当前（字段名不直接进界面）。 */
export function driftSnapshots(record: { desired_snapshot?: unknown; actual_snapshot?: unknown } | null): {
  platform: unknown
  node: unknown
} {
  return { platform: record?.desired_snapshot ?? null, node: record?.actual_snapshot ?? null }
}
