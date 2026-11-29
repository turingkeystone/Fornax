// 统一错误模型（F03/F05/F09/F13/F15）：{"error":{"code","message","reason"?,"conflict_keys"?}}。
// 原因码字典把稳定 reason 译为中文；未知码原样展示（不臆造语义）。

export class ApiError extends Error {
  readonly status: number
  readonly code: string
  readonly reason?: string
  readonly conflictKeys: string[]

  constructor(status: number, code: string, message: string, reason?: string, conflictKeys: string[] = []) {
    super(message)
    this.name = 'ApiError'
    this.status = status
    this.code = code
    this.reason = reason
    this.conflictKeys = conflictKeys
  }

  /** 契约缺口：后端对未注册 /api/* 路径返回 501 not_implemented（F03 占位）。 */
  get isGap(): boolean {
    return this.status === 501 && this.code === 'not_implemented'
  }

  get isUnauthorized(): boolean {
    return this.status === 401
  }
}

/** 从响应体解析统一错误；body 非法时按 HTTP 状态兜底。 */
export function parseApiError(status: number, body: unknown): ApiError {
  const err = (body as { error?: unknown } | null)?.error
  if (err && typeof err === 'object') {
    const e = err as Record<string, unknown>
    const code = typeof e.code === 'string' ? e.code : `http_${status}`
    const message = typeof e.message === 'string' ? e.message : defaultMessage(status)
    const reason = typeof e.reason === 'string' ? e.reason : undefined
    const keys = Array.isArray(e.conflict_keys) ? e.conflict_keys.filter((k): k is string => typeof k === 'string') : []
    return new ApiError(status, code, message, reason, keys)
  }
  return new ApiError(status, `http_${status}`, defaultMessage(status))
}

function defaultMessage(status: number): string {
  if (status === 0) return '网络请求失败'
  if (status === 401) return '未认证或会话已失效'
  if (status === 403) return '无此操作权限'
  if (status === 404) return '目标不存在'
  if (status === 409) return '操作冲突'
  if (status === 501) return '接口尚未提供'
  if (status >= 500) return '服务端内部错误'
  return `请求失败（HTTP ${status}）`
}

/** 稳定原因码 → 中文（权威语义见 F05 §2 / F09 §3/§6 / F13 / F15 §5/§9）。 */
export const REASON_LABELS: Record<string, string> = {
  // F05 受理矩阵
  invalid_name: '名称非法（字母开头，字母/数字/连字符，1–63 字符）',
  invalid_image: '镜像参数非法',
  invalid_root_disk: '根盘容量非法',
  invalid_cpu_limit: 'CPU 上限非法',
  invalid_memory_limit: '内存上限非法',
  invalid_project_id: '请选择目标 Project',
  invalid_pool_id: '请选择存储池',
  invalid_size: '容量非法',
  invalid_limit: '资源上限非法',
  invalid_action: '未知动作',
  no_change: '没有变更项',
  image_source_not_found: '镜像来源不存在',
  image_not_trusted: '镜像来源未启用（不受信任）',
  node_architecture_unknown: '节点架构未知',
  node_capabilities_invalid: '节点能力记录非法',
  architecture_mismatch: '镜像架构与节点不一致',
  volume_not_found: '所选卷不存在',
  volume_project_mismatch: '所选卷不属于目标 Project/节点',
  volume_attached: '卷已关联实例',
  volume_not_available: '卷未创建完成',
  volume_state_invalid: '卷当前状态不允许该操作',
  pool_not_found: '存储池不存在',
  pool_node_mismatch: '存储池不属于目标节点',
  pool_not_granted: '存储池不在 Project 获准清单内',
  no_default_root_pool: '节点未登记默认根盘池',
  instance_limit: 'Project 容器数量已达上限',
  instance_state_invalid: '实例当前状态不允许该操作',
  instance_not_stopped: '实例须停机（磁盘调整/重建）',
  no_image_record: '平台记录缺少原镜像信息，无法重建',
  desired_config_invalid: '平台记录的配置无效',
  gpu_not_found: 'GPU 不存在',
  gpu_node_mismatch: 'GPU 不属于实例所在节点',
  gpu_already_assigned: 'GPU 已附加到该实例',
  gpu_exclusive: '独占 GPU 已分配给其他实例',
  gpu_exclusive_conflict: '独占设置冲突：有效分配多于一个，须先处理分配',
  gpu_not_assigned: '该实例未附加此 GPU',
  resource_locked: '资源被未决任务锁定',
  // F09 写入接受判定
  node_disabled: '节点已禁用',
  node_offline: '节点离线',
  node_connecting: '节点连接中',
  heartbeat_expired: '节点心跳超时',
  node_syncing: '节点同步中',
  sync_failed: '节点同步失败',
  reconcile_pending: '节点数据核对未完成',
  app_unhealthy: '节点应用不健康',
  component_unknown: '依赖组件无健康报告',
  component_unhealthy: '依赖组件不健康',
  unknown_operation: '未知操作',
  node_unavailable: '节点不可用',
  // F09 漂移
  drift_resolved: '漂移已处理',
  resource_deleted: '资源已删除',
  actual_snapshot_invalid: '节点配置快照缺失或无效',
  invalid_resolution: '处理方式无效',
  invalid_status_filter: '状态过滤参数非法',
  // F15
  key_exists: '公钥指纹已登记（含已撤销/他人同材料）',
  invalid_public_key: '公钥非法',
  invalid_host: '主机地址非法',
  invalid_port: '端口非法',
  // F04
  no_grant: '无授权',
  target_not_found: '目标不存在',
  scope_mismatch: '作用域不符',
  // SSH 就绪原因（F15 §5）
  instance_not_created: '实例创建尚未完成',
  instance_deleted: '实例已删除',
  host_key_missing: '实例 Host Key 未登记',
  address_missing: '实例 SSH 地址未登记',
  account_missing: 'Linux 账户映射缺失',
  node_endpoint_missing: '节点 Warpgate 入口未登记',
  no_ssh_grant: '无有效 SSH 授权',
  snapshot_not_generated: 'SSH 授权快照未生成',
  ssh_never_valid: '节点首次有效授权尚未生效',
  snapshot_not_applied: '最新 SSH 授权尚未被节点应用',
  target_not_in_snapshot: '实例不在当前 SSH 授权名单内',
}

export function reasonLabel(reason: string): string {
  return REASON_LABELS[reason] ?? reason
}

/** 错误码 → 中文兜底（后端 message 优先，此表仅用于无 message 场景）。 */
export const CODE_LABELS: Record<string, string> = {
  unauthenticated: '未认证',
  csrf_origin_mismatch: '跨站请求被拒绝',
  forbidden: '无权限',
  not_found: '不存在',
  invalid_request: '请求非法',
  invalid_target: '目标类型不符',
  node_unavailable: '节点不可用',
  precondition_failed: '前置条件不满足',
  resource_conflict: '资源冲突',
  quota_exceeded: '配额超限',
  invalid_transition: '状态不允许',
  not_implemented: '接口尚未提供',
  internal_error: '内部错误',
  network_error: '网络错误',
  invalid_response: '响应格式非法',
}
