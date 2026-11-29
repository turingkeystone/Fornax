// API DTO 类型。既有端点字段以仓库后端 JSON 声明为准（F03/F04/F05/F07/F09/F13/F15）；
// 标注「期望契约」的为 F16 规格 §3.2 契约缺口端点，后端补全时裁定对齐。

// --- 会话与权限（F03/F04） ---

export interface SessionMe {
  user_id: string
  username: string
  session_expires_at: string
}

export type ProjectPermission = 'view' | 'instance_create' | 'volume_manage'
export type InstancePermission = 'view' | 'ssh' | 'power' | 'resize' | 'instance_delete'

export interface ProjectPermissions {
  project_id: string
  permissions: ProjectPermission[]
}

export interface InstancePermissions {
  instance_id: string
  project_id: string
  permissions: InstancePermission[]
}

export interface PermissionsSummary {
  platform_admin: boolean
  projects: ProjectPermissions[]
  instances: InstancePermissions[]
}

// --- 授权管理（F04） ---

export type GrantScope = 'platform' | 'project' | 'instance'
export type RoleTemplate = 'viewer' | 'operator' | 'manager'

export interface Grant {
  id: string
  user_id: string
  scope: GrantScope
  target_id: string | null
  permission: string
  granted_by: string | null
  created_at: string
}

// --- 节点（F07/F09） ---

export interface NodeInfo {
  id: string
  name: string
  state: 'enabled' | 'disabled'
  connection_status: 'offline' | 'connecting' | 'online'
  sync_status: 'unknown' | 'syncing' | 'synced' | 'failed'
  capabilities: unknown
  connection_generation: number
  last_seen_at: string | null
  last_observed_at: string | null
  created_at: string
  updated_at: string
}

/** 节点登记一次性配置包（F07，仅登记/轮换时返回，绝不持久化到前端存储）。 */
export interface NodeConfigPackage {
  node_id: string
  controller_addr: string
  ca_cert_pem: string
  jwt_key_b64: string
}

export type MgmtState = 'offline' | 'connecting' | 'syncing' | 'ready' | 'degraded' | 'disabled'
export type ReconcileStatus = 'idle' | 'receipts' | 'verify' | 'ssh_apply' | 'ready' | 'failed'

export interface NodeStatus {
  node_id: string
  name: string
  state: string
  mgmt_state: MgmtState
  connection_status: string
  sync_status: string
  reconcile_status: ReconcileStatus
  connection_generation: number
  capabilities: unknown
  health_summary: unknown
  last_seen_at: string | null
  last_observed_at: string | null
  updated_at: string
}

export interface NodeCertificate {
  serial_number: string
  fingerprint_sha256: string
  kind: string
  subject: string
  status: 'active' | 'revoked' | 'superseded' | 'expired'
  not_before: string
  not_after: string
  issued_at: string
  revocation_reason: string | null
  revoked_at: string | null
}

// --- 存储池 / GPU（F13） ---

export interface StoragePool {
  id: string
  node_id: string
  name: string
  driver: string
  total_bytes: number | null
  used_bytes: number | null
  available_bytes: number | null
  is_default_root: boolean
  observed_at: string | null
}

export interface GPUInfo {
  id: string
  node_id: string
  device_id: string
  pci_address: string | null
  exclusive: boolean
  observed_state: unknown
  observed_at: string | null
}

// --- 漂移（F09） ---

export type DriftResolution = 'adopt_actual' | 'restore_desired'

export interface DriftRecord {
  id: string
  node_id: string
  resource_kind: string
  resource_id: string
  /** 资源归属 Project（instance/volume；处置门控直接判定用，M4）。缺失时 fail-closed。 */
  project_id?: string | null
  desired_snapshot: unknown
  actual_snapshot: unknown
  detected_at: string
  status: 'open' | 'resolved'
  resolution: DriftResolution | null
  resolved_by: string | null
  resolved_at: string | null
  resolution_job_id: string | null
}

// --- 任务（F05） ---

export type JobStatus =
  | 'queued'
  | 'claimed'
  | 'dispatched'
  | 'running'
  | 'succeeded'
  | 'failed'
  | 'cancelled'
  | 'pending_verification'

export interface Job {
  id: string
  kind: string
  node_id: string | null
  target_kind: string
  target_id: string | null
  actor_id: string | null
  status: JobStatus
  params: unknown
  desired_changes: unknown
  result?: unknown
  error: string | null
  attempts: number
  created_at: string
  updated_at: string
  started_at: string | null
  finished_at: string | null
}

export interface JobLock {
  resource_key: string
  acquired_at: string
  released_at: string | null
}

export interface JobReceipt {
  connection_generation: number
  payload: unknown
  received_at: string
  persisted_at: string
}

export interface JobDetail {
  job: Job
  locks: JobLock[]
  receipts: JobReceipt[]
}

export interface JobSubmitResult {
  job: Job
  replayed: boolean
}

export interface JobListFilter {
  status?: JobStatus
  node_id?: string
  target_kind?: string
  target_id?: string
  actor_id?: string
  limit?: number
  offset?: number
}

// --- SSH（F15） ---

export interface SSHConnectionInfo {
  host: string
  port: number
  username: string
  target_name: string
}

export interface InstanceSSHInfo {
  instance_id: string
  node_id: string
  lifecycle_state: string
  ready: boolean
  reasons: string[]
  desired_version: number
  applied_version: number | null
  connection: SSHConnectionInfo | null
}

export interface NodeSSHStatus {
  node_id: string
  desired_version: number
  applied_version: number | null
  last_valid_version: number | null
}

export interface UserSSHKey {
  id: string
  public_key: string
  fingerprint_sha256: string
  comment: string
  status: 'active' | 'revoked'
  created_at: string
  revoked_at: string | null
}

// --- 实例期望配置（F05 jobs.InstanceDesiredConfig） ---

export interface ImageRef {
  source_id: string
  fingerprint: string
  architecture: string
}

export interface RootDiskConfig {
  pool_id?: string | null
  size_bytes: number
}

export interface AccountMapping {
  username: string
  uid: number
  gid: number
}

export interface InstanceDesiredConfig {
  image?: ImageRef | null
  cpu_limit?: number | null
  memory_limit_bytes?: number | null
  root_disk?: RootDiskConfig | null
  account?: AccountMapping | null
}

// --- 实例 / 卷 / Project / 镜像（期望契约，F16 规格 §3.2/§8） ---

export interface InstanceGPUAssignment {
  gpu_id: string
  device_id: string
  pci_address: string | null
  state: string
  assigned_at: string
}

export interface InstanceInfo {
  id: string
  project_id: string
  node_id: string
  name: string
  lifecycle_state: string
  desired_config: InstanceDesiredConfig
  observed_state: unknown
  observed_at: string | null
  config_version: number
  ssh_address: string | null
  created_job_id: string | null
  created_at: string
  updated_at: string
  gpus: InstanceGPUAssignment[]
}

export interface VolumeInfo {
  id: string
  project_id: string
  node_id: string
  pool_id: string
  name: string
  size_bytes: number
  state: string
  attached_instance_id: string | null
  linux_account: string | null
  linux_uid: number | null
  linux_gid: number | null
  config_version: number
  observed_state: unknown
  observed_at: string | null
  created_at: string
  updated_at: string
}

export interface ProjectInfo {
  id: string
  node_id: string
  user_id: string
  incus_name: string
  instance_limit: number | null
  created_at: string
}

export interface ImageSource {
  id: string
  name: string
  remote_url: string
  protocol: string
  enabled: boolean
}

export interface ImageCatalogEntry {
  fingerprint: string
  architecture: string
  distribution: string
  release: string
  /** 构建序列号（simplestreams serial，如 20261118_07:42）。 */
  version: string
  /** 产品变体（default/cloud/…）。 */
  variant: string
  /** 容器 rootfs 类型（squashfs/root.tar.xz；Incus 原生优先变体）。 */
  type: string
  /** 镜像别名（如 ubuntu/noble/default）。 */
  aliases: string[]
}

/** Project 获准池目录（F16-fix，GET /api/projects/{id}/pools 读取侧）。 */
export interface ProjectPoolsCatalog {
  /** 显式获准清单（空=未配置，默认允许本节点全部已登记池）。 */
  pool_ids: string[]
  /** 生效允许池详情（未配置=本节点全部池；已配置=获准清单内池）。 */
  pools: StoragePool[]
  /** 是否配置了显式获准清单。 */
  configured: boolean
}

export interface UserInfo {
  id: string
  username: string
}

// --- 提交请求体（F05 既有契约） ---

export interface InstanceCreateRequest {
  project_id: string
  name: string
  image: ImageRef
  volume_id?: string
  cpu_limit?: number
  memory_limit_bytes?: number
  root_disk: { pool_id?: string; size_bytes: number }
}

export interface InstanceResizeRequest {
  cpu_limit?: number
  memory_limit_bytes?: number
  root_disk_size_bytes?: number
}

export type InstanceAction = 'start' | 'stop' | 'restart' | 'rebuild'

export interface VolumeCreateRequest {
  project_id: string
  name: string
  pool_id: string
  size_bytes: number
}

/** 管理员开通受管 Project 请求（POST /api/projects）。Project 名由平台按用户标识派生。 */
export interface ProjectProvisionRequest {
  node_id: string
  user_id: string
  /** 容器数量上限（可选，正整数；缺省不设上限）。 */
  instance_limit?: number
  /** 获准存储池 UUID 清单（可选，须属于目标节点；缺省沿用既有清单）。 */
  pool_ids?: string[]
}

/** 开通受理结果：projects 行已在受理事务建立，开通进度经 job_id 在任务页跟踪。 */
export interface ProjectProvisionResult {
  project: ProjectInfo
  job_id: string
  replayed: boolean
}

// --- 可观测性与审计（F18，设计 §10.1） ---

/** 指标采样载荷为 F08 MetricsReport 子消息 protojson（uint64 字段为字符串，double 为数字）。 */
export interface MetricSample {
  metric_type: string
  sampled_at: string
  payload: Record<string, unknown>
}

export interface PoolUsage {
  pool_id: string
  name: string
  driver: string
  total_bytes: number | null
  used_bytes: number | null
  available_bytes: number | null
  used_percent: number | null
  is_default_root: boolean
  observed_at: string | null
}

export interface GPUUsage {
  gpu_id: string
  device_id: string
  exclusive: boolean
  memory_total_bytes: number | null
  memory_used_bytes: number | null
  memory_used_percent: number | null
  observed_at: string | null
}

export interface NodeMetrics {
  node_id: string
  last_observed_at: string | null
  samples: MetricSample[]
  storage_pools: PoolUsage[]
  gpus: GPUUsage[]
}

export interface InstanceLimits {
  cpu_limit: number | null
  memory_limit_bytes: number | null
  root_disk_size_bytes: number | null
  root_disk_pool_id: string | null
}

export interface InstanceMetrics {
  instance_id: string
  node_id: string
  lifecycle_state: string
  limits: InstanceLimits
  /** F18-fix：节点侧 InstanceObservation protojson（解析见 utils/observed）。 */
  observed_state: unknown
  observed_at: string | null
  gpus: GPUUsage[]
  root_disk_pool: PoolUsage | null
}

export type AlertStatus = 'firing' | 'acknowledged' | 'resolved'
export type AlertComparator = 'gt' | 'gte' | 'lt' | 'lte'

export interface Alert {
  id: string
  node_id: string
  threshold_id: string | null
  metric_type: string
  metric_field: string
  resource_id: string | null
  status: AlertStatus
  comparator: AlertComparator
  value: number
  threshold_value: number
  message: string
  details: unknown
  fired_at: string
  resolved_at: string | null
  acknowledged_at: string | null
  acknowledged_by: string | null
  resolution_note: string | null
}

export interface AlertThreshold {
  id: string
  node_id: string | null
  metric_type: string
  metric_field: string
  comparator: AlertComparator
  threshold_value: number
  enabled: boolean
  created_by: string | null
  created_at: string
  updated_at: string
}

export interface AlertThresholdRequest {
  node_id?: string
  metric_type: string
  metric_field: string
  comparator: AlertComparator
  threshold_value: number
  enabled?: boolean
}

export interface AlertListFilter {
  node_id?: string
  status?: AlertStatus
  metric_type?: string
  limit?: number
  offset?: number
}

export type AuditAuthorizationResult = 'allowed' | 'denied' | 'not_applicable'

export interface AuditEvent {
  id: string
  actor_id: string | null
  node_id: string | null
  target_kind: string
  target_id: string | null
  action: string
  authorization_result: AuditAuthorizationResult | null
  job_id: string | null
  job_result: string | null
  details: unknown
  created_at: string
}

export interface AuditListFilter {
  actor_id?: string
  node_id?: string
  target_kind?: string
  target_id?: string
  action?: string
  since?: string
  until?: string
  limit?: number
  offset?: number
}
