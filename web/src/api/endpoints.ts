// 端点函数：路径/请求/响应以仓库后端实现为准（F16 规格 §3 对接表）。
// 资源读取/镜像目录/用户侧池目录/用户目录已由 F16-fix 补齐（见规格 §8）。

import type { ApiClient, RequestOptions } from './client'
import type {
  Alert,
  AlertListFilter,
  AlertThreshold,
  AlertThresholdRequest,
  AuditEvent,
  AuditListFilter,
  DriftRecord,
  DriftResolution,
  Grant,
  GrantScope,
  GPUInfo,
  ImageCatalogEntry,
  ImageSource,
  InstanceAction,
  InstanceMetrics,
  Job,
  InstanceCreateRequest,
  InstanceInfo,
  InstanceResizeRequest,
  InstanceSSHInfo,
  JobDetail,
  JobListFilter,
  JobSubmitResult,
  NodeCertificate,
  NodeConfigPackage,
  NodeInfo,
  NodeMetrics,
  NodeSSHStatus,
  NodeStatus,
  PermissionsSummary,
  ProjectInfo,
  ProjectPoolsCatalog,
  ProjectProvisionRequest,
  ProjectProvisionResult,
  RoleTemplate,
  SessionMe,
  StoragePool,
  UserInfo,
  UserSSHKey,
  VolumeCreateRequest,
  VolumeInfo,
} from './types'

export function createEndpoints(client: ApiClient) {
  return {
    // --- 会话（F03） ---
    me: () => client.get<SessionMe>('/api/auth/me'),
    logout: () => client.post<null>('/api/auth/logout'),
    // 登录为整页跳转（302 由控制器发起），不经 fetch。

    // --- 权限与授权（F04） ---
    myPermissions: () => client.get<PermissionsSummary>('/api/me/permissions'),
    listGrants: (filter: { user_id?: string; scope?: GrantScope; target_id?: string }) =>
      client.get<{ grants: Grant[] }>('/api/grants', filter),
    createGrant: (body: { user_id: string; scope: GrantScope; target_id?: string; permission?: string; role?: RoleTemplate }) =>
      client.post<{ grants: Grant[] }>('/api/grants', body),
    deleteGrant: (query: { user_id: string; scope: GrantScope; permission: string; target_id?: string }) =>
      client.del<null>('/api/grants', { query }),

    // --- 节点管理（F07/F09/F13/F15，admin） ---
    listNodes: () => client.get<{ nodes: NodeInfo[] }>('/api/nodes'),
    getNode: (id: string) => client.get<{ node: NodeInfo }>(`/api/nodes/${id}`),
    registerNode: (name: string) =>
      client.post<{ node: NodeInfo; config: NodeConfigPackage }>('/api/nodes', { name }),
    setNodeState: (id: string, state: 'enabled' | 'disabled') =>
      client.patch<{ node: NodeInfo }>(`/api/nodes/${id}`, { state }),
    rotateJwtKey: (id: string) =>
      client.post<{ jwt_key_b64: string; key_version: number }>(`/api/nodes/${id}/jwt-key/rotate`),
    listCerts: (id: string) => client.get<{ certificates: NodeCertificate[] }>(`/api/nodes/${id}/certs`),
    revokeCert: (id: string, serial: string, reason: string) =>
      client.post<null>(`/api/nodes/${id}/certs/${serial}/revoke`, { reason }),
    approveRecovery: (id: string) =>
      client.post<{ approval: { id: string; node_id: string; approved_by: string; created_at: string } }>(
        `/api/nodes/${id}/recovery-approvals`,
      ),
    nodeStatus: (id: string) => client.get<{ status: NodeStatus }>(`/api/nodes/${id}/status`),
    listPools: (nodeId: string) => client.get<{ pools: StoragePool[] }>(`/api/nodes/${nodeId}/pools`),
    setDefaultRootPool: (nodeId: string, poolId: string) =>
      client.post<{ node_id: string; default_root_pool_id: string }>(`/api/nodes/${nodeId}/pools/${poolId}/default-root`),
    listNodeGPUs: (nodeId: string) => client.get<{ gpus: GPUInfo[] }>(`/api/nodes/${nodeId}/gpus`),
    setGPUExclusive: (gpuId: string, exclusive: boolean) =>
      client.patch<{ gpu_id: string; exclusive: boolean }>(`/api/gpus/${gpuId}`, { exclusive }),
    projectPools: (projectId: string) => client.get<ProjectPoolsCatalog>(`/api/projects/${projectId}/pools`),
    setProjectPools: (projectId: string, poolIds: string[]) =>
      client.put<{ pool_ids: string[] }>(`/api/projects/${projectId}/pools`, { pool_ids: poolIds }),
    // 管理员显式开通受管 Project（异步任务，成功 202 / 幂等重放 200）。
    provisionProject: (body: ProjectProvisionRequest, opts?: RequestOptions) =>
      client.post<ProjectProvisionResult>('/api/projects', body, opts),
    nodeSSHStatus: (id: string) => client.get<NodeSSHStatus>(`/api/nodes/${id}/ssh-status`),
    setNodeSSHEndpoint: (id: string, host: string, port: number) =>
      client.put<{ node_id: string; host: string; port: number }>(`/api/nodes/${id}/ssh-endpoint`, { host, port }),

    // --- 漂移（F09） ---
    listDrift: (nodeId: string, status: 'open' | 'resolved' | 'all' = 'open') =>
      client.get<{ drifts: DriftRecord[] }>(`/api/nodes/${nodeId}/drift`, { status }),
    resolveDrift: (nodeId: string, driftId: string, resolution: DriftResolution) =>
      client.post<{ drift: DriftRecord; job_id: string | null }>(`/api/nodes/${nodeId}/drift/${driftId}/resolve`, { resolution }),

    // --- 任务提交（F05，成功 202 / 幂等重放 200） ---
    createInstance: (body: InstanceCreateRequest, opts?: RequestOptions) =>
      client.post<JobSubmitResult>('/api/instances', body, opts),
    deleteInstance: (id: string, opts?: RequestOptions) => client.del<JobSubmitResult>(`/api/instances/${id}`, opts),
    instanceAction: (id: string, action: InstanceAction, opts?: RequestOptions) =>
      client.post<JobSubmitResult>(`/api/instances/${id}/actions`, { action }, opts),
    resizeInstance: (id: string, body: InstanceResizeRequest, opts?: RequestOptions) =>
      client.patch<JobSubmitResult>(`/api/instances/${id}`, body, opts),
    createVolume: (body: VolumeCreateRequest, opts?: RequestOptions) =>
      client.post<JobSubmitResult>('/api/volumes', body, opts),
    deleteVolume: (id: string, opts?: RequestOptions) => client.del<JobSubmitResult>(`/api/volumes/${id}`, opts),
    resizeVolume: (id: string, sizeBytes: number, opts?: RequestOptions) =>
      client.patch<JobSubmitResult>(`/api/volumes/${id}`, { size_bytes: sizeBytes }, opts),
    attachGPU: (instanceId: string, gpuId: string, opts?: RequestOptions) =>
      client.post<JobSubmitResult>(`/api/instances/${instanceId}/gpus`, { gpu_id: gpuId }, opts),
    detachGPU: (instanceId: string, gpuId: string, opts?: RequestOptions) =>
      client.del<JobSubmitResult>(`/api/instances/${instanceId}/gpus/${gpuId}`, opts),

    // --- 任务查询（F05） ---
    listJobs: (filter: JobListFilter = {}, signal?: AbortSignal) =>
      client.get<{ jobs: Job[] }>('/api/jobs', { ...filter }, signal),
    jobDetail: (id: string) => client.get<JobDetail>(`/api/jobs/${id}`),

    // --- SSH（F15） ---
    instanceSSH: (id: string) => client.get<InstanceSSHInfo>(`/api/instances/${id}/ssh`),
    mySSHKeys: () => client.get<{ keys: UserSSHKey[] }>('/api/me/ssh-keys'),
    addSSHKey: (publicKey: string, comment?: string) =>
      client.post<{ key: UserSSHKey }>('/api/me/ssh-keys', { public_key: publicKey, comment: comment ?? '' }),
    revokeSSHKey: (id: string) => client.del<null>(`/api/me/ssh-keys/${id}`),

    // --- 资源读取与目录（F16-fix 已实现，按 F04 可见性过滤；F16 规格 §3.2/§8） ---
    listProjects: () => client.get<{ projects: ProjectInfo[] }>('/api/projects'),
    listInstances: (filter: { project_id?: string; node_id?: string; limit?: number; offset?: number } = {}) =>
      client.get<{ instances: InstanceInfo[] }>('/api/instances', filter),
    instanceDetail: (id: string) => client.get<{ instance: InstanceInfo }>(`/api/instances/${id}`),
    listVolumes: (filter: { project_id?: string; node_id?: string; state?: string; limit?: number; offset?: number } = {}) =>
      client.get<{ volumes: VolumeInfo[] }>('/api/volumes', filter),
    volumeDetail: (id: string) => client.get<{ volume: VolumeInfo }>(`/api/volumes/${id}`),
    listImageSources: () => client.get<{ sources: ImageSource[] }>('/api/image-sources'),
    listImages: (sourceId: string, architecture?: string) =>
      client.get<{ images: ImageCatalogEntry[] }>('/api/images', { source_id: sourceId, arch: architecture }),
    listUsers: () => client.get<{ users: UserInfo[] }>('/api/users'),

    // --- 可观测性与审计（F18，设计 §10.1） ---
    nodeMetrics: (id: string) => client.get<{ metrics: NodeMetrics }>(`/api/nodes/${id}/metrics`),
    instanceMetrics: (id: string) => client.get<{ metrics: InstanceMetrics }>(`/api/instances/${id}/metrics`),
    listAlerts: (filter: AlertListFilter = {}) => client.get<{ alerts: Alert[] }>('/api/alerts', { ...filter }),
    alertDetail: (id: string) => client.get<{ alert: Alert }>(`/api/alerts/${id}`),
    ackAlert: (id: string) => client.post<{ alert: Alert }>(`/api/alerts/${id}/ack`),
    resolveAlert: (id: string, note: string) => client.post<{ alert: Alert }>(`/api/alerts/${id}/resolve`, { note }),
    listThresholds: (nodeId?: string) =>
      client.get<{ thresholds: AlertThreshold[] }>('/api/alert-thresholds', nodeId ? { node_id: nodeId } : undefined),
    configureThreshold: (body: AlertThresholdRequest) =>
      client.post<{ threshold: AlertThreshold }>('/api/alert-thresholds', body),
    deleteThreshold: (id: string) => client.del<null>(`/api/alert-thresholds/${id}`),
    listAuditEvents: (filter: AuditListFilter = {}) =>
      client.get<{ events: AuditEvent[] }>('/api/audit-events', { ...filter }),
  }
}

export type Endpoints = ReturnType<typeof createEndpoints>
