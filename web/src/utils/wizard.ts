// 创建向导纯函数校验（与后端受理矩阵同源：F05 §2 / F13 §5）。
// 前端校验只做即时提示，Controller 受理仍逐项校验（设计 §2.2）。
// 目录数据缺失（契约缺口降级手动输入）时跳过依赖目录的客户端校验，由后端兜底。

import type { StoragePool, VolumeInfo } from '@/api/types'
import { isValidName, isUuid } from './format'

export interface InstanceWizardForm {
  projectId: string
  name: string
  imageSourceId: string
  imageFingerprint: string
  imageArchitecture: string
  volumeId: string
  cpuLimit: number | null
  memoryLimitBytes: number | null
  rootDiskSizeBytes: number | null
  rootDiskPoolId: string
}

export interface WizardCatalog {
  /** 已知卷目录（缺口时为空数组，跳过目录校验）。 */
  volumes: VolumeInfo[]
  /** 已知节点池目录（admin 端点；普通用户缺口时为空）。 */
  pools: StoragePool[]
  /** Project 获准池清单；null = 未配置（默认允许本节点全部已登记池，F05 J3/F13 §5）。 */
  projectPoolIds: string[] | null
  /** Project 归属节点（缺口未知时为 null，跳过节点归属校验）。 */
  nodeId: string | null
}

export type FieldErrors = Record<string, string>

export function emptyInstanceForm(): InstanceWizardForm {
  return {
    projectId: '',
    name: '',
    imageSourceId: '',
    imageFingerprint: '',
    imageArchitecture: '',
    volumeId: '',
    cpuLimit: null,
    memoryLimitBytes: null,
    rootDiskSizeBytes: null,
    rootDiskPoolId: '',
  }
}

/** 实例创建向导校验。返回字段 → 中文错误；空对象表示通过。 */
export function validateInstanceForm(form: InstanceWizardForm, catalog: WizardCatalog): FieldErrors {
  const errors: FieldErrors = {}

  if (!form.projectId) errors.projectId = '请选择目标 Project'
  else if (!isUuid(form.projectId)) errors.projectId = 'Project ID 非法（UUID）'

  if (!form.name) errors.name = '请输入实例名称'
  else if (!isValidName(form.name)) errors.name = '名称须字母开头，字母/数字/连字符，1–63 字符，字母或数字结尾'

  if (!form.imageSourceId) errors.imageSourceId = '请选择受信任镜像来源'
  else if (!isUuid(form.imageSourceId)) errors.imageSourceId = '镜像来源 ID 非法（UUID）'
  if (!form.imageFingerprint.trim()) errors.imageFingerprint = '请输入镜像指纹'
  if (!form.imageArchitecture.trim()) errors.imageArchitecture = '请选择镜像架构'

  if (form.volumeId) {
    if (!isUuid(form.volumeId)) {
      errors.volumeId = '卷 ID 非法（UUID）'
    } else {
      const volume = catalog.volumes.find((v) => v.id === form.volumeId)
      if (volume) {
        if (volume.project_id !== form.projectId) errors.volumeId = '所选卷不属于目标 Project（须同节点同 Project）'
        else if (volume.attached_instance_id) errors.volumeId = '所选卷已关联实例，一块卷同时只能关联一个实例'
        else if (volume.state !== 'available') errors.volumeId = '所选卷未创建完成，请等待创建结束'
      }
    }
  }

  if (form.cpuLimit !== null && (!Number.isInteger(form.cpuLimit) || form.cpuLimit <= 0)) {
    errors.cpuLimit = 'CPU 上限须为正整数'
  }
  if (form.memoryLimitBytes !== null && (!Number.isInteger(form.memoryLimitBytes) || form.memoryLimitBytes <= 0)) {
    errors.memoryLimitBytes = '内存上限须为正整数（字节）'
  }
  if (form.rootDiskSizeBytes === null || !Number.isInteger(form.rootDiskSizeBytes) || form.rootDiskSizeBytes <= 0) {
    errors.rootDiskSizeBytes = '根盘容量须为正整数（字节）'
  }

  if (form.rootDiskPoolId) {
    if (!isUuid(form.rootDiskPoolId)) {
      errors.rootDiskPoolId = '根盘池 ID 非法（UUID）'
    } else if (catalog.nodeId) {
      const pool = catalog.pools.find((p) => p.id === form.rootDiskPoolId)
      if (pool && pool.node_id !== catalog.nodeId) errors.rootDiskPoolId = '根盘池不属于目标节点'
    }
  }

  return errors
}

export interface VolumeWizardForm {
  projectId: string
  name: string
  poolId: string
  sizeBytes: number | null
}

export function emptyVolumeForm(): VolumeWizardForm {
  return { projectId: '', name: '', poolId: '', sizeBytes: null }
}

/** 卷创建校验：获准池语义与 F13 §5 一致（未配置默认允许本节点全部池）。 */
export function validateVolumeForm(form: VolumeWizardForm, catalog: WizardCatalog): FieldErrors {
  const errors: FieldErrors = {}

  if (!form.projectId) errors.projectId = '请选择目标 Project'
  else if (!isUuid(form.projectId)) errors.projectId = 'Project ID 非法（UUID）'

  if (!form.name) errors.name = '请输入卷名称'
  else if (!isValidName(form.name)) errors.name = '名称须字母开头，字母/数字/连字符，1–63 字符，字母或数字结尾'

  if (!form.poolId) errors.poolId = '请选择存储池'
  else if (!isUuid(form.poolId)) errors.poolId = '存储池 ID 非法（UUID）'
  else {
    const pool = catalog.pools.find((p) => p.id === form.poolId)
    if (pool && catalog.nodeId && pool.node_id !== catalog.nodeId) {
      errors.poolId = '存储池不属于目标节点'
    } else if (catalog.projectPoolIds !== null && !catalog.projectPoolIds.includes(form.poolId)) {
      errors.poolId = '存储池不在 Project 获准清单内'
    }
  }

  if (form.sizeBytes === null || !Number.isInteger(form.sizeBytes) || form.sizeBytes <= 0) {
    errors.sizeBytes = '容量须为正整数（字节）'
  }

  return errors
}

/** 向导卷选择：同 Project、已创建完成、当前未关联（设计 §6.3）。 */
export function selectableVolumes(volumes: VolumeInfo[], projectId: string): VolumeInfo[] {
  return volumes.filter((v) => v.project_id === projectId && v.state === 'available' && !v.attached_instance_id)
}

/** 卷不可选原因（用于禁用项提示）。 */
export function volumeUnselectableReason(volume: VolumeInfo, projectId: string): string | null {
  if (volume.project_id !== projectId) return '不属于目标 Project'
  if (volume.attached_instance_id) return '已关联实例'
  if (volume.state !== 'available') return `未创建完成（${volume.state}）`
  return null
}
