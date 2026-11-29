// 创建向导校验：与后端受理矩阵同源（F05 §2 / F13 §5）。
import { describe, expect, it } from 'vitest'
import {
  emptyInstanceForm,
  emptyVolumeForm,
  selectableVolumes,
  validateInstanceForm,
  validateVolumeForm,
  volumeUnselectableReason,
  type WizardCatalog,
} from './wizard'
import type { StoragePool, VolumeInfo } from '@/api/types'

const NODE = '11111111-1111-1111-1111-111111111111'
const PROJECT = '22222222-2222-2222-2222-222222222222'
const OTHER_PROJECT = '33333333-3333-3333-3333-333333333333'
const POOL = '44444444-4444-4444-4444-444444444444'
const OTHER_POOL = '55555555-5555-5555-5555-555555555555'
const VOLUME = '66666666-6666-6666-6666-666666666666'
const SOURCE = '77777777-7777-7777-7777-777777777777'
const INSTANCE = '88888888-8888-8888-8888-888888888888'

function volume(overrides: Partial<VolumeInfo> = {}): VolumeInfo {
  return {
    id: VOLUME,
    project_id: PROJECT,
    node_id: NODE,
    pool_id: POOL,
    name: 'home-vol',
    size_bytes: 10 * 1024 ** 3,
    state: 'available',
    attached_instance_id: null,
    linux_account: null,
    linux_uid: null,
    linux_gid: null,
    config_version: 1,
    observed_state: null,
    observed_at: null,
    created_at: '2026-11-25T00:00:00Z',
    updated_at: '2026-11-25T00:00:00Z',
    ...overrides,
  }
}

function pool(overrides: Partial<StoragePool> = {}): StoragePool {
  return {
    id: POOL,
    node_id: NODE,
    name: 'tank',
    driver: 'zfs',
    total_bytes: null,
    used_bytes: null,
    available_bytes: null,
    is_default_root: true,
    observed_at: null,
    ...overrides,
  }
}

function catalog(overrides: Partial<WizardCatalog> = {}): WizardCatalog {
  return { volumes: [volume()], pools: [pool()], projectPoolIds: null, nodeId: NODE, ...overrides }
}

function validInstanceForm() {
  return {
    ...emptyInstanceForm(),
    projectId: PROJECT,
    name: 'dev-01',
    imageSourceId: SOURCE,
    imageFingerprint: 'a'.repeat(64),
    imageArchitecture: 'x86_64',
    rootDiskSizeBytes: 10 * 1024 ** 3,
  }
}

describe('validateInstanceForm', () => {
  it('合法表单通过', () => {
    expect(validateInstanceForm(validInstanceForm(), catalog())).toEqual({})
  })

  it('名称规则与后端一致', () => {
    for (const bad of ['', '1abc', '-abc', 'abc-', 'a b', 'a'.repeat(64), 'ab--']) {
      const errors = validateInstanceForm({ ...validInstanceForm(), name: bad }, catalog())
      if (bad === 'ab--') {
        // 连字符结尾非法
        expect(errors.name).toBeTruthy()
      } else {
        expect(errors.name).toBeTruthy()
      }
    }
    expect(validateInstanceForm({ ...validInstanceForm(), name: 'a' }, catalog()).name).toBeUndefined()
    expect(validateInstanceForm({ ...validInstanceForm(), name: 'dev-01' }, catalog()).name).toBeUndefined()
  })

  it('镜像来源/指纹/架构必填', () => {
    const errors = validateInstanceForm(
      { ...validInstanceForm(), imageSourceId: '', imageFingerprint: ' ', imageArchitecture: '' },
      catalog(),
    )
    expect(errors.imageSourceId).toBeTruthy()
    expect(errors.imageFingerprint).toBeTruthy()
    expect(errors.imageArchitecture).toBeTruthy()
  })

  it('卷已关联 → 拒绝', () => {
    const errors = validateInstanceForm(
      { ...validInstanceForm(), volumeId: VOLUME },
      catalog({ volumes: [volume({ attached_instance_id: INSTANCE })] }),
    )
    expect(errors.volumeId).toContain('已关联')
  })

  it('卷未创建完成 → 拒绝', () => {
    const errors = validateInstanceForm(
      { ...validInstanceForm(), volumeId: VOLUME },
      catalog({ volumes: [volume({ state: 'creating' })] }),
    )
    expect(errors.volumeId).toContain('未创建完成')
  })

  it('卷跨 Project → 拒绝', () => {
    const errors = validateInstanceForm(
      { ...validInstanceForm(), volumeId: VOLUME },
      catalog({ volumes: [volume({ project_id: OTHER_PROJECT })] }),
    )
    expect(errors.volumeId).toContain('Project')
  })

  it('合法卷通过；目录缺失（手动 UUID）跳过目录校验由后端兜底', () => {
    expect(validateInstanceForm({ ...validInstanceForm(), volumeId: VOLUME }, catalog()).volumeId).toBeUndefined()
    expect(
      validateInstanceForm({ ...validInstanceForm(), volumeId: VOLUME }, catalog({ volumes: [] })).volumeId,
    ).toBeUndefined()
  })

  it('根盘容量必填为正；CPU/内存可选但须正', () => {
    expect(validateInstanceForm({ ...validInstanceForm(), rootDiskSizeBytes: null }, catalog()).rootDiskSizeBytes).toBeTruthy()
    expect(validateInstanceForm({ ...validInstanceForm(), rootDiskSizeBytes: 0 }, catalog()).rootDiskSizeBytes).toBeTruthy()
    expect(validateInstanceForm({ ...validInstanceForm(), cpuLimit: -1 }, catalog()).cpuLimit).toBeTruthy()
    expect(validateInstanceForm({ ...validInstanceForm(), memoryLimitBytes: 1.5 }, catalog()).memoryLimitBytes).toBeTruthy()
    expect(validateInstanceForm({ ...validInstanceForm(), cpuLimit: null, memoryLimitBytes: null }, catalog())).toEqual({})
  })

  it('根盘池跨节点 → 拒绝（节点已知时）', () => {
    const errors = validateInstanceForm(
      { ...validInstanceForm(), rootDiskPoolId: OTHER_POOL },
      catalog({ pools: [pool({ id: OTHER_POOL, node_id: OTHER_PROJECT })] }),
    )
    expect(errors.rootDiskPoolId).toContain('节点')
  })
})

describe('validateVolumeForm（获准池，F13 §5）', () => {
  const valid = { ...emptyVolumeForm(), projectId: PROJECT, name: 'home-vol', poolId: POOL, sizeBytes: 10 * 1024 ** 3 }

  it('未配置获准清单 → 默认允许本节点全部池', () => {
    expect(validateVolumeForm(valid, catalog({ projectPoolIds: null }))).toEqual({})
  })

  it('配置后清单外 → pool_not_granted 语义拒绝', () => {
    const errors = validateVolumeForm(valid, catalog({ projectPoolIds: [OTHER_POOL] }))
    expect(errors.poolId).toContain('获准清单')
  })

  it('配置后清单内 → 通过', () => {
    expect(validateVolumeForm(valid, catalog({ projectPoolIds: [POOL] }))).toEqual({})
  })

  it('空清单（配置为空）→ 全部拒绝', () => {
    expect(validateVolumeForm(valid, catalog({ projectPoolIds: [] })).poolId).toBeTruthy()
  })

  it('池跨节点 → 拒绝', () => {
    const errors = validateVolumeForm(valid, catalog({ pools: [pool({ node_id: OTHER_PROJECT })] }))
    expect(errors.poolId).toContain('节点')
  })

  it('名称/容量必填', () => {
    expect(validateVolumeForm({ ...valid, name: '' }, catalog()).name).toBeTruthy()
    expect(validateVolumeForm({ ...valid, sizeBytes: 0 }, catalog()).sizeBytes).toBeTruthy()
    expect(validateVolumeForm({ ...valid, poolId: '' }, catalog()).poolId).toBeTruthy()
  })
})

describe('selectableVolumes / volumeUnselectableReason', () => {
  it('仅同 Project、available、未关联可选', () => {
    const vols = [
      volume(),
      volume({ id: OTHER_POOL, attached_instance_id: INSTANCE }),
      volume({ id: OTHER_PROJECT, state: 'creating' }),
      volume({ id: SOURCE, project_id: OTHER_PROJECT }),
    ]
    expect(selectableVolumes(vols, PROJECT).map((v) => v.id)).toEqual([VOLUME])
    expect(volumeUnselectableReason(vols[1], PROJECT)).toContain('已关联')
    expect(volumeUnselectableReason(vols[2], PROJECT)).toContain('creating')
    expect(volumeUnselectableReason(vols[3], PROJECT)).toContain('Project')
    expect(volumeUnselectableReason(vols[0], PROJECT)).toBeNull()
  })
})
