// 资源目录：Project / 镜像来源与目录 / 节点存储池（admin）/ Project 获准池目录
// （用户侧，F16-fix）/ 用户。资源读取与目录端点已由 F16-fix 补齐（F16 §8）。

import { defineStore } from 'pinia'
import { api } from '@/api'
import type {
  ImageCatalogEntry,
  ImageSource,
  ProjectInfo,
  ProjectPoolsCatalog,
  ProjectProvisionRequest,
  ProjectProvisionResult,
  StoragePool,
  UserInfo,
} from '@/api/types'
import { asyncEntry, entryMap, loadEntry } from './async'

export const useCatalogStore = defineStore('catalog', () => {
  const projects = asyncEntry<ProjectInfo[]>()
  const imageSources = asyncEntry<ImageSource[]>()
  // 镜像目录为每来源一份完整数组（大对象），容量上限从严（M11）。
  const images = entryMap<ImageCatalogEntry[]>(8)
  const pools = entryMap<StoragePool[]>()
  const projectPools = entryMap<ProjectPoolsCatalog>()
  const users = asyncEntry<UserInfo[]>()

  const fetchProjects = () => loadEntry(projects, async () => (await api.listProjects()).projects)
  const fetchImageSources = () => loadEntry(imageSources, async () => (await api.listImageSources()).sources)
  const fetchImages = (sourceId: string, architecture?: string) =>
    loadEntry(images.entry(sourceId), async () => (await api.listImages(sourceId, architecture)).images)
  const fetchPools = (nodeId: string) => loadEntry(pools.entry(nodeId), async () => (await api.listPools(nodeId)).pools)
  const setDefaultRoot = async (nodeId: string, poolId: string) => {
    const res = await api.setDefaultRootPool(nodeId, poolId)
    await fetchPools(nodeId)
    return res
  }
  // 用户侧获准池目录（view/volume_manage 可读取，返回生效允许池详情）。
  const fetchProjectPools = (projectId: string) =>
    loadEntry(projectPools.entry(projectId), async () => await api.projectPools(projectId))
  const setProjectPoolIds = async (projectId: string, poolIds: string[]) => {
    const res = await api.setProjectPools(projectId, poolIds)
    await fetchProjectPools(projectId)
    return res.pool_ids
  }
  const fetchUsers = () => loadEntry(users, async () => (await api.listUsers()).users)

  // --- 变更（错误抛出，视图 ErrorAlert 展示） ---

  // 管理员开通受管 Project：受理后刷新列表（projects 行已建立，开通进度经任务跟踪）。
  const provisionProject = async (body: ProjectProvisionRequest): Promise<ProjectProvisionResult> => {
    const res = await api.provisionProject(body)
    await fetchProjects()
    return res
  }

  return {
    projects,
    imageSources,
    images: images.map,
    pools: pools.map,
    projectPools: projectPools.map,
    users,
    fetchProjects,
    fetchImageSources,
    fetchImages,
    fetchPools,
    setDefaultRoot,
    fetchProjectPools,
    setProjectPoolIds,
    fetchUsers,
    provisionProject,
  }
})