// 展示格式化：容量（二进制单位）、时间（RFC3339 → 本地中文）、GiB 输入换算。

const UNITS = ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB']

export function formatBytes(bytes: number | null | undefined): string {
  if (bytes === null || bytes === undefined) return '—'
  if (!Number.isFinite(bytes) || bytes < 0) return '—'
  let value = bytes
  let unit = 0
  while (value >= 1024 && unit < UNITS.length - 1) {
    value /= 1024
    unit += 1
  }
  const text = unit === 0 ? String(value) : value.toFixed(value >= 100 ? 0 : value >= 10 ? 1 : 2)
  return `${text} ${UNITS[unit]}`
}

export function formatTime(iso: string | null | undefined): string {
  if (!iso) return '—'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  return d.toLocaleString('zh-CN', { hour12: false })
}

/** GiB → 字节（表单输入换算，向下取整到字节）。 */
export function gibToBytes(gib: number): number {
  return Math.round(gib * 1024 * 1024 * 1024)
}

export function bytesToGib(bytes: number): number {
  return bytes / (1024 * 1024 * 1024)
}

/** 名称规则与后端 jobs.nameRE 一致：1–63 字符，字母开头，字母/数字/连字符，字母或数字结尾。 */
export const NAME_PATTERN = /^[a-zA-Z][a-zA-Z0-9-]{0,61}[a-zA-Z0-9]$|^[a-zA-Z]$/

export function isValidName(name: string): boolean {
  return NAME_PATTERN.test(name)
}

const UUID_PATTERN = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/

export function isUuid(value: string): boolean {
  return UUID_PATTERN.test(value) && value !== '00000000-0000-0000-0000-000000000000'
}

/** 截断长标识（指纹/UUID）用于表格展示。 */
export function shortId(value: string | null | undefined, len = 8): string {
  if (!value) return '—'
  return value.length > len ? `${value.slice(0, len)}…` : value
}
