<script setup lang="ts">
// 任务详情（F05）：进度/结果/错误原因、资源锁（冲突键）与回执。
import { computed, onMounted, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import {
  ElButton,
  ElCard,
  ElDescriptions,
  ElDescriptionsItem,
  ElTable,
  ElTableColumn,
  ElAlert,
} from 'element-plus'
import { useJobsStore } from '@/stores/jobs'
import { jobStatusDisplay, jobKindLabel, resourceKindLabel, isJobPending } from '@/utils/status'
import { formatTime } from '@/utils/format'
import StatusTag from '@/components/StatusTag.vue'
import ErrorAlert from '@/components/ErrorAlert.vue'
import JsonViewer from '@/components/JsonViewer.vue'
import PageHeader from '@/components/PageHeader.vue'

const route = useRoute()
const router = useRouter()
const jobs = useJobsStore()
const jobId = computed(() => String(route.params.id))
const detail = computed(() => jobs.detail[jobId.value])
const job = computed(() => detail.value?.data?.job ?? null)

function refresh() {
  void jobs.fetchDetail(jobId.value)
}

onMounted(refresh)
watch(jobId, refresh)
</script>

<template>
  <div>
    <PageHeader
      :title="job ? jobKindLabel(job.kind) : '任务详情'"
      description="查看任务的执行进度、资源占用与结果。"
    >
      <StatusTag
        v-if="job"
        :display="jobStatusDisplay(job.status)"
      />
      <ElButton
        size="small"
        @click="refresh"
      >
        刷新
      </ElButton>
    </PageHeader>

    <ElCard class="section">
      <ErrorAlert :error="detail?.error ?? null" />

      <template v-if="job">
        <ElAlert
          v-if="job.status === 'pending_verification'"
          type="warning"
          :closable="false"
          show-icon
          title="任务结果暂时无法确认：相关资源仍被锁定，新操作会被拒绝；节点恢复连接并完成核对后给出最终结果。"
          class="job-alert"
        />
        <ElAlert
          v-if="job.error"
          type="error"
          :closable="false"
          show-icon
          :title="`任务错误：${job.error}`"
          class="job-alert"
        />

        <ElDescriptions
          :column="3"
          border
          size="small"
        >
          <ElDescriptionsItem label="任务 ID">
            {{ job.id }}
          </ElDescriptionsItem>
          <ElDescriptionsItem label="种类">
            {{ jobKindLabel(job.kind) }}
            <span class="raw-value">{{ job.kind }}</span>
          </ElDescriptionsItem>
          <ElDescriptionsItem label="状态">
            {{ jobStatusDisplay(job.status).label }}
            <span class="raw-value">{{ job.status }}</span>
          </ElDescriptionsItem>
          <ElDescriptionsItem label="节点">
            {{ job.node_id ?? '—' }}
          </ElDescriptionsItem>
          <ElDescriptionsItem label="目标">
            <ElButton
              v-if="job.target_id && (job.target_kind === 'instance' || job.target_kind === 'volume')"
              link
              type="primary"
              @click="router.push({ name: job.target_kind === 'instance' ? 'instance-detail' : 'volume-detail', params: { id: job.target_id } })"
            >
              {{ resourceKindLabel(job.target_kind) }} {{ job.target_id }}
            </ElButton>
            <span v-else>{{ resourceKindLabel(job.target_kind) }} {{ job.target_id ?? '—' }}</span>
          </ElDescriptionsItem>
          <ElDescriptionsItem label="提交者">
            {{ job.actor_id ?? '—' }}
          </ElDescriptionsItem>
          <ElDescriptionsItem label="尝试次数">
            {{ job.attempts }}
          </ElDescriptionsItem>
          <ElDescriptionsItem label="创建时间">
            {{ formatTime(job.created_at) }}
          </ElDescriptionsItem>
          <ElDescriptionsItem label="更新时间">
            {{ formatTime(job.updated_at) }}
          </ElDescriptionsItem>
          <ElDescriptionsItem label="开始时间">
            {{ formatTime(job.started_at) }}
          </ElDescriptionsItem>
          <ElDescriptionsItem label="结束时间">
            {{ formatTime(job.finished_at) }}
          </ElDescriptionsItem>
          <ElDescriptionsItem label="资源锁">
            {{ isJobPending(job.status) ? '仍被占用' : '已释放' }}
          </ElDescriptionsItem>
        </ElDescriptions>
      </template>
    </ElCard>

    <ElCard
      v-if="detail?.data"
      class="section"
      header="资源锁"
    >
      <ElTable
        :data="detail.data.locks"
        empty-text="无锁记录"
        size="small"
      >
        <ElTableColumn
          prop="resource_key"
          label="资源键"
          min-width="280"
        />
        <ElTableColumn
          label="获取时间"
          width="170"
        >
          <template #default="{ row }">
            {{ formatTime(row.acquired_at) }}
          </template>
        </ElTableColumn>
        <ElTableColumn
          label="释放时间"
          width="170"
        >
          <template #default="{ row }">
            {{ formatTime(row.released_at) }}
          </template>
        </ElTableColumn>
      </ElTable>
    </ElCard>

    <ElCard
      v-if="detail?.data"
      class="section"
      header="执行回执"
    >
      <ElTable
        :data="detail.data.receipts"
        empty-text="暂无回执"
        size="small"
      >
        <ElTableColumn
          prop="connection_generation"
          label="连接代次"
          width="90"
        />
        <ElTableColumn
          label="接收时间"
          width="170"
        >
          <template #default="{ row }">
            {{ formatTime(row.received_at) }}
          </template>
        </ElTableColumn>
        <ElTableColumn
          label="持久化确认"
          width="170"
        >
          <template #default="{ row }">
            {{ formatTime(row.persisted_at) }}
          </template>
        </ElTableColumn>
        <ElTableColumn
          label="载荷"
          min-width="200"
        >
          <template #default="{ row }">
            <JsonViewer :value="row.payload" />
          </template>
        </ElTableColumn>
      </ElTable>
    </ElCard>

    <ElCard
      v-if="job"
      class="section"
      header="参数与结果"
    >
      <h4 class="json-title">
        提交参数
      </h4>
      <JsonViewer :value="job.params" />
      <h4 class="json-title">
        变更内容
      </h4>
      <JsonViewer :value="job.desired_changes" />
      <h4 class="json-title">
        执行结果
      </h4>
      <JsonViewer
        :value="job.result"
        empty-text="尚无结果（任务未确认完成）"
      />
    </ElCard>
  </div>
</template>

<style scoped>
.section {
  margin-bottom: 16px;
}
.raw-value {
  margin-left: 6px;
  color: var(--fx-text-3);
  font-size: var(--fx-text-xs);
  font-family: var(--fx-font-mono);
}
.job-alert {
  margin-bottom: 12px;
}
.json-title {
  margin: 12px 0 6px;
  font-size: 13px;
}
</style>
