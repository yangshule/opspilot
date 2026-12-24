<template>
  <div v-if="visible" class="cr-modal-overlay" @click.self="emit('close')">
    <div class="cr-modal-card el-card">
      <div class="cr-modal-header">
        <div class="cr-modal-title">发起生产变更审批单 (ITSM / CI-CD 标准接入)</div>
        <button type="button" class="cr-close-btn" @click="emit('close')">&times;</button>
      </div>
      <form class="cr-form" @submit.prevent="submitForm">
        <div class="cr-row">
          <div class="cr-field">
            <label for="cr-service">目标服务 *</label>
            <input id="cr-service" v-model="form.service_name" required class="cr-input" placeholder="如 payment-gateway" />
          </div>
          <div class="cr-field">
            <label for="cr-env">目标环境</label>
            <select id="cr-env" v-model="form.environment" class="cr-input">
              <option value="production">production (生产)</option>
              <option value="staging">staging (预发)</option>
              <option value="chaos_lab">chaos_lab (演练)</option>
            </select>
          </div>
          <div class="cr-field">
            <label for="cr-risk">风险等级</label>
            <select id="cr-risk" v-model="form.risk_level" class="cr-input">
              <option value="CRITICAL">CRITICAL (需双人会签)</option>
              <option value="HIGH">HIGH (需 SRE 审批)</option>
              <option value="MEDIUM">MEDIUM (标准变更)</option>
            </select>
          </div>
        </div>
        <div class="cr-row">
          <div class="cr-field">
            <label for="cr-title">变更标题</label>
            <input id="cr-title" v-model="form.title" class="cr-input" placeholder="如 滚动重启支付网关修复内存水位" />
          </div>
          <div class="cr-field">
            <label for="cr-id">外部变更号 (可选)</label>
            <input id="cr-id" v-model="form.change_id" class="cr-input" placeholder="如 CR-2026-0042" />
          </div>
        </div>
        <div class="cr-field">
          <label for="cr-cmd">拟执行指令 * (提交时经 Go AST 安全预检)</label>
          <input id="cr-cmd" v-model="form.proposed_command" required class="cr-input mono" placeholder="kubectl rollout restart deployment/payment-gateway -n production" />
        </div>
        <div class="cr-field">
          <label for="cr-rb">配对回滚原语 * (安全红线: 无回滚不准入)</label>
          <input id="cr-rb" v-model="form.rollback_command" required class="cr-input mono" placeholder="kubectl rollout undo deployment/payment-gateway -n production" />
        </div>
        <div class="cr-row">
          <div class="cr-field">
            <label for="cr-host">目标主机 / 命名空间</label>
            <input id="cr-host" v-model="form.target_host" class="cr-input" placeholder="production/payment-gateway" />
          </div>
          <div class="cr-field">
            <label for="cr-cb">审批回调 Webhook URL (飞书/钉钉/Slack/ITSM)</label>
            <input id="cr-cb" v-model="form.callback_url" class="cr-input" placeholder="可选: https://open.feishu.cn/open-apis/bot/v2/hook/..." />
          </div>
        </div>
        <div class="cr-field">
          <label for="cr-rationale">变更背景与证据链说明</label>
          <textarea id="cr-rationale" v-model="form.rationale" rows="2" class="cr-input" placeholder="关联监控指标、告警截图或工单链接..."></textarea>
        </div>
        <div class="cr-actions">
          <button type="button" class="el-button el-button--default el-button--small" @click="emit('close')">取消</button>
          <button type="submit" class="el-button el-button--primary el-button--small" :disabled="submitting">
            {{ submitting ? '提交校验中...' : '提交审批单' }}
          </button>
        </div>
      </form>
    </div>
  </div>
</template>

<script setup lang="ts">
import { ref } from 'vue';
import { ElMessage } from 'element-plus';
import { submitChangeRequest } from '@/api/ops';

defineProps<{ visible: boolean }>();
const emit = defineEmits<{ (e: 'close'): void; (e: 'created'): void }>();
const submitting = ref(false);
const form = ref({
  service_name: '',
  environment: 'production',
  risk_level: 'HIGH',
  title: '',
  change_id: '',
  proposed_command: '',
  rollback_command: '',
  target_host: '',
  callback_url: '',
  rationale: '',
});

const submitForm = async () => {
  submitting.value = true;
  try {
    const res = await submitChangeRequest({ ...form.value, requester: 'web-sre' });
    if (res?.success) {
      ElMessage.success(`变更审批单 #${res.ticket?.ticket_id || ''} 已入队`);
      emit('created');
      emit('close');
    } else {
      ElMessage.error(res?.error || '变更单校验未通过');
    }
  } catch (e: any) {
    ElMessage.error(e?.response?.data?.error || e?.message || '提交失败');
  } finally {
    submitting.value = false;
  }
};
</script>

<style scoped>
.cr-modal-overlay {
  position: fixed;
  inset: 0;
  background: rgba(15, 23, 42, 0.45);
  z-index: 1000;
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 16px;
}

.cr-modal-card {
  width: 680px;
  max-width: 100%;
  max-height: 90vh;
  overflow-y: auto;
  padding: 20px;
  background: #ffffff;
}

.cr-modal-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  padding-bottom: 12px;
  border-bottom: 1px solid #ebeef5;
  margin-bottom: 14px;
}

.cr-modal-title {
  font-size: 15px;
  font-weight: 600;
  color: #1f2329;
}

.cr-close-btn {
  border: none;
  background: transparent;
  font-size: 20px;
  cursor: pointer;
  color: #646a73;
}

.cr-form {
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.cr-row {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(170px, 1fr));
  gap: 12px;
}

.cr-field {
  display: flex;
  flex-direction: column;
  gap: 5px;
  font-size: 12px;
  color: #4e5969;
}

.cr-input {
  box-sizing: border-box;
  width: 100%;
  padding: 7px 10px;
  border: 1px solid #dcdfe6;
  border-radius: 4px;
  font-size: 12.5px;
  color: #1f2329;
  background: #ffffff;
}

.cr-input.mono {
  font-family: var(--font-mono, monospace);
}

.cr-actions {
  display: flex;
  justify-content: flex-end;
  gap: 8px;
  padding-top: 8px;
  border-top: 1px solid #ebeef5;
}
</style>
