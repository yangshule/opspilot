<template>
  <div class="approvals-container">
    <div class="section-header approvals-header">
      <div class="section-title">
        SRE 人机协同审批控制台 (Human-in-the-Loop Approval Center)
      </div>
      <div class="approvals-header-actions">
        <button type="button" class="el-button el-button--default el-button--small" @click="showWebhookGuide = !showWebhookGuide">
          {{ showWebhookGuide ? '收起接入指南' : 'Webhook 接入指南' }}
        </button>
        <button type="button" class="el-button el-button--primary el-button--small" @click="showChangeModal = true">
          + 发起生产变更单
        </button>
      </div>
    </div>
    <p class="section-desc">
      统一承接 Prometheus Alertmanager v4、ITSM/CI-CD 变更单、AI Copilot 提案、微服务治理与受控终端 RBAC 拦截工单。具备 CAS 乐观并发锁、意图指纹校验、配对回滚与出站回调能力。
    </p>

    <div v-if="showWebhookGuide" class="webhook-guide-card el-card">
      <div class="webhook-guide-title">生产环境外部接入端点（配置 OPSPILOT_WEBHOOK_SECRET 可开启 HMAC-SHA256 验签）</div>
      <div class="webhook-guide-grid">
        <div>
          <div class="webhook-sub">Alertmanager v4 Webhook</div>
          <pre class="webhook-code">POST /api/webhooks/alertmanager
# firing 自动去重建单并匹配 Runbook，resolved 自动关单</pre>
        </div>
        <div>
          <div class="webhook-sub">ITSM / CI-CD 变更单 Webhook</div>
          <pre class="webhook-code">POST /api/webhooks/change_request
# 必填 service_name / proposed_command / rollback_command</pre>
        </div>
      </div>
    </div>

    <div class="source-filter-bar el-card">
      <span class="source-filter-label">来源筛选:</span>
      <button
        v-for="opt in sourceFilterOptions"
        :key="opt.key"
        type="button"
        class="source-pill"
        :class="{ active: sourceFilter === opt.key }"
        @click="sourceFilter = opt.key"
      >
        {{ opt.label }}
      </button>
    </div>

    <!-- 工单列表 -->
    <div v-if="filteredTickets.length === 0" class="empty-card el-card">
      <h3 style="color: #606266; font-size: 15px; font-weight: 600; margin: 0;">当前筛选条件下暂无审批工单</h3>
      <p style="margin-top: 8px; font-size: 13px; color: #646a73;">可点击右上角“发起生产变更单”，或接入 Alertmanager v4 Webhook。</p>
    </div>

    <div v-else class="tickets-list">
      <div 
        v-for="t in filteredTickets" 
        :key="t.ticket_id" 
        class="ticket-card el-card"
        :class="t.status.toLowerCase()"
      >
        <div class="ticket-head">
          <div>
            <div class="ticket-title">
              工单 #{{ t.ticket_id }} • 针对服务: <span class="code-badge">{{ t.service_name }}</span>
              <span class="el-tag el-tag--small source-badge">{{ sourceLabel(t.source_type) }}</span>
              <span class="el-tag el-tag--small" :class="t.environment === 'chaos_lab' ? 'el-tag--info' : 'el-tag--warning'">{{ t.environment || 'production' }}</span>
            </div>
            <div class="ticket-meta">
              触发事件: {{ t.alert_name }} | 关联故障号: <span class="code-badge">{{ t.incident_id || '-' }}</span> | 提交时间: {{ t.alert_trigger_time || t.created_at }}
              <span v-if="t.external_id"> | 外部ID: <span class="code-badge">{{ t.external_id }}</span></span>
              <span v-if="t.notification_deliveries && t.notification_deliveries.length" class="callback-pill" :class="t.notification_deliveries[t.notification_deliveries.length - 1].ok ? 'ok' : 'fail'">
                回调: {{ t.notification_deliveries[t.notification_deliveries.length - 1].ok ? '已送达' : '失败' }}
              </span>
            </div>
          </div>
          <div style="display: flex; gap: 8px; align-items: center;">
            <!-- 爆炸半径标识 -->
            <span 
              v-if="t.blast_radius" 
              class="blast-badge"
              :class="t.blast_radius.level ? `blast-${t.blast_radius.level.toLowerCase()}` : ''"
              :title="`评分: ${t.blast_radius.score ?? 0} | 影响组件: ${(t.blast_radius.affected_components || []).join(', ') || t.service_name}`"
            >
              爆炸半径: {{ t.blast_radius.level }} ({{ t.blast_radius.score }}分)
            </span>
            <span 
              class="el-tag el-tag--small"
              :class="t.risk_level === 'CRITICAL' ? 'el-tag--danger el-tag--dark' : 'el-tag--danger'"
            >
              风险: {{ t.risk_level || '高' }}
            </span>
          </div>
        </div>

        <!-- 双人会签状态横条 -->
        <div v-if="t.blast_radius?.requires_two_person || (t.signatures && t.signatures.length > 0)" class="two-person-step-bar">
          <div class="step-node" :class="getStep1Class(t)">
            <div class="step-circle">{{ getStep1Signed(t) ? 'OK' : '1' }}</div>
            <div class="step-label">阶段一: 初审签字 {{ getStep1Signer(t) }}</div>
          </div>
          <div class="step-arrow">&rarr;</div>
          <div class="step-node" :class="getStep2Class(t)">
            <div class="step-circle">{{ getStep2Signed(t) ? 'OK' : '2' }}</div>
            <div class="step-label">阶段二: 复核会签 {{ getStep2Signer(t) }}</div>
          </div>
        </div>

        <div class="command-box">
          <div style="margin-bottom: 6px;">
            <strong>[拟执行高危指令]:</strong> 
            <code class="code-badge" style="color: #b88230;">{{ t.proposed_command }}</code>
          </div>
          <div>
            <strong>[配对逆向回滚原语]:</strong> 
            <code class="code-badge" style="color: #67c23a;">{{ t.rollback_command || '无' }}</code>
          </div>
          <div style="margin-top: 6px; color: #646a73; font-size: 12px;">
            <strong>[诊断因果推导]:</strong> {{ t.root_cause_summary || '大模型结合 SOP 预案规划' }}
          </div>
        </div>

        <!-- 执行回显 -->
        <div v-if="t.execution?.stdout" class="terminal-box">
          <div class="terminal-header">
            <span>[沙箱受控容器执行回显] (引擎: {{ t.execution.sandbox_env }})</span>
            <span>耗时: {{ t.execution.duration_ms }}ms | 退出码: {{ t.execution.exit_code }}</span>
          </div>
          <pre class="terminal-stdout">{{ t.execution.stdout }}</pre>
        </div>

        <!-- 回滚执行回显 -->
        <div v-if="t.rollback_execution?.stdout" class="terminal-box rollback">
          <div class="terminal-header">
            <span style="color: #005eeb;">[逆向回滚容器执行回显]</span>
            <span>耗时: {{ t.rollback_execution.duration_ms }}ms | 退出码: {{ t.rollback_execution.exit_code }}</span>
          </div>
          <pre class="terminal-stdout">{{ t.rollback_execution.stdout }}</pre>
        </div>

        <!-- 底部操作栏 -->
        <div class="ticket-actions">
          <template v-if="isTicketPending(t)">
            <!-- 双人会签模式按钮 -->
            <template v-if="t.blast_radius?.requires_two_person">
              <button 
                v-if="!getStep1Signed(t)"
                class="el-button el-button--primary el-button--small" 
                @click="openTwoPersonModal(t, 1)"
              >
                <span>一审签名放行</span>
              </button>
              <button 
                v-else-if="getStep1Signed(t) && !getStep2Signed(t)"
                class="el-button el-button--warning el-button--small" 
                @click="openTwoPersonModal(t, 2)"
              >
                <span>二审复核会签</span>
              </button>
            </template>
            <!-- 普通单人放行 -->
            <template v-else>
              <button class="el-button el-button--success el-button--small" @click="handleDecision(t.ticket_id, 'APPROVE')">
                <span>一键核准放行</span>
              </button>
            </template>

            <!-- 破窗与驳回 -->
            <button class="el-button el-button--break-glass el-button--small" @click="openBreakGlassModal(t)">
              <span>破窗执行</span>
            </button>
            <button class="el-button el-button--danger el-button--small" @click="handleDecision(t.ticket_id, 'REJECT')">
              <span>阻断驳回</span>
            </button>
            <button class="el-button el-button--default el-button--small" @click="openModifyModal(t)">
              <span>修改指令 (二次 AST 安检)</span>
            </button>
          </template>
          <template v-else>
            <span 
              class="el-tag el-tag--small"
              :class="getStatusTagClass(t.status)"
            >
              {{ getStatusDisplay(t) }}
            </span>
            <button 
              v-if="(t.status.toLowerCase() === 'approved' || t.status.toLowerCase() === 'modified' || t.status.toLowerCase() === 'break_glass_approved') && t.rollback_command && !t.rollback_execution" 
              class="el-button el-button--primary el-button--small" 
              @click="handleDecision(t.ticket_id, 'ROLLBACK')"
            >
              <span>执行逆向回滚演练</span>
            </button>
          </template>
        </div>
      </div>
    </div>

    <!-- AST 安全审查弹窗 -->
    <div v-if="showModifyModal" class="modal-overlay">
      <div class="modal-card" style="max-width: 660px;">
        <div class="modal-header">
          <h3 style="font-size: 15px; font-weight: 600; color: #b88230; margin: 0;">修改高危自愈指令 (Go AST 实时安全审查)</h3>
          <button class="btn-close" @click="showModifyModal = false">&times;</button>
        </div>
        <div class="modal-body">
          <div style="font-size: 12px; color: #646a73; display: flex; gap: 16px;">
            <div>工单流水号: <span class="code-badge">{{ modifyingTicket?.ticket_id }}</span></div>
            <div>目标服务: <span class="code-badge">{{ modifyingTicket?.service_name }}</span></div>
          </div>

          <div class="form-group">
            <label>修正后的执行指令 (Monospace Shell Editor):</label>
            <textarea 
              class="chat-input" 
              rows="4" 
              v-model="modifyCommandInput"
              @input="onCommandInput"
              style="font-family: var(--font-mono); font-size: 13px;"
            ></textarea>
          </div>

          <!-- AST 审查状态横幅 -->
          <div class="ast-feedback-banner" :class="astStatus">
            <span class="el-tag el-tag--small" :class="astBadgeClass">{{ astBadgeText }}</span>
            <span style="flex: 1;">{{ astMessage }}</span>
          </div>

          <div class="form-group">
            <label>SRE 变更理由与审计附言:</label>
            <input type="text" class="chat-input" v-model="modifyReasonInput" />
          </div>
        </div>
        <div class="modal-footer">
          <button class="el-button el-button--default" @click="showModifyModal = false">取消</button>
          <button 
            class="el-button el-button--primary" 
            :disabled="!isAstValid" 
            @click="submitModifiedCommand"
          >
            <span>提交修正并受控放行</span>
          </button>
        </div>
      </div>
    </div>

    <!-- 双人会签审批弹窗 -->
    <div v-if="showSignModal" class="modal-overlay">
      <div class="modal-card" style="max-width: 580px;">
        <div class="modal-header">
          <h3 style="font-size: 15px; font-weight: 600; color: #005eeb; margin: 0;">SRE 双人联合会签审批 (Two-Person Sign-off)</h3>
          <button class="btn-close" @click="showSignModal = false">&times;</button>
        </div>
        <div class="modal-body">
          <div style="font-size: 12px; color: #646a73; margin-bottom: 6px;">
            高危自愈指令触碰高爆炸半径，根据两权分立原则，必须经由两个独立的非同人 SRE 审核放行。
          </div>
          <div style="background: #fafafa; border: 1px solid var(--panel-border); border-radius: 6px; padding: 12px; font-size: 12px;">
            <div>工单流水号: <span class="code-badge" style="color: #005eeb;">{{ signingTicket?.ticket_id }}</span></div>
            <div style="margin-top: 4px;">目标服务: <span class="code-badge" style="color: #67c23a;">{{ signingTicket?.service_name }}</span></div>
            <div style="margin-top: 6px;">
              <strong>拟执行指令:</strong>
              <code class="code-badge" style="color: #b88230; word-break: break-all; display: block; margin-top: 2px;">{{ signingTicket?.proposed_command }}</code>
            </div>
          </div>

          <div class="form-group">
            <label>当前会签阶段:</label>
            <div style="font-size: 13px; font-weight: 600; color: #e6a23c; padding: 6px 10px; background: rgba(251,191,36,0.1); border-radius: 4px; border: 1px solid rgba(251,191,36,0.2);">
              {{ signingStage === 1 ? '阶段 1 / 2: 初审签名 (Initial Reviewer)' : '阶段 2 / 2: 复核会签 (Second Senior SRE / Admin)' }}
            </div>
          </div>

          <div class="form-group">
            <label>会签人身份 (Current Signer):</label>
            <div style="display: flex; gap: 8px; align-items: center;">
              <select v-model="selectedSigner" style="background: #e4e7ed; color: #1f2329; border: 1px solid var(--panel-border); padding: 5px 10px; border-radius: 4px; font-size: 13px; outline: none; cursor: pointer;">
                <option value="senior_sre">senior_sre (资深 SRE 架构师)</option>
                <option value="sre_lead">sre_lead (资深 SRE 二审)</option>
                <option value="admin">admin (系统总管理员)</option>
              </select>
            </div>
          </div>

          <div class="form-group">
            <label>SRE 会签审计附言:</label>
            <textarea class="chat-input" rows="3" v-model="signCommentInput" placeholder="填写本次放行的安全审查意见与核验依据..."></textarea>
          </div>
        </div>
        <div class="modal-footer">
          <button class="el-button el-button--default" @click="showSignModal = false">取消</button>
          <button class="el-button el-button--primary" @click="confirmTwoPersonSign">确认签字放行</button>
        </div>
      </div>
    </div>

    <!-- 破窗特权通道弹窗 -->
    <div v-if="showBreakGlassModal" class="modal-overlay">
      <div class="modal-card" style="max-width: 580px; border-color: rgba(239,68,68,0.5);">
        <div class="modal-header" style="background: rgba(239,68,68,0.1); border-bottom-color: rgba(239,68,68,0.3);">
          <h3 style="font-size: 15px; font-weight: 600; color: #f56c6c; margin: 0;">P0 紧急破窗特权通道 (Emergency Break-Glass Protocol)</h3>
          <button class="btn-close" @click="showBreakGlassModal = false">&times;</button>
        </div>
        <div class="modal-body">
          <div style="padding: 10px; background: rgba(239,68,68,0.15); border: 1px solid rgba(239,68,68,0.3); border-radius: 6px; font-size: 12px; color: #f56c6c; line-height: 1.5;">
            <strong>警告：</strong>破窗协议仅允许在重大核心系统瘫痪、审批人员全部离线失联的极端灾备场景下触发。破窗将绕过双人会签限制，并触发最高优先级 SOC 审计报警。
          </div>
          <div style="font-size: 12px; color: #646a73;">
            待破窗工单: <span class="code-badge" style="color: #f56c6c;">{{ breakGlassTicket?.ticket_id }}</span>
          </div>
          <div class="form-group">
            <label>破窗应急口令 (Break-Glass Secret Key):</label>
            <input type="password" class="chat-input" v-model="breakGlassKey" placeholder="输入破窗秘钥 (测试: BREAK_GLASS_PROD_EMERGENCY_2026)" />
          </div>
          <div class="form-group">
            <label>极端灾备应急事由 (必填):</label>
            <textarea class="chat-input" rows="3" v-model="breakGlassReason" placeholder="详细记录启用破窗协议的灾难背景与现场指挥决策..."></textarea>
          </div>
        </div>
        <div class="modal-footer">
          <button class="el-button el-button--default" @click="showBreakGlassModal = false">取消</button>
          <button class="el-button el-button--danger" @click="confirmBreakGlass">确认强制破窗放行</button>
        </div>
      </div>
    </div>
    <ChangeRequestModal :visible="showChangeModal" @close="showChangeModal = false" @created="refreshTickets" />
  </div>
</template>

<script setup lang="ts">
import { ref, computed, onMounted } from 'vue';
import { ElMessage } from 'element-plus';
import ChangeRequestModal from './ChangeRequestModal.vue';
import { 
  getApprovals, 
  submitApprovalDecision, 
  validateCommandAST, 
  submitTwoPersonSign,
  triggerBreakGlass,
  type ApprovalTicket 
} from '@/api/ops';

const tickets = ref<ApprovalTicket[]>([]);
const showChangeModal = ref(false);
const showWebhookGuide = ref(false);
const sourceFilter = ref('all');

const sourceLabelMap: Record<string, string> = {
  alertmanager: 'Alertmanager',
  itsm_change: 'ITSM 变更单',
  copilot: 'Copilot 提案',
  service_governance: '微服务治理',
  terminal_rbac: '终端 RBAC 拦截',
  linux_inspector: 'Linux 主机巡检',
  workflow: '多智能体工作流',
  demo: '演练示例',
};

const sourceFilterOptions = [
  { key: 'all', label: '全部来源' },
  { key: 'alertmanager', label: 'Alertmanager' },
  { key: 'itsm_change', label: 'ITSM 变更单' },
  { key: 'copilot', label: 'Copilot' },
  { key: 'service_governance', label: '服务治理' },
  { key: 'terminal_rbac', label: '终端拦截' },
  { key: 'workflow', label: '工作流' },
  { key: 'demo', label: '演练示例' },
];

const sourceLabel = (src?: string) => sourceLabelMap[src || 'workflow'] || (src || '工作流');
const filteredTickets = computed(() => {
  if (sourceFilter.value === 'all') return tickets.value;
  return tickets.value.filter(t => (t.source_type || 'workflow') === sourceFilter.value);
});

// AST 修改弹窗状态
const showModifyModal = ref(false);
const modifyingTicket = ref<ApprovalTicket | null>(null);
const modifyCommandInput = ref('');
const modifyReasonInput = ref('SRE 团队手动调整执行参数并放行');
const astStatus = ref('idle');
const astBadgeText = ref('等待输入');
const astBadgeClass = ref('el-tag--info');
const astMessage = ref('请输入指令以触发后端 Shell AST 语法与破坏性规则实时安检...');
const isAstValid = ref(false);
let debounceTimer: any = null;

// 双人会签弹窗状态
const showSignModal = ref(false);
const signingTicket = ref<ApprovalTicket | null>(null);
const signingStage = ref(1);
const signCommentInput = ref('');
const selectedSigner = ref('senior_sre');

// 破窗弹窗状态
const showBreakGlassModal = ref(false);
const breakGlassTicket = ref<ApprovalTicket | null>(null);
const breakGlassKey = ref('BREAK_GLASS_PROD_EMERGENCY_2026');
const breakGlassReason = ref('生产级核心链路瘫痪，审批人全部失联，启用破窗应急机制恢复集群');

const isTicketPending = (t: ApprovalTicket) => {
  const st = (t.status || '').toLowerCase();
  return st === 'pending' || st === 'pending_review_1' || st === 'pending_review_2';
};

const getStep1Signed = (t: ApprovalTicket) => {
  const sigs = t.signatures || [];
  return sigs.some(s => s.stage === 1) || sigs.length > 0;
};

const getStep2Signed = (t: ApprovalTicket) => {
  const sigs = t.signatures || [];
  return sigs.some(s => s.stage === 2) || sigs.length > 1;
};

const getStep1Signer = (t: ApprovalTicket) => {
  const sigs = t.signatures || [];
  const s = sigs.find(item => item.stage === 1) || (sigs.length > 0 ? sigs[0] : null);
  return s ? `(${s.operator})` : '';
};

const getStep2Signer = (t: ApprovalTicket) => {
  const sigs = t.signatures || [];
  const s = sigs.find(item => item.stage === 2) || (sigs.length > 1 ? sigs[1] : null);
  return s ? `(${s.operator})` : '';
};

const getStep1Class = (t: ApprovalTicket) => {
  if (getStep1Signed(t)) return 'step-done';
  return isTicketPending(t) ? 'step-active' : 'step-pending';
};

const getStep2Class = (t: ApprovalTicket) => {
  if (getStep2Signed(t)) return 'step-done';
  if (getStep1Signed(t) && isTicketPending(t)) return 'step-active';
  return 'step-pending';
};

const getStatusTagClass = (status: string) => {
  const st = (status || '').toLowerCase();
  if (st === 'approved' || st === 'modified') return 'el-tag--success';
  if (st === 'completed') return 'el-tag--primary';
  if (st === 'break_glass_approved') return 'el-tag--danger el-tag--dark';
  return 'el-tag--danger';
};

const getStatusDisplay = (t: ApprovalTicket) => {
  const st = (t.status || '').toLowerCase();
  if (st === 'approved' || st === 'modified') return '已核准放行';
  if (st === 'completed') return '已逆向回滚闭环';
  if (st === 'break_glass_approved') return `已紧急破窗放行 (${t.break_glass_info?.operator || 'admin'})`;
  if (st === 'pending_review_2') return '一审已签 · 等待二审复核';
  return '已阻断驳回';
};

const refreshTickets = async () => {
  try {
    const res = await getApprovals();
    if (res?.tickets) tickets.value = res.tickets;
  } catch (e) {}
};

const handleDecision = async (ticketId: string, action: string) => {
  try {
    await submitApprovalDecision({
      ticket_id: ticketId,
      action: action,
      reason: action === 'REJECT' ? 'SRE 团队人工阻断高危操作' : 'SRE 团队核准放行'
    });
    ElMessage.success('审批处理成功！');
    refreshTickets();
  } catch (e) {}
};

const openTwoPersonModal = (t: ApprovalTicket, stage: number) => {
  signingTicket.value = t;
  signingStage.value = stage;
  signCommentInput.value = stage === 1 ? 'SRE 初审确认变更影响受控' : 'SRE 二审复核确认放行';
  if (stage === 1) {
    selectedSigner.value = 'senior_sre';
  } else {
    // 阶段 2: 自动选中独立复核人，避开一审人
    const firstOp = (t.signatures?.[0]?.operator || '').toLowerCase();
    if (firstOp === 'senior_sre') {
      selectedSigner.value = 'sre_lead';
    } else if (firstOp === 'sre_lead') {
      selectedSigner.value = 'senior_sre';
    } else {
      selectedSigner.value = 'sre_lead';
    }
  }
  showSignModal.value = true;
};

const confirmTwoPersonSign = async () => {
  if (!signingTicket.value) return;
  try {
    const signerRole = selectedSigner.value === 'admin' ? 'ROLE_ADMIN' : 'ROLE_SENIOR_SRE';
    const res = await submitTwoPersonSign({
      ticket_id: signingTicket.value.ticket_id,
      operator: selectedSigner.value,
      role: signerRole,
      stage: signingStage.value,
      comment: signCommentInput.value.trim()
    });
    if (res?.success) {
      ElMessage.success('会签签字成功！');
      showSignModal.value = false;
      refreshTickets();
    } else {
      ElMessage.error(res?.error || '会签处理失败');
    }
  } catch (e: any) {
    const errMsg = e?.response?.data?.error || e?.message || '会签请求异常';
    ElMessage.error(errMsg);
  }
};

const openBreakGlassModal = (t: ApprovalTicket) => {
  breakGlassTicket.value = t;
  breakGlassKey.value = 'BREAK_GLASS_PROD_EMERGENCY_2026';
  breakGlassReason.value = '生产级核心链路瘫痪，审批人全部失联，启用破窗应急机制恢复集群';
  showBreakGlassModal.value = true;
};

const confirmBreakGlass = async () => {
  if (!breakGlassTicket.value) return;
  if (!breakGlassKey.value.trim()) {
    ElMessage.warning('请输入破窗秘钥口令');
    return;
  }
  if (!breakGlassReason.value.trim() || breakGlassReason.value.length < 5) {
    ElMessage.warning('破窗事由不可少于 5 字');
    return;
  }

  try {
    const reasonText = (breakGlassReason.value || '').trim();
    const res = await triggerBreakGlass({
      ticket_id: breakGlassTicket.value.ticket_id,
      operator: 'admin',
      role: 'ROLE_ADMIN',
      break_glass_key: breakGlassKey.value.trim(),
      emergency_reason: reasonText,
      justification: reasonText
    });
    if (res?.success) {
      ElMessage.success('紧急破窗特权通道已核准放行！');
      showBreakGlassModal.value = false;
      refreshTickets();
    } else {
      ElMessage.error(res?.error || '破窗授权失败');
    }
  } catch (e: any) {
    ElMessage.error(e?.message || '破窗请求异常');
  }
};

const openModifyModal = (t: ApprovalTicket) => {
  modifyingTicket.value = t;
  modifyCommandInput.value = t.proposed_command;
  onCommandInput();
  showModifyModal.value = true;
};

const onCommandInput = () => {
  clearTimeout(debounceTimer);
  const cmd = modifyCommandInput.value.trim();
  if (!cmd) {
    astStatus.value = 'idle';
    astBadgeText.value = '等待输入';
    astBadgeClass.value = 'el-tag--info';
    astMessage.value = '请输入指令以触发后端 Shell AST 语法与破坏性规则实时安检...';
    isAstValid.value = false;
    return;
  }

  astBadgeText.value = '审查中...';
  astMessage.value = '正在调用 Go AST 安全内核进行深度词法分析与白名单比对...';

  debounceTimer = setTimeout(async () => {
    try {
      const res = await validateCommandAST(cmd);
      if (res?.valid) {
        astStatus.value = 'safe';
        astBadgeText.value = 'AST 审查通过';
        astBadgeClass.value = 'el-tag--success';
        astMessage.value = res.message || '指令安全白名单校验通过，允许受控沙箱执行';
        isAstValid.value = true;
      } else {
        astStatus.value = 'blocked';
        astBadgeText.value = '高危拦截阻断';
        astBadgeClass.value = 'el-tag--danger';
        astMessage.value = res.message || '命中高危破坏性指令红线，严禁在沙箱中执行！';
        isAstValid.value = false;
      }
    } catch (e) {
      isAstValid.value = false;
    }
  }, 300);
};

const submitModifiedCommand = async () => {
  if (!modifyingTicket.value) return;
  try {
    await submitApprovalDecision({
      ticket_id: modifyingTicket.value.ticket_id,
      action: 'MODIFY_COMMAND',
      modified_command: modifyCommandInput.value.trim(),
      reason: modifyReasonInput.value.trim()
    });
    ElMessage.success('修正指令提交成功并已核准受控放行！');
    showModifyModal.value = false;
    refreshTickets();
  } catch (e) {}
};

onMounted(() => {
  refreshTickets();
});
</script>

<style scoped lang="scss">
.approvals-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  flex-wrap: wrap;
  gap: 10px;
}

.approvals-header-actions {
  display: flex;
  gap: 8px;
}

.webhook-guide-card {
  padding: 12px 16px;
  margin-bottom: 12px;
  border: 1px dashed #b3d1ff;
  background: #f8fbff;
}

.webhook-guide-title {
  font-size: 12.5px;
  font-weight: 600;
  color: #1f2329;
  margin-bottom: 8px;
}

.webhook-guide-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
  gap: 10px;
}

.webhook-sub {
  font-size: 11.5px;
  color: #4e5969;
  margin-bottom: 4px;
}

.webhook-code {
  margin: 0;
  padding: 8px 10px;
  background: #1f2329;
  color: #d4d4d4;
  border-radius: 4px;
  font-size: 11.5px;
  font-family: var(--font-mono, monospace);
  overflow-x: auto;
}

.source-filter-bar {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 6px;
  padding: 10px 14px;
  margin-bottom: 14px;
}

.source-filter-label {
  font-size: 12px;
  color: #646a73;
  margin-right: 4px;
}

.source-pill {
  padding: 3px 10px;
  font-size: 12px;
  border-radius: 4px;
  border: 1px solid #dcdfe6;
  background: #ffffff;
  color: #4e5969;
  cursor: pointer;

  &.active {
    background: #005eeb;
    border-color: #005eeb;
    color: #ffffff;
  }
}

.source-badge {
  margin-left: 6px;
}

.callback-pill {
  margin-left: 6px;
  padding: 1px 6px;
  border-radius: 3px;
  font-size: 11px;

  &.ok { background: rgba(103, 194, 58, 0.15); color: #67c23a; }
  &.fail { background: rgba(245, 108, 108, 0.15); color: #f56c6c; }
}

.approvals-container {
  display: flex;
  flex-direction: column;
}

.section-header {
  margin-bottom: 8px;
}

.section-title {
  font-size: 14.5px;
  font-weight: 600;
  color: #1f2329;
}

.section-desc {
  font-size: 12.5px;
  color: #646a73;
  margin-bottom: 20px;
  line-height: 1.5;
}

.empty-card {
  text-align: center;
  padding: 48px;
}

.tickets-list {
  display: flex;
  flex-direction: column;
  gap: 16px;
}

.ticket-card {
  padding: 16px 18px;
  display: flex;
  flex-direction: column;
  gap: 12px;

  &.pending, &.pending_review_1, &.pending_review_2 { border-left: 3px solid #e6a23c; }
  &.approved, &.modified { border-left: 3px solid #67c23a; }
  &.completed { border-left: 3px solid #005fb8; }
  &.break_glass_approved { border-left: 3px solid #f56c6c; }
  &.rejected { border-left: 3px solid #f56c6c; }
}

.ticket-head {
  display: flex;
  justify-content: space-between;
  align-items: flex-start;
  flex-wrap: wrap;
  gap: 8px;
}

.ticket-title {
  font-size: 14px;
  font-weight: 600;
  color: #1f2329;
}

.ticket-meta {
  font-size: 11px;
  color: #646a73;
  margin-top: 3px;
}

/* 爆炸半径药丸 */
.blast-badge {
  font-size: 11px;
  font-weight: 600;
  padding: 2px 8px;
  border-radius: 4px;

  &.blast-low {
    background: rgba(103, 194, 58, 0.15);
    color: #67c23a;
    border: 1px solid rgba(103, 194, 58, 0.3);
  }
  &.blast-medium {
    background: rgba(0, 94, 235, 0.15);
    color: #005eeb;
    border: 1px solid rgba(0, 94, 235, 0.3);
  }
  &.blast-high {
    background: rgba(230, 162, 60, 0.15);
    color: #e6a23c;
    border: 1px solid rgba(230, 162, 60, 0.3);
  }
  &.blast-critical {
    background: rgba(245, 108, 108, 0.2);
    color: #f56c6c;
    border: 1px solid rgba(245, 108, 108, 0.4);
  }
}

/* 双人会签横条 */
.two-person-step-bar {
  display: flex;
  align-items: center;
  gap: 12px;
  background: #fafafa;
  border: 1px solid #e4e7ed;
  border-radius: 6px;
  padding: 8px 12px;
}

.step-node {
  display: flex;
  align-items: center;
  gap: 8px;
  font-size: 12px;

  .step-circle {
    width: 22px;
    height: 22px;
    border-radius: 50%;
    display: flex;
    align-items: center;
    justify-content: center;
    font-size: 11px;
    font-weight: 700;
  }

  &.step-done {
    .step-circle { background: #67c23a; color: #ffffff; }
    .step-label { color: #67c23a; font-weight: 600; }
  }
  &.step-active {
    .step-circle { background: #e6a23c; color: #ffffff; }
    .step-label { color: #b88230; font-weight: 600; }
  }
  &.step-pending {
    .step-circle { background: #e4e7ed; color: #646a73; }
    .step-label { color: #8f959e; }
  }
}

.step-arrow {
  color: #a8abb2;
  font-size: 14px;
}

.command-box {
  background: #fafafa;
  border: 1px solid var(--panel-border);
  padding: 12px;
  border-radius: 4px;
  font-size: 12.5px;
}

.terminal-box {
  background: var(--terminal-bg);
  border: 1px solid var(--terminal-border);
  border-radius: 4px;
  padding: 10px 14px;

  &.rollback {
    border-color: #4a6fa5;
  }
}

.terminal-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  font-size: 11px;
  color: #b8b8b8;
  border-bottom: 1px solid rgba(255, 255, 255, 0.08);
  padding-bottom: 6px;
  margin-bottom: 8px;
}

.terminal-stdout {
  margin: 0;
  font-family: var(--font-mono);
  font-size: 11.5px;
  color: #95de64;
  white-space: pre-wrap;
  word-break: break-all;
  max-height: 180px;
  overflow-y: auto;
}

.ticket-actions {
  display: flex;
  gap: 8px;
  justify-content: flex-end;
  align-items: center;
  flex-wrap: wrap;
}

.el-button--break-glass {
  background: rgba(245, 108, 108, 0.12) !important;
  border: 1px solid #f56c6c !important;
  color: #f56c6c !important;

  &:hover {
    background: #f56c6c !important;
    color: #ffffff !important;
  }
}

.ast-feedback-banner {
  border: 1px solid var(--panel-border);
  background: #fafafa;
  padding: 10px 14px;
  border-radius: 4px;
  font-size: 12px;
  font-family: var(--font-mono);
  display: flex;
  align-items: center;
  gap: 10px;

  &.safe {
    border-color: rgba(103, 194, 58, 0.5);
    background: rgba(103, 194, 58, 0.08);
    color: #67c23a;
  }

  &.blocked {
    border-color: rgba(245, 108, 108, 0.5);
    background: rgba(245, 108, 108, 0.08);
    color: #f56c6c;
  }
}

.modal-overlay {
  position: fixed;
  top: 0;
  left: 0;
  width: 100vw;
  height: 100vh;
  background: rgba(0, 0, 0, 0.45);
  display: flex;
  align-items: center;
  justify-content: center;
  z-index: 1000;
}

.modal-card {
  background: var(--panel-card-bg);
  border: 1px solid var(--panel-border);
  border-radius: 6px;
  width: 90%;
  display: flex;
  flex-direction: column;
}

.modal-header {
  padding: 14px 18px;
  background: #fafafa;
  border-bottom: 1px solid var(--panel-border);
  display: flex;
  justify-content: space-between;
  align-items: center;
}

.btn-close {
  background: transparent;
  border: none;
  color: #646a73;
  font-size: 18px;
  cursor: pointer;
}

.modal-body {
  padding: 20px;
  display: flex;
  flex-direction: column;
  gap: 14px;
}

.form-group {
  display: flex;
  flex-direction: column;
  gap: 6px;
  label { font-size: 12px; color: #646a73; }
}

.modal-footer {
  padding: 12px 18px;
  background: #fafafa;
  border-top: 1px solid var(--panel-border);
  display: flex;
  justify-content: flex-end;
  gap: 10px;
}
</style>
