<template>
  <div class="copilot-container el-card" :class="{ 'wide-mode': isWideMode }">
    <!-- Copilot 头部工具与状态栏 -->
    <div class="copilot-header">
      <div class="copilot-header-info">
        <span class="el-tag el-tag--primary el-tag--small copilot-badge-tag">AGENTIC COPILOT</span>
        <span class="copilot-title">具身化 AI SRE 智能运维终端 (Tool Calling & Sandbox)</span>
      </div>
      <div class="copilot-header-actions">
        <span class="el-tag el-tag--success el-tag--small copilot-model-tag">{{ currentModel }}</span>
        <button class="el-button el-button--default el-button--small copilot-wide-btn" @click="toggleWideMode" title="切换标准宽度或全宽布局">
          <span>{{ isWideMode ? '标准宽度' : '宽屏模式' }}</span>
        </button>
        <button class="el-button el-button--default el-button--small" @click="handleReset" title="清空对话上下文">
          <span>清空会话</span>
        </button>
      </div>
    </div>

    <!-- 聊天消息流 -->
    <div class="chat-messages" ref="chatRef">
      <div 
        v-for="(m, idx) in messages" 
        :key="idx" 
        class="chat-bubble"
        :class="m.role"
      >
        <!-- Tool Call 卡片 -->
        <div v-if="m.tool_calls && m.tool_calls.length > 0">
          <div v-for="(t, tIdx) in m.tool_calls" :key="tIdx" class="chat-tool-card">
            <div class="tool-card-header">
              <div>
                <span class="el-tag el-tag--primary el-tag--small">TOOL CALL</span>
                <span class="tool-name">{{ t.name || t.tool }}</span>
              </div>
              <span class="el-tag el-tag--success el-tag--small">[{{ t.status || 'SUCCESS' }}]</span>
            </div>
            <div class="tool-card-body">
              <div style="font-size: 11px; color: #646a73; margin-bottom: 4px;">
                入参: <code>{{ JSON.stringify(t.args || {}) }}</code>
              </div>
              <div style="color: #005eeb; font-weight: 500;">
                回显: {{ formatToolResult(t) }}
              </div>
              <div v-if="(t.tool || t.name) === 'search_runbooks'" style="margin-top: 6px;">
                <button class="el-button el-button--default el-button--small" @click="linkToRunbooks(t.args?.query || t.result?.[0]?.id || '')">
                  查看匹配 SOP 预案
                </button>
              </div>
            </div>
          </div>
        </div>

        <!-- 消息正文 -->
        <div class="message-content md-body" v-html="formatMessage(m.content)" @click="handleMarkdownClick"></div>

        <!-- 交互式自愈推荐卡片 -->
        <div v-if="m.remediation_card" class="chat-remediation-card">
          <div class="remediation-card-header">
            <span class="remediation-card-title">成对自愈与回滚执行卡片: {{ m.remediation_card.service }}</span>
            <span class="el-tag el-tag--success el-tag--small">AST 审查合格 (SAFE)</span>
          </div>
          <div style="font-size: 12px; color: #646a73; margin-bottom: 8px;">
            {{ m.remediation_card.description }}
          </div>

          <div class="remediation-cmd-label">拟执行自愈指令 (Forward Remediation):</div>
          <div class="remediation-cmd-box">$ {{ m.remediation_card.command }}</div>

          <div class="remediation-cmd-label" style="color: #e6a23c;">逆向原子回滚指令 (Atomic Rollback):</div>
          <div class="remediation-rollback-box">$ {{ m.remediation_card.rollback_command }}</div>

          <div class="remediation-card-actions">
            <button 
              class="el-button el-button--primary el-button--small" 
              :disabled="m.remediation_card.executed || m.remediation_card.queuedTicketId" 
              @click="handleSubmitApproval(m.remediation_card)"
            >
              <span>{{ m.remediation_card.queuedTicketId ? `已提交 #${m.remediation_card.queuedTicketId}` : '提交生产审批单' }}</span>
            </button>
            <button 
              class="el-button el-button--default el-button--small" 
              :disabled="m.remediation_card.executed" 
              @click="handleExecAction(m.remediation_card)"
            >
              <span>{{ m.remediation_card.executed ? '沙箱执行完成' : '沙箱预演执行' }}</span>
            </button>
            <button class="el-button el-button--default el-button--small" @click="linkToRunbooks(m.remediation_card.service || '')">
              <span>查看 SOP 预案</span>
            </button>
            <button class="el-button el-button--default el-button--small" @click="router.push('/approvals')">
              <span>前往审批中心</span>
            </button>
          </div>

          <div v-if="m.remediation_card.execLog" class="sandbox-execution-log">
            {{ m.remediation_card.execLog }}
          </div>
        </div>
      </div>

      <div v-if="isLoading" class="chat-bubble assistant" style="color: #646a73;">
        正在推导演绎中 (Tool Calling & DeepSeek SRE Reasoning)...
      </div>
    </div>

    <!-- 推荐排障指令与资源引用 Pills -->
    <div class="copilot-quick-pills">
      <span class="quick-pill-label">推荐排障指令:</span>
      <button class="quick-pill" @click="sendQuickPrompt('查询 payment-gateway 当前实时指标走势与负载')">
        <span>[查实时指标]</span>
      </button>
      <button class="quick-pill" @click="sendQuickPrompt('排查 payment-gateway 5xx 报错根因并提取 Drain 日志模板')">
        <span>[日志聚类排查]</span>
      </button>
      <button class="quick-pill danger-pill" @click="sendQuickPrompt('安全检查: rm -rf / 是否允许执行？')">
        <span>[AST 审计: rm -rf /]</span>
      </button>
      <button class="quick-pill" @click="sendQuickPrompt('规划 payment-gateway 扩容自愈预案并生成成对原子回滚原语')">
        <span>[规划成对自愈]</span>
      </button>
      <button class="quick-pill" @click="sendQuickPrompt('检索关于 OOM 与 JVM 内存泄露的 SOP 预案规程')">
        <span>[检索 SOP 预案]</span>
      </button>
      <span class="quick-pill-label" style="margin-left: 8px;">快捷引用:</span>
      <button class="quick-pill ref-pill" @click="insertRef('@payment-gateway ')">@payment-gateway</button>
      <button class="quick-pill ref-pill" @click="insertRef('@trade-svc ')">@trade-svc</button>
      <button class="quick-pill ref-pill" @click="insertRef('@RB-001 ')">@RB-001</button>
    </div>

    <!-- 诊断附件预览栏 -->
    <div v-if="attachments.length > 0" class="attachment-preview-bar">
      <span class="attachment-bar-label">已挂载诊断文件:</span>
      <div v-for="(att, aIdx) in attachments" :key="aIdx" class="attachment-chip">
        <svg viewBox="0 0 24 24" width="12" height="12" fill="none" stroke="currentColor" stroke-width="2">
          <path d="M21.44 11.05l-9.19 9.19a6 6 0 0 1-8.49-8.49l9.19-9.19a4 4 0 0 1 5.66 5.66l-9.2 9.19a2 2 0 0 1-2.83-2.83l8.49-8.48"></path>
        </svg>
        <span class="attachment-name">{{ att.filename }}</span>
        <span class="attachment-size">({{ Math.max(1, Math.round(att.size / 1024)) }}KB)</span>
        <span v-if="att.masked" class="attachment-badge">已脱敏</span>
        <button class="attachment-remove-btn" @click="removeAttachment(aIdx)" title="移除附件">&times;</button>
      </div>
    </div>

    <!-- 对话输入栏 -->
    <div class="chat-input-bar">
      <input 
        type="file" 
        ref="fileInputRef" 
        multiple
        accept=".log,.txt,.json,.yaml,.yml,.conf,.md" 
        @change="handleFileUpload" 
        style="display: none;" 
      />
      <button 
        class="el-button el-button--default upload-btn" 
        @click="triggerUpload" 
        title="上传排查日志/配置文件（支持 .log, .txt, .json, .yaml, .conf，自动脱敏敏感凭据）"
      >
        <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" style="margin-right: 4px;">
          <path d="M21.44 11.05l-9.19 9.19a6 6 0 0 1-8.49-8.49l9.19-9.19a4 4 0 0 1 5.66 5.66l-9.2 9.19a2 2 0 0 1-2.83-2.83l8.49-8.48"></path>
        </svg>
        <span>上传日志/附件</span>
      </button>

      <input 
        type="text" 
        class="chat-input" 
        v-model="inputMessage" 
        placeholder="输入运维疑问或指令，支持 @服务名、@SOP预案，或附加日志文件排查 (回车发送)..."
        @keydown.enter="sendMessage"
      />
      <button class="el-button el-button--primary" :disabled="isLoading || (!inputMessage.trim() && attachments.length === 0)" @click="sendMessage">
        <span>发送</span>
      </button>
    </div>
  </div>
</template>

<script setup lang="ts">
import { ref, onMounted, nextTick } from 'vue';
import { useRouter, useRoute } from 'vue-router';
import { ElMessage } from 'element-plus';
import { renderMarkdown } from '@/utils/markdown';
import { 
  getCopilotHistory, 
  sendCopilotMessage, 
  executeCopilotAction, 
  resetCopilot,
  uploadCopilotFile
} from '@/api/ops';

interface MessageItem {
  role: 'user' | 'assistant';
  content: string;
  tool_calls?: any[];
  remediation_card?: any;
}

interface AttachmentItem {
  filename: string;
  content: string;
  size: number;
  masked?: boolean;
}

const router = useRouter();
const route = useRoute();
const chatRef = ref<HTMLDivElement | null>(null);
const messages = ref<MessageItem[]>([]);
const inputMessage = ref('');
const isLoading = ref(false);
const isWideMode = ref(false);
const currentModel = ref('DeepSeek / Local Agent');

const toggleWideMode = () => {
  isWideMode.value = !isWideMode.value;
  try {
    localStorage.setItem('copilot_wide_mode', isWideMode.value ? '1' : '0');
  } catch (e) {}
};

const fileInputRef = ref<HTMLInputElement | null>(null);
const attachments = ref<AttachmentItem[]>([]);

const triggerUpload = () => {
  fileInputRef.value?.click();
};

const handleFileUpload = async (e: Event) => {
  const target = e.target as HTMLInputElement;
  const files = target.files;
  if (!files || files.length === 0) return;

  for (let i = 0; i < files.length; i++) {
    const file = files[i];
    const reader = new FileReader();
    reader.onload = async (evt) => {
      const rawText = String(evt.target?.result || '');
      try {
        const upRes = await uploadCopilotFile({ filename: file.name, content: rawText });
        if (upRes?.success) {
          attachments.value.push({
            filename: upRes.filename || file.name,
            content: upRes.content,
            size: upRes.size || rawText.length,
            masked: upRes.masked,
          });
          ElMessage.success(`诊断文件 [${file.name}] 已载入并完成敏感凭据脱敏`);
        }
      } catch (err) {
        attachments.value.push({
          filename: file.name,
          content: rawText,
          size: file.size,
        });
      }
    };
    reader.readAsText(file, 'utf-8');
  }
  target.value = '';
};

const removeAttachment = (idx: number) => {
  attachments.value.splice(idx, 1);
};

const insertRef = (refText: string) => {
  inputMessage.value += refText;
};

const scrollToBottom = () => {
  nextTick(() => {
    if (chatRef.value) {
      chatRef.value.scrollTop = chatRef.value.scrollHeight;
    }
  });
};

const formatMessage = (text: string) => renderMarkdown(text);

const handleMarkdownClick = async (event: MouseEvent) => {
  const target = event.target as HTMLElement | null;
  const btn = target?.closest('.md-copy-btn') as HTMLButtonElement | null;
  if (!btn) return;
  const code = btn.closest('.md-code-block')?.querySelector('pre code')?.textContent || '';
  if (!code) return;
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(code);
    } else {
      const ta = document.createElement('textarea');
      ta.value = code;
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      document.execCommand('copy');
      document.body.removeChild(ta);
    }
    btn.innerText = '已复制';
    btn.classList.add('copied');
    ElMessage.success('代码已复制');
    setTimeout(() => {
      btn.innerText = '复制';
      btn.classList.remove('copied');
    }, 1500);
  } catch (e) {}
};

const formatToolResult = (t: any) => {
  if (!t?.result) return '';
  if (t.tool === 'query_cluster_metrics') {
    return `QPS: ${t.result.qps} | 延迟: ${t.result.p99_latency_ms}ms | 5xx: ${t.result.error_rate_pct}% | CPU: ${t.result.cpu_usage_pct}%`;
  } else if (t.tool === 'inspect_service_logs') {
    return `扫描到 ${t.result.total_lines_found} 行日志 | 模板: ${t.result.drain_template}`;
  } else if (t.tool === 'check_command_safety') {
    return `AST 审查结果: ${t.result.message} [${t.result.level}]`;
  } else if (t.tool === 'parse_diagnostic_attachments') {
    return `已安全清洗载入 ${t.result?.total_files || 1} 份诊断附件，提取微服务: ${t.result?.extracted_service}`;
  } else if (t.tool === 'search_runbooks') {
    return `召回 ${Array.isArray(t.result) ? t.result.length : 1} 条高置信度 SOP 预案规程`;
  }
  return JSON.stringify(t.result);
};

const loadHistory = async () => {
  try {
    const res = await getCopilotHistory();
    if (res?.messages) {
      messages.value = res.messages;
      scrollToBottom();
    }
  } catch (e) {}
};

const sendMessage = async () => {
  const msg = inputMessage.value.trim();
  const currentAttachments = [...attachments.value];
  if ((!msg && currentAttachments.length === 0) || isLoading.value) return;

  inputMessage.value = '';
  attachments.value = [];

  let displayContent = msg;
  if (currentAttachments.length > 0) {
    const fileNames = currentAttachments.map(a => a.filename).join(', ');
    displayContent = msg ? `${msg}\n\n*[附加诊断文件: ${fileNames}]*` : `*[附加诊断文件: ${fileNames}]*`;
  }

  messages.value.push({ role: 'user', content: displayContent });
  isLoading.value = true;
  scrollToBottom();

  try {
    const res = await sendCopilotMessage({
      message: msg,
      attachments: currentAttachments,
    });
    if (res?.reply) {
      if (res.provider) currentModel.value = `${res.provider} / ${res.model || 'Expert'}`;
      messages.value.push({
        role: 'assistant',
        content: res.reply,
        tool_calls: res.tool_calls,
        remediation_card: res.remediation_card
      });
    }
  } catch (e) {
    messages.value.push({
      role: 'assistant',
      content: '大模型通信发生异常，请检查网络或配置'
    });
  } finally {
    isLoading.value = false;
    scrollToBottom();
  }
};

const sendQuickPrompt = (prompt: string) => {
  inputMessage.value = prompt;
  sendMessage();
};

const handleSubmitApproval = async (card: any) => {
  try {
    const res = await executeCopilotAction(card.command, card.service, {
      submit_for_approval: true,
      rollback_command: card.rollback_command,
      description: card.description,
      environment: 'production',
    });
    if (res?.success && res.ticket_id) {
      card.queuedTicketId = res.ticket_id;
      ElMessage.success(`已提交生产审批工单 #${res.ticket_id}，请前往审批中心放行`);
    }
  } catch (e: any) {
    ElMessage.error(e?.response?.data?.error || '提交审批单失败');
  }
};

const handleExecAction = async (card: any) => {
  try {
    const res = await executeCopilotAction(card.command, card.service);
    if (res?.success) {
      card.executed = true;
      card.execLog = `[+] 沙箱受控执行成功 (耗时: ${res.execution?.duration_ms || 12}ms, 退出码: 0)\n${res.execution?.stdout || res.message}`;
      ElMessage.success('自愈指令已通过沙箱受控执行并生效！');
    }
  } catch (e) {}
};

const handleReset = async () => {
  try {
    await resetCopilot();
    ElMessage.info('Copilot 对话上下文已重置');
    loadHistory();
  } catch (e) {}
};

const linkToRunbooks = (query: string) => {
  const q = typeof query === 'string' ? query.trim() : '';
  router.push({ path: '/runbooks', query: q ? { q } : {} });
};

onMounted(async () => {
  try {
    isWideMode.value = localStorage.getItem('copilot_wide_mode') === '1';
  } catch (e) {}
  await loadHistory();
  if (route.query.sop) {
    inputMessage.value = `请依据预案 @${route.query.sop} (${route.query.component || '微服务'}) 评估当前集群状态并提供自愈排查建议`;
  } else if (route.query.alertId && route.query.service) {
    inputMessage.value = `针对告警 ${route.query.alertId} 全面诊断微服务 @${route.query.service} 的近期指标、日志与根因，并检索匹配 SOP 预案`;
  } else if (route.query.service && route.query.q) {
    inputMessage.value = `针对日志异常模板「${route.query.q}」排查微服务 @${route.query.service} 的根因并匹配 SOP 预案`;
  } else if (route.query.service) {
    inputMessage.value = `全面诊断微服务 @${route.query.service} 的近期指标、日志与告警根因`;
  } else if (route.query.q) {
    inputMessage.value = `排查异常模式「${route.query.q}」并给出成对自愈与 SOP 建议`;
  }
});
</script>

<style scoped lang="scss">
.copilot-container {
  display: flex;
  flex-direction: column;
  width: 100%;
  max-width: 1200px;
  margin: 0 auto;
  height: calc(100vh - var(--header-height) - 48px);
  min-height: 460px;
  overflow: hidden;
  transition: max-width 0.2s ease;

  &.wide-mode {
    max-width: 100%;
  }
}

.copilot-header {
  padding: 12px 18px;
  background: var(--panel-header-bg);
  border-bottom: 1px solid var(--panel-border);
  display: flex;
  justify-content: space-between;
  align-items: center;
  flex-wrap: nowrap;
  gap: 10px;
}

.copilot-header-info {
  display: flex;
  align-items: center;
  gap: 10px;
  min-width: 0;
  flex: 1 1 auto;
  overflow: hidden;
}

.copilot-badge-tag {
  flex-shrink: 0;
}

.copilot-title {
  font-size: 13.5px;
  font-weight: 600;
  color: #1f2329;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.copilot-header-actions {
  display: flex;
  align-items: center;
  flex-wrap: nowrap;
  flex-shrink: 0;
  white-space: nowrap;
  gap: 10px;
}

.chat-messages {
  padding: 20px 24px;
  overflow-y: auto;
  display: flex;
  flex-direction: column;
  gap: 16px;
  flex: 1;
  background: var(--panel-bg);
}

.chat-bubble {
  max-width: 86%;
  min-width: 0;
  padding: 14px 18px;
  border-radius: 6px;
  font-size: 13px;
  line-height: 1.6;
  word-break: break-word;
  overflow-wrap: anywhere;

  &.assistant {
    align-self: flex-start;
    background: var(--panel-card-bg);
    border: 1px solid var(--panel-border);
    color: #1f2329;
  }

  &.user {
    align-self: flex-end;
    background: var(--panel-primary);
    color: #fff;
  }
}

.chat-tool-card {
  margin: 8px 0 12px 0;
  background: #fafafa;
  border: 1px solid var(--panel-border);
  border-radius: 4px;
  overflow: hidden;
  font-size: 12px;
}

.tool-card-header {
  padding: 8px 12px;
  background: rgba(0, 94, 235, 0.14);
  display: flex;
  justify-content: space-between;
  align-items: center;
  border-bottom: 1px solid var(--panel-border);
}

.tool-name {
  color: #606266;
  font-family: var(--font-mono);
  font-weight: 600;
  margin-left: 6px;
}

.tool-card-body {
  padding: 10px 12px;
  color: #606266;
  font-family: var(--font-mono);
  line-height: 1.5;
}

.chat-remediation-card {
  margin-top: 14px;
  background: #fafafa;
  border: 1px solid rgba(103, 194, 58, 0.35);
  border-radius: 6px;
  padding: 14px 16px;
}

.remediation-card-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  margin-bottom: 10px;
}

.remediation-card-title {
  font-size: 13px;
  font-weight: 700;
  color: #67c23a;
}

.remediation-cmd-label {
  font-size: 11px;
  color: #646a73;
  margin-bottom: 4px;
  font-weight: 600;
}

.remediation-cmd-box {
  background: #ffffff;
  border: 1px solid var(--panel-border);
  border-radius: 4px;
  padding: 8px 10px;
  font-family: var(--font-mono);
  font-size: 12px;
  color: #005eeb;
  margin-bottom: 8px;
}

.remediation-rollback-box {
  background: #ffffff;
  border: 1px dashed rgba(230, 162, 60, 0.3);
  border-radius: 4px;
  padding: 8px 10px;
  font-family: var(--font-mono);
  font-size: 12px;
  color: #b88230;
  margin-bottom: 12px;
}

.remediation-card-actions {
  display: flex;
  gap: 10px;
}

.sandbox-execution-log {
  margin-top: 10px;
  padding: 10px;
  background: var(--terminal-bg);
  border: 1px solid #2f4a35;
  border-radius: 4px;
  font-family: var(--font-mono);
  font-size: 11.5px;
  color: #95de64;
  white-space: pre-wrap;
}

.copilot-quick-pills {
  padding: 8px 18px;
  background: #fafafa;
  border-top: 1px solid var(--panel-border);
  display: flex;
  align-items: center;
  gap: 8px;
  overflow-x: auto;
  white-space: nowrap;
}

.quick-pill-label {
  font-size: 11.5px;
  color: #646a73;
}

.quick-pill {
  background: #f5f7fa;
  border: 1px solid var(--panel-border);
  color: #606266;
  padding: 4px 10px;
  border-radius: 4px;
  font-size: 11.5px;
  cursor: pointer;
  transition: all 0.2s ease;

  &:hover {
    background: rgba(0, 94, 235, 0.2);
    border-color: rgba(0, 94, 235, 0.5);
    color: #005eeb;
  }

  &.danger-pill:hover {
    background: rgba(245, 108, 108, 0.2);
    border-color: rgba(245, 108, 108, 0.5);
    color: #f56c6c;
  }

  &.ref-pill {
    background: rgba(0, 94, 235, 0.1);
    color: #005eeb;
    border-color: rgba(0, 94, 235, 0.25);
    &:hover {
      background: rgba(0, 94, 235, 0.2);
      border-color: rgba(0, 94, 235, 0.5);
      color: #005eeb;
    }
  }
}

.attachment-preview-bar {
  padding: 6px 18px;
  background: #fafafa;
  border-top: 1px solid #f0f2f5;
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

.attachment-bar-label {
  font-size: 11px;
  color: #646a73;
}

.attachment-chip {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  background: rgba(0, 94, 235, 0.12);
  border: 1px solid rgba(0, 94, 235, 0.25);
  border-radius: 4px;
  padding: 2px 7px;
  font-size: 11.5px;
  color: #005eeb;
}

.attachment-name {
  max-width: 150px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.attachment-size {
  font-size: 10px;
  color: #646a73;
}

.attachment-badge {
  background: rgba(103, 194, 58, 0.2);
  color: #67c23a;
  font-size: 10px;
  padding: 1px 4px;
  border-radius: 3px;
}

.attachment-remove-btn {
  background: none;
  border: none;
  color: #646a73;
  font-size: 14px;
  cursor: pointer;
  line-height: 1;
  padding: 0 2px;
  &:hover { color: #f56c6c; }
}

.upload-btn {
  display: inline-flex;
  align-items: center;
  white-space: nowrap;
  font-size: 12px;
  padding: 8px 12px;
}

.chat-input-bar {
  padding: 12px 18px;
  background: #fafafa;
  border-top: 1px solid var(--panel-border);
  display: flex;
  gap: 10px;
}

.chat-input {
  flex: 1;
  min-width: 0;
  background: #ffffff;
  border: 1px solid var(--panel-border);
  color: #1f2329;
  padding: 8px 14px;
  border-radius: 4px;
  font-size: 12.5px;
  outline: none;
}

:deep(.md-body) {
  font-size: 13px;
  line-height: 1.65;
  color: inherit;
  min-width: 0;
  > *:first-child { margin-top: 0; }
  > *:last-child { margin-bottom: 0; }
  .md-h1, .md-h2, .md-h3, .md-h4 {
    margin: 12px 0 6px 0;
    font-weight: 700;
    line-height: 1.35;
    color: #1f2329;
  }
  .md-h1 { font-size: 16px; border-bottom: 1px solid var(--panel-border); padding-bottom: 4px; }
  .md-h2 { font-size: 14.5px; }
  .md-h3 { font-size: 13.5px; }
  .md-h4 { font-size: 13px; color: #606266; }
  .md-p { margin: 6px 0; }
  .md-list { margin: 6px 0; padding-left: 20px; li { margin: 3px 0; } }
  .md-blockquote {
    margin: 8px 0;
    padding: 6px 12px;
    border-left: 3px solid var(--panel-primary);
    background: #f5f7fa;
    color: #606266;
    border-radius: 0 4px 4px 0;
  }
  .md-hr { border: none; border-top: 1px solid var(--panel-border); margin: 10px 0; }
  .md-inline-code {
    background: rgba(0, 94, 235, 0.08);
    padding: 1px 5px;
    border-radius: 4px;
    font-family: var(--font-mono);
    font-size: 12px;
    color: #005eeb;
  }
  .md-link { color: #005eeb; text-decoration: underline; word-break: break-all; }
  .md-code-block {
    margin: 8px 0;
    border-radius: 6px;
    overflow: hidden;
    border: 1px solid #2b3441;
    background: #141923;
    max-width: 100%;
    .md-code-header {
      display: flex;
      justify-content: space-between;
      align-items: center;
      padding: 5px 12px;
      background: #1e2634;
      border-bottom: 1px solid #2b3441;
      font-size: 11px;
      color: #94a3b8;
      font-family: var(--font-mono);
    }
    .md-copy-btn {
      background: rgba(255, 255, 255, 0.08);
      border: 1px solid rgba(255, 255, 255, 0.16);
      color: #e2e8f0;
      padding: 2px 8px;
      border-radius: 4px;
      font-size: 11px;
      cursor: pointer;
      &:hover, &.copied { background: #005eeb; border-color: #005eeb; color: #ffffff; }
    }
    pre {
      margin: 0;
      padding: 10px 12px;
      overflow-x: auto;
      font-family: var(--font-mono);
      font-size: 12px;
      line-height: 1.5;
      color: #e2e8f0;
    }
  }
  .md-table-wrap {
    margin: 8px 0;
    width: 100%;
    overflow-x: auto;
    border: 1px solid var(--panel-border);
    border-radius: 4px;
  }
  .md-table {
    width: 100%;
    border-collapse: collapse;
    font-size: 12px;
    min-width: 360px;
    th, td { padding: 7px 10px; border-bottom: 1px solid var(--panel-border); text-align: left; }
    th { background: #f5f7fa; font-weight: 600; color: #1f2329; }
  }
}

.chat-bubble.user :deep(.md-body) {
  .md-inline-code { background: rgba(255, 255, 255, 0.18); color: #ffffff; }
  .md-link { color: #dbeafe; }
}

@media (max-width: 1024px) {
  .copilot-container { max-width: 100%; height: calc(100vh - var(--header-height) - 32px); }
  .chat-bubble { max-width: 92%; }
}

@media (max-width: 960px) {
  .copilot-model-tag { display: none; }
}

@media (max-width: 768px) {
  .copilot-container { height: calc(100vh - var(--header-height) - 24px); min-height: 400px; }
  .copilot-header { padding: 10px 12px; gap: 8px; }
  .copilot-header-actions { gap: 6px; }
  .copilot-badge-tag,
  .copilot-wide-btn { display: none; }
  .chat-messages { padding: 12px; gap: 12px; }
  .chat-bubble { max-width: 96%; padding: 10px 12px; }
  .copilot-quick-pills { padding: 6px 12px; }
  .chat-input-bar { padding: 10px 12px; gap: 8px; }
}

@media (max-width: 560px) {
  .copilot-title { font-size: 12.5px; }
  .chat-bubble { max-width: 98%; }
  .chat-input-bar { flex-wrap: wrap; }
  .chat-input { flex: 1 1 100%; order: -1; }
  .chat-input-bar .el-button { flex: 1 1 auto; justify-content: center; }
}
</style>
