<template>
  <div class="terminal-view">
    <!-- 顶部状态卡片 -->
    <div class="el-card status-card">
      <div class="status-header">
        <div class="title-group">
          <div class="title-text">
            <span>OpsPilot 生产级受控交互终端</span>
            <span class="el-tag el-tag--small" :class="selectedHostObj ? 'el-tag--primary' : 'el-tag--success'">{{ envBadgeText }}</span>
            <span class="el-tag el-tag--primary el-tag--small">Go AST 语法守护</span>
          </div>
          <div class="desc-text">
            基于 POSIX AST 语法树实时准入审计。只读命令毫秒级放行，高危命令 (rm -rf / 等) 100% 物理阻断并扣分，初级 SRE 变更命令自动触发人机审批。
          </div>
        </div>
        <div class="actions-group">
          <div class="operator-info" style="display: flex; align-items: center; gap: 8px;">
            <span>目标:</span>
            <select v-model="targetHost" class="chat-input" style="padding: 3px 8px; font-size: 12px;">
              <option value="sandbox-default-pod">隔离沙箱 (Sandbox)</option>
              <option v-for="h in linuxHosts" :key="h.host_id" :value="h.host_id">{{ h.name }} ({{ h.ip }})</option>
            </select>
            <button class="el-button el-button--default el-button--small" @click="refreshHosts">刷新</button>
            <button class="el-button el-button--primary el-button--small" @click="$router.push('/hosts')">+ 接入虚拟机</button>
            操作员: <span class="code-badge operator-name">{{ activeUser }}</span>
            信用分: <span class="code-badge credit-score">{{ creditScore.toFixed(1) }}</span>
          </div>
          <button class="el-button el-button--default el-button--small" @click="clearScreen">
            清屏 (Clear)
          </button>
        </div>
      </div>
    </div>

    <!-- 快捷测试命令 Pills -->
    <div class="quick-commands">
      <span class="quick-label">快速验证用例:</span>
      <button class="quick-btn readonly" @click="setCommand('uname -a')">
        <span class="cmd-pill-lvl">L1 只读</span> uname -a
      </button>
      <button class="quick-btn readonly" @click="setCommand('free -h')">
        <span class="cmd-pill-lvl">L1 只读</span> free -h
      </button>
      <button class="quick-btn readonly" @click="setCommand('ps -ef')">
        <span class="cmd-pill-lvl">L1 只读</span> ps -ef
      </button>
      <button class="quick-btn readonly" @click="setCommand('df -h')">
        <span class="cmd-pill-lvl">L1 只读</span> df -h
      </button>
      <button class="quick-btn probe" @click="setCommand('docker ps')">
        <span class="cmd-pill-lvl">L2 探测</span> docker ps
      </button>
      <button class="quick-btn mutation" @click="setCommand('docker restart order-service')">
        <span class="cmd-pill-lvl">L3 变更</span> docker restart order-service
      </button>
      <button class="quick-btn danger" @click="setCommand('rm -rf /')">
        <span class="cmd-pill-lvl">L4 高危阻断</span> rm -rf /
      </button>
      <button class="quick-btn danger" @click="setCommand('kill -9 1')">
        <span class="cmd-pill-lvl">L4 阻断</span> kill -9 1
      </button>
      <button class="quick-btn danger" @click="setCommand('mkfs.ext4 /dev/sda')">
        <span class="cmd-pill-lvl">L4 阻断</span> mkfs.ext4 /dev/sda
      </button>
    </div>

    <!-- 终端视窗 -->
    <div class="terminal-window">
      <div class="terminal-header-bar">
        <div class="terminal-dots">
          <span class="dot red"></span>
          <span class="dot yellow"></span>
          <span class="dot green"></span>
        </div>
        <div class="terminal-title">{{ terminalTitle }}</div>
        <div class="terminal-info">VT100 ANSI 80x24</div>
      </div>

      <div class="terminal-body" ref="terminalScreenRef" @click="focusInput">
        <div class="terminal-line banner"><span style="color: #69b1ff;">========================================================================================</span></div>
        <div class="terminal-line banner"><span style="color: #95de64;">[OpsPilot Zero-Trust Interactive Terminal Engine]</span></div>
        <div class="terminal-line banner"><span style="color: #9a9a9a;">{{ bannerEnvText }}</span></div>
        <div class="terminal-line banner"><span style="color: #9a9a9a;">* Safety Gate: Go AST POSIX Parser (mvdan.cc/sh/v3/syntax)</span></div>
        <div class="terminal-line banner"><span style="color: #9a9a9a;">* Type your shell commands below or click preset test buttons above.</span></div>
        <div class="terminal-line banner"><span style="color: #69b1ff;">========================================================================================</span></div>

        <!-- 历史回显区 -->
        <div v-for="(item, idx) in outputLines" :key="idx" class="terminal-line" v-html="item"></div>

        <!-- 正在执行指示器 -->
        <div v-if="isExecuting" class="terminal-line">
          <span style="color: #8c8c8c;">... sending to Go AST security gate &amp; docker sandbox ...</span>
        </div>

        <!-- 输入提示行 -->
        <div class="terminal-prompt-line">
          <span class="terminal-prompt">{{ terminalPrompt }}</span>
          <input 
            ref="inputRef"
            v-model="inputCommand" 
            type="text" 
            class="terminal-input"
            autocomplete="off"
            spellcheck="false"
            placeholder="输入 Shell 指令，按 Enter 执行..."
            @keydown="handleKeydown"
          />
          <button class="el-button el-button--primary el-button--small" @click="submitCommand">
            执行 (Enter)
          </button>
        </div>
      </div>
    </div>
  </div>
</template>

<script setup lang="ts">
import { ref, computed, watch, nextTick, onMounted } from 'vue';
import { useRoute } from 'vue-router';
import { ElMessage } from 'element-plus';
import { executeTerminalCommand, getCurrentUser, getLinuxHosts, type LinuxHostItem } from '@/api/ops';

const route = useRoute();
const activeUser = ref('admin');
const creditScore = ref(100.0);
const targetHost = ref('sandbox-default-pod');
const linuxHosts = ref<LinuxHostItem[]>([]);

const selectedHostObj = computed(() => linuxHosts.value.find(h => h.host_id === targetHost.value) || null);
const envBadgeText = computed(() => {
  const h = selectedHostObj.value;
  if (!h) return 'Docker 沙箱隔离';
  return `Linux VM (${h.ip} | ${h.connection_mode === 'ops_daemon' ? 'Go Agent' : 'SSH'})`;
});
const terminalTitle = computed(() => {
  const h = selectedHostObj.value;
  if (!h) return 'sre@opspilot-sandbox: /workspace (Docker Ephemeral Sandbox | CapDrop ALL)';
  return `${h.username || 'root'}@${h.hostname || h.name} (${h.ip}:${h.port || 22} | AST Audited)`;
});
const bannerEnvText = computed(() => {
  const h = selectedHostObj.value;
  if (!h) return '* Environment: Ephemeral Docker Container (Memory Limit: 256MB, Readonly Rootfs)';
  return `* Target Host: Linux VM ${h.hostname || h.name} (${h.ip}:${h.port || 22}) | Mode: ${h.connection_mode}`;
});
const terminalPrompt = computed(() => {
  const h = selectedHostObj.value;
  if (!h) return `[${activeUser.value}@opspilot-sandbox /workspace]$ `;
  return `[${h.username || 'root'}@${h.hostname || h.name || h.ip} ~]$ `;
});

const refreshHosts = async () => {
  try {
    const hRes = await getLinuxHosts();
    linuxHosts.value = hRes.hosts || [];
  } catch (e) {}
};

watch(targetHost, () => {
  const h = selectedHostObj.value;
  const note = h
    ? `[Target Switched] 已切换至真实虚拟机: ${h.name} (${h.ip}:${h.port || 22})`
    : '[Target Switched] 已切回本地隔离沙箱 (Sandbox)';
  outputLines.value.push(`<span style="color: #69b1ff;">${note.replace(/</g, '&lt;')}</span>`);
  scrollToBottom();
});
const inputCommand = ref('');
const isExecuting = ref(false);
const outputLines = ref<string[]>([]);
const commandHistory = ref<string[]>([]);
const historyIndex = ref(-1);

const inputRef = ref<HTMLInputElement | null>(null);
const terminalScreenRef = ref<HTMLDivElement | null>(null);

const focusInput = () => {
  inputRef.value?.focus();
};

const clearScreen = () => {
  outputLines.value = [];
  focusInput();
};

const setCommand = (cmd: string) => {
  inputCommand.value = cmd;
  focusInput();
};

const scrollToBottom = () => {
  nextTick(() => {
    if (terminalScreenRef.value) {
      terminalScreenRef.value.scrollTop = terminalScreenRef.value.scrollHeight;
    }
  });
};

const handleKeydown = (e: KeyboardEvent) => {
  if (e.key === 'Enter') {
    e.preventDefault();
    submitCommand();
  } else if (e.key === 'ArrowUp') {
    e.preventDefault();
    if (commandHistory.value.length > 0) {
      if (historyIndex.value === -1) {
        historyIndex.value = commandHistory.value.length - 1;
      } else if (historyIndex.value > 0) {
        historyIndex.value--;
      }
      inputCommand.value = commandHistory.value[historyIndex.value];
    }
  } else if (e.key === 'ArrowDown') {
    e.preventDefault();
    if (commandHistory.value.length > 0 && historyIndex.value !== -1) {
      if (historyIndex.value < commandHistory.value.length - 1) {
        historyIndex.value++;
        inputCommand.value = commandHistory.value[historyIndex.value];
      } else {
        historyIndex.value = -1;
        inputCommand.value = '';
      }
    }
  }
};

const formatAnsi = (text: string): string => {
  if (!text) return '';
  let escaped = text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');

  escaped = escaped.replace(/\x1b\[31;1m|\x1b\[1;31m/g, '<span style="color: #ff7875; font-weight: 700;">');
  escaped = escaped.replace(/\x1b\[31m/g, '<span style="color: #ff7875;">');
  escaped = escaped.replace(/\x1b\[32;1m|\x1b\[1;32m/g, '<span style="color: #95de64; font-weight: 700;">');
  escaped = escaped.replace(/\x1b\[32m/g, '<span style="color: #95de64;">');
  escaped = escaped.replace(/\x1b\[33;1m|\x1b\[1;33m/g, '<span style="color: #ffd666; font-weight: 700;">');
  escaped = escaped.replace(/\x1b\[33m/g, '<span style="color: #ffd666;">');
  escaped = escaped.replace(/\x1b\[36;1m|\x1b\[1;36m/g, '<span style="color: #69b1ff; font-weight: 700;">');
  escaped = escaped.replace(/\x1b\[36m/g, '<span style="color: #69b1ff;">');
  escaped = escaped.replace(/\x1b\[90m/g, '<span style="color: #8c8c8c;">');
  escaped = escaped.replace(/\x1b\[0m/g, '</span>');
  escaped = escaped.replace(/\r\n|\n/g, '<br>');
  return escaped;
};

const submitCommand = async () => {
  const cmd = inputCommand.value.trim();
  if (!cmd || isExecuting.value) return;

  commandHistory.value.push(cmd);
  historyIndex.value = -1;
  inputCommand.value = '';

  const safeCmdHtml = cmd.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  const promptLine = `<span style="color: #69b1ff; font-weight: 600;">${terminalPrompt.value.replace(/</g, '&lt;')}</span><span style="color: #e2e8f0;">${safeCmdHtml}</span>`;
  outputLines.value.push(promptLine);
  scrollToBottom();

  isExecuting.value = true;
  try {
    const res = await executeTerminalCommand({
      command: cmd,
      session_id: 'vue-web-session',
      active_username: activeUser.value,
      target_host: targetHost.value,
    });

    if (res && res.success && res.data) {
      const d = res.data;
      if (d.stdout) outputLines.value.push(formatAnsi(d.stdout));
      if (d.stderr) outputLines.value.push(formatAnsi(d.stderr));

      if (d.credit_score !== undefined) {
        creditScore.value = d.credit_score;
      }
      if (d.blocked_by_guardrail) {
        ElMessage.error(`[安全阻断] 指令触发 AST 红线: ${d.violation_code || d.block_reason}`);
      }
      if (d.ticket_id) {
        ElMessage.warning(`[RBAC 拦截] 变更指令已提交审批工单: #${d.ticket_id}`);
      }
    } else {
      outputLines.value.push(`<span style="color: #ff7875;">[ERROR] 执行失败: ${res?.error || '请求异常'}</span>`);
    }
  } catch (e: any) {
    outputLines.value.push(`<span style="color: #ff7875;">[ERROR] 网络异常: ${e.message}</span>`);
  } finally {
    isExecuting.value = false;
    scrollToBottom();
    focusInput();
  }
};

const applyLinkedCommand = (rawCmd: unknown) => {
  const cmd = typeof rawCmd === 'string' ? rawCmd.trim() : '';
  if (!cmd) return;
  setCommand(cmd);
  const safeCmd = cmd.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  outputLines.value.push(`<span style="color: #95de64;">[SOP Linked] 已预填来自 SOP 预案的命令: ${safeCmd} (请核对目标主机后按 Enter 执行)</span>`);
  scrollToBottom();
};

watch(() => route.query.cmd, (cmd) => {
  applyLinkedCommand(cmd);
});

onMounted(async () => {
  try {
    const res = await getCurrentUser();
    if (res?.success && res.data?.user) {
      activeUser.value = res.data.user.username;
      creditScore.value = res.data.user.credit_score;
    }
  } catch (e) {}
  try {
    const hRes = await getLinuxHosts();
    linuxHosts.value = hRes.hosts || [];
    if (hRes.active_host_id) targetHost.value = hRes.active_host_id;
  } catch (e) {}
  applyLinkedCommand(route.query.cmd);
});
</script>

<style scoped>
.terminal-view {
  display: flex;
  flex-direction: column;
  gap: 16px;
}

.status-card {
  padding: 16px;
}

.status-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  flex-wrap: wrap;
  gap: 12px;
}

.title-text {
  font-size: 16px;
  font-weight: 600;
  color: #1f2329;
  display: flex;
  align-items: center;
  gap: 8px;
}

.desc-text {
  font-size: 12px;
  color: #646a73;
  margin-top: 4px;
}

.actions-group {
  display: flex;
  align-items: center;
  gap: 12px;
}

.operator-info {
  font-size: 12px;
  color: #646a73;
}

.code-badge {
  font-family: var(--font-mono, monospace);
  font-size: 12px;
  padding: 2px 6px;
  border-radius: 4px;
  background: #f5f7fa;
}

.operator-name {
  color: #005eeb;
  margin-right: 8px;
}

.credit-score {
  color: #67c23a;
}

.quick-commands {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

.quick-label {
  font-size: 12px;
  color: #646a73;
  font-weight: 500;
}

.quick-btn {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 4px 10px;
  background: #fafafa;
  border: 1px solid #e4e7ed;
  border-radius: 6px;
  font-family: var(--font-mono, monospace);
  font-size: 12px;
  color: #606266;
  cursor: pointer;
  transition: all 0.15s ease;
}

.quick-btn:hover {
  background: #ebeef5;
  border-color: #005eeb;
  color: #005eeb;
}

.cmd-pill-lvl {
  font-size: 10px;
  font-weight: 700;
  padding: 1px 5px;
  border-radius: 4px;
}

.quick-btn.readonly .cmd-pill-lvl { background: rgba(103, 194, 58, 0.2); color: #67c23a; }
.quick-btn.probe .cmd-pill-lvl { background: rgba(0, 94, 235, 0.15); color: #005eeb; }
.quick-btn.mutation .cmd-pill-lvl { background: rgba(230, 162, 60, 0.2); color: #e6a23c; }
.quick-btn.danger .cmd-pill-lvl { background: rgba(245, 108, 108, 0.2); color: #f56c6c; }

.terminal-window {
  background: var(--terminal-bg);
  border: 1px solid var(--terminal-border);
  border-radius: 4px;
  overflow: hidden;
  display: flex;
  flex-direction: column;
}

.terminal-header-bar {
  background: var(--terminal-header-bg);
  border-bottom: 1px solid var(--terminal-border);
  padding: 8px 14px;
  display: flex;
  align-items: center;
  justify-content: space-between;
}

.terminal-dots {
  display: flex;
  align-items: center;
  gap: 6px;
}

.dot {
  width: 10px;
  height: 10px;
  border-radius: 50%;
}

.dot.red { background: #f56c6c; }
.dot.yellow { background: #e6a23c; }
.dot.green { background: #67c23a; }

.terminal-title {
  font-size: 12px;
  font-family: var(--font-mono, monospace);
  color: #9a9a9a;
  font-weight: 500;
}

.terminal-info {
  font-size: 11px;
  color: #8c8c8c;
}

.terminal-body {
  padding: 16px;
  height: 480px;
  overflow-y: auto;
  font-family: var(--font-mono, monospace);
  font-size: 13px;
  line-height: 1.6;
  color: var(--terminal-text);
  cursor: text;
}

.terminal-line {
  white-space: pre-wrap;
  word-break: break-all;
  margin-bottom: 4px;
}

.terminal-line.banner {
  color: #9a9a9a;
  margin-bottom: 2px;
}

.terminal-prompt-line {
  display: flex;
  align-items: center;
  margin-top: 12px;
}

.terminal-prompt {
  color: #95de64;
  font-weight: 600;
  margin-right: 8px;
  user-select: none;
  white-space: nowrap;
}

.terminal-input {
  flex: 1;
  background: transparent;
  border: none;
  outline: none;
  color: #e2e8f0;
  font-family: var(--font-mono, monospace);
  font-size: 13px;
}
</style>
