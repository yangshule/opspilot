<template>
  <div class="runbooks-container">
    <div class="section-header" style="display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 10px;">
      <div class="section-title">
        企业级 SRE 应急预案与 SOP 知识库 (RAG 2.0 Hybrid Search)
      </div>
      <div class="action-btn-group" style="display: flex; gap: 8px;">
        <button class="el-button el-button--primary" @click="openCreateModal" style="display: inline-flex; align-items: center;">
          <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" style="margin-right: 4px;">
            <line x1="12" y1="5" x2="12" y2="19"></line><line x1="5" y1="12" x2="19" y2="12"></line>
          </svg>
          新建 SOP 预案
        </button>
        <button class="el-button el-button--default" @click="openImportModal" style="display: inline-flex; align-items: center;">
          <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" style="margin-right: 4px;">
            <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"></path>
            <polyline points="17 8 12 3 7 8"></polyline><line x1="12" y1="3" x2="12" y2="15"></line>
          </svg>
          导入预案 (.json/.md)
        </button>
      </div>
    </div>
    <p class="section-desc">
      基于混合向量与精确错误码加权的知识检索库，支持运维口语同义词泛化，包含成对自愈原语与安全爆炸半径控制：
    </p>

    <!-- 搜索筛选框 -->
    <div class="filter-bar el-card">
      <input 
        type="text" 
        class="chat-input" 
        v-model="searchQuery" 
        placeholder="输入故障特征、错误码或组件关键词进行预案混合检索，如：'504 Gateway Time-out'..." 
      />
    </div>

    <!-- 预案表格 -->
    <div class="table-container el-table el-table--striped">
      <table class="runbook-table">
        <thead>
          <tr>
            <th style="width: 100px;">预案编号</th>
            <th style="width: 180px;">预案名称 / 目标组件</th>
            <th style="width: 250px;">特征现象 (Symptoms)</th>
            <th>标准自愈指令与配对回滚</th>
            <th style="width: 80px;">状态</th>
            <th style="width: 120px;">跨模块联动</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="rb in filteredRunbooks" :key="rb.id">
            <td>
              <span class="el-tag el-tag--primary el-tag--small" style="font-family: var(--font-mono); font-weight: 700;">
                {{ rb.id }}
              </span>
            </td>
            <td>
              <div style="font-weight: 600; margin-bottom: 4px; word-break: break-word; color: #1f2329;">
                {{ rb.title }}
              </div>
              <div style="font-size: 11px; color: #646a73;">
                适用组件: <span class="code-badge">{{ rb.target_component }}</span>
              </div>
            </td>
            <td style="font-size: 12px; color: #606266; line-height: 1.5; word-break: break-word;">
              {{ rb.symptoms }}
            </td>
            <td style="word-break: break-word;">
              <div style="margin-bottom: 6px;">
                <span style="font-size: 11px; color: #646a73; font-weight: 600; margin-right: 4px;">[自愈指令]:</span>
                <code class="code-badge" style="color: #67c23a; white-space: pre-wrap; display: inline-block;">
                  {{ rb.standard_remediation?.command || '无' }}
                </code>
                <span v-if="rb.standard_remediation?.is_dry_run" class="el-tag el-tag--info el-tag--small" style="margin-left: 6px;">
                  DryRun
                </span>
                <span v-if="rb.standard_remediation?.requires_approval" class="el-tag el-tag--warning el-tag--small" style="margin-left: 6px;">
                  需审批
                </span>
              </div>
              <div v-if="rb.standard_remediation?.rollback_command && rb.standard_remediation?.rollback_command !== '无'">
                <span style="font-size: 11px; color: #646a73; font-weight: 600; margin-right: 4px;">[配对回滚]:</span>
                <code class="code-badge" style="color: #005eeb; white-space: pre-wrap; display: inline-block;">
                  {{ rb.standard_remediation.rollback_command }}
                </code>
              </div>
              <div v-if="rb.standard_remediation?.description" style="font-size: 11px; color: #646a73; margin-top: 4px;">
                {{ rb.standard_remediation.description }}
              </div>
            </td>
            <td>
              <span class="el-tag el-tag--success el-tag--small">{{ rb.status || 'Active' }}</span>
            </td>
            <td>
              <div style="display: flex; flex-direction: column; gap: 5px;">
                <button class="btn-action btn-action-primary" @click="linkToCopilot(rb)">
                  Copilot 诊断
                </button>
                <button class="btn-action btn-action-default" @click="linkToTerminal(rb)">
                  终端 Dry-Run
                </button>
                <button class="btn-action btn-action-danger" @click="handleDelete(rb)">
                  删除预案
                </button>
              </div>
            </td>
          </tr>
        </tbody>
      </table>
    </div>

    <!-- 新建预案弹窗 -->
    <div v-if="showCreateModal" class="modal-overlay" @click.self="showCreateModal = false">
      <div class="modal-card el-card">
        <div class="modal-header">
          <div class="modal-title">新建企业级 SOP 预案 (强校验成对回滚)</div>
          <button class="close-btn" @click="showCreateModal = false">&times;</button>
        </div>
        <div class="modal-body">
          <div class="form-row">
            <div class="form-group flex-1">
              <label class="form-label">预案编号 (可选，默认自增)</label>
              <input type="text" class="form-input" v-model="createForm.id" placeholder="如: RB-015 或 SOP-201" />
            </div>
            <div class="form-group flex-2">
              <label class="form-label">预案标题 *</label>
              <input type="text" class="form-input" v-model="createForm.title" placeholder="如: 微服务连接池枯竭自愈处置规程" />
            </div>
          </div>
          <div class="form-row">
            <div class="form-group flex-1">
              <label class="form-label">适用组件 / 服务 *</label>
              <input type="text" class="form-input" v-model="createForm.target_component" placeholder="如: payment-gateway" />
            </div>
            <div class="form-group flex-2">
              <label class="form-label">搜索关键词 (逗号分隔)</label>
              <input type="text" class="form-input" v-model="createForm.keywords" placeholder="如: 504, timeout, 熔断, scale" />
            </div>
          </div>
          <div class="form-group">
            <label class="form-label">故障现象与特征 (Symptoms)</label>
            <textarea class="form-textarea" rows="2" v-model="createForm.symptoms" placeholder="描述触发此预案的具体错误码、日志关键字或时序指标特征..."></textarea>
          </div>
          <div class="form-group">
            <label class="form-label">排查与诊断步骤 (每行一条)</label>
            <textarea class="form-textarea" rows="2" v-model="createForm.diagnostic_steps" placeholder="1. 检查 Pod CPU 与内存使用率&#10;2. 查看 upstream 服务健康探针"></textarea>
          </div>
          <div class="form-group">
            <label class="form-label" style="color: #67c23a;">正向标准自愈指令 (Command) *</label>
            <input type="text" class="form-input code-font" v-model="createForm.command" placeholder="如: kubectl scale deployment payment-gateway --replicas=4" />
          </div>
          <div class="form-group">
            <label class="form-label" style="color: #005eeb;">逆向原子回滚原语 (Rollback Command) * (红线约束: 无回滚不自愈)</label>
            <input type="text" class="form-input code-font" v-model="createForm.rollback_command" placeholder="如: kubectl scale deployment payment-gateway --replicas=2" />
          </div>
          <div class="form-row align-center">
            <label class="checkbox-label">
              <input type="checkbox" v-model="createForm.requires_approval" />
              <span>执行需进入人机协同审批流 (高危受控放行)</span>
            </label>
          </div>
        </div>
        <div class="modal-footer">
          <button class="el-button el-button--default" @click="showCreateModal = false">取消</button>
          <button class="el-button el-button--primary" :disabled="submitting" @click="submitCreateRunbook">
            {{ submitting ? '保存中...' : '确认沉淀入库' }}
          </button>
        </div>
      </div>
    </div>

    <!-- 导入预案弹窗 -->
    <div v-if="showImportModal" class="modal-overlay" @click.self="showImportModal = false">
      <div class="modal-card el-card">
        <div class="modal-header">
          <div class="modal-title">导入本地 SOP 预案规程 (.json / .md)</div>
          <button class="close-btn" @click="showImportModal = false">&times;</button>
        </div>
        <div class="modal-body">
          <div class="form-group">
            <label class="form-label">从本地文件载入 (.json 或 .md 格式)</label>
            <div class="file-picker-bar">
              <input type="file" ref="fileInputRef" accept=".json,.md,.markdown" @change="handleFileSelected" style="display: none;" />
              <button class="el-button el-button--default" @click="triggerFileInput">
                选择本地 .json / .md 文件
              </button>
              <span v-if="selectedFileName" class="selected-file-tip">已选文件: {{ selectedFileName }}</span>
            </div>
          </div>
          <div class="form-group">
            <label class="form-label">文档格式与内容预览 / 直接粘贴</label>
            <div style="display: flex; gap: 12px; margin-bottom: 8px;">
              <label class="radio-label">
                <input type="radio" value="auto" v-model="importFormat" /> 自动识别
              </label>
              <label class="radio-label">
                <input type="radio" value="json" v-model="importFormat" /> JSON 数组
              </label>
              <label class="radio-label">
                <input type="radio" value="markdown" v-model="importFormat" /> Markdown 规程
              </label>
            </div>
            <textarea class="form-textarea code-font" rows="8" v-model="importContent" placeholder="在此处粘贴 SOP 预案 JSON 数组或 Markdown 文档内容..."></textarea>
          </div>
          <div v-if="importMessage" :class="['import-tip', importSuccess ? 'success-tip' : 'error-tip']">
            {{ importMessage }}
          </div>
        </div>
        <div class="modal-footer">
          <button class="el-button el-button--default" @click="showImportModal = false">取消</button>
          <button class="el-button el-button--primary" :disabled="importing || !importContent.trim()" @click="submitImportRunbooks">
            {{ importing ? '解析导入中...' : '确认导入知识库' }}
          </button>
        </div>
      </div>
    </div>
  </div>
</template>

<script setup lang="ts">
import { ref, computed, watch, onMounted } from 'vue';
import { useRouter, useRoute } from 'vue-router';
import { getRunbooks, createRunbook, importRunbooks, deleteRunbook, type RunbookItem } from '@/api/ops';

const router = useRouter();
const route = useRoute();
const runbooks = ref<RunbookItem[]>([]);
const searchQuery = ref('');

const showCreateModal = ref(false);
const submitting = ref(false);
const createForm = ref({
  id: '',
  title: '',
  target_component: '',
  keywords: '',
  symptoms: '',
  diagnostic_steps: '',
  command: '',
  rollback_command: '',
  requires_approval: false,
});

const showImportModal = ref(false);
const importing = ref(false);
const importFormat = ref('auto');
const importContent = ref('');
const selectedFileName = ref('');
const importMessage = ref('');
const importSuccess = ref(false);
const fileInputRef = ref<HTMLInputElement | null>(null);

const filteredRunbooks = computed(() => {
  const q = searchQuery.value.toLowerCase().trim();
  if (!q) return runbooks.value;
  return runbooks.value.filter(
    rb => 
      rb.id.toLowerCase().includes(q) ||
      rb.title.toLowerCase().includes(q) ||
      rb.target_component.toLowerCase().includes(q) ||
      rb.symptoms.toLowerCase().includes(q)
  );
});

const loadRunbooks = async () => {
  try {
    const res = await getRunbooks();
    if (res?.runbooks) runbooks.value = res.runbooks;
  } catch (e) {}
};

const syncQueryFromRoute = () => {
  const q = route.query.q || route.query.sop || route.query.component;
  if (typeof q === 'string' && q.trim()) {
    searchQuery.value = q.trim();
  }
};

watch(() => [route.query.q, route.query.sop, route.query.component], () => {
  syncQueryFromRoute();
});

onMounted(() => {
  syncQueryFromRoute();
  loadRunbooks();
});

const openCreateModal = () => {
  createForm.value = {
    id: '',
    title: '',
    target_component: '',
    keywords: '',
    symptoms: '',
    diagnostic_steps: '',
    command: '',
    rollback_command: '',
    requires_approval: false,
  };
  showCreateModal.value = true;
};

const submitCreateRunbook = async () => {
  if (!createForm.value.title.trim()) {
    alert('请填写预案标题');
    return;
  }
  if (!createForm.value.command.trim()) {
    alert('请填写正向自愈指令');
    return;
  }
  if (!createForm.value.rollback_command.trim()) {
    alert('安全红线拦截: 必须提供配对逆向回滚原语，方可沉淀入库！');
    return;
  }
  submitting.value = true;
  try {
    const res = await createRunbook({
      ...createForm.value,
      target_component: createForm.value.target_component.trim() || 'Common',
    });
    if (res?.success) {
      showCreateModal.value = false;
      await loadRunbooks();
      alert(res.message || 'SOP 预案创建成功并已持久化入库！');
    } else {
      alert(res?.error || '创建预案失败');
    }
  } catch (err: any) {
    alert('请求失败: ' + (err?.response?.data?.error || err.message));
  } finally {
    submitting.value = false;
  }
};

const openImportModal = () => {
  importContent.value = '';
  selectedFileName.value = '';
  importMessage.value = '';
  importFormat.value = 'auto';
  showImportModal.value = true;
};

const triggerFileInput = () => {
  fileInputRef.value?.click();
};

const handleFileSelected = (e: Event) => {
  const target = e.target as HTMLInputElement;
  const file = target.files?.[0];
  if (!file) return;
  selectedFileName.value = file.name;
  if (file.name.endsWith('.json')) {
    importFormat.value = 'json';
  } else if (file.name.endsWith('.md') || file.name.endsWith('.markdown')) {
    importFormat.value = 'markdown';
  }
  const reader = new FileReader();
  reader.onload = (evt) => {
    importContent.value = String(evt.target?.result || '');
  };
  reader.readAsText(file, 'utf-8');
};

const submitImportRunbooks = async () => {
  if (!importContent.value.trim()) return;
  importing.value = true;
  importMessage.value = '';
  try {
    const res = await importRunbooks({
      content: importContent.value,
      format: importFormat.value,
      filename: selectedFileName.value,
    });
    if (res?.success) {
      importSuccess.value = true;
      importMessage.value = res.message || `成功导入 ${res.count} 条预案！`;
      await loadRunbooks();
      setTimeout(() => {
        showImportModal.value = false;
      }, 1200);
    } else {
      importSuccess.value = false;
      importMessage.value = res?.error || '导入失败，请检查文档格式';
    }
  } catch (err: any) {
    importSuccess.value = false;
    importMessage.value = '导入失败: ' + (err?.response?.data?.error || err.message);
  } finally {
    importing.value = false;
  }
};

const handleDelete = async (rb: RunbookItem) => {
  if (!confirm(`确认要从持久化预案库中删除预案 [${rb.id}] (${rb.title}) 吗？`)) return;
  try {
    const res = await deleteRunbook(rb.id);
    if (res?.success) {
      await loadRunbooks();
    } else {
      alert(res?.error || '删除失败');
    }
  } catch (err: any) {
    alert('删除失败: ' + (err?.response?.data?.error || err.message));
  }
};

const linkToCopilot = (rb: RunbookItem) => {
  router.push({ path: '/copilot', query: { sop: rb.id, component: rb.target_component } });
};

const linkToTerminal = (rb: RunbookItem) => {
  const cmd = rb.standard_remediation?.command || '';
  router.push({ path: '/terminal', query: { cmd } });
};
</script>

<style scoped lang="scss">
.runbooks-container {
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
  margin-bottom: 16px;
  line-height: 1.5;
}

.filter-bar {
  padding: 12px 16px;
  margin-bottom: 20px;
}

.chat-input {
  width: 100%;
  background: #ffffff;
  border: 1px solid var(--panel-border);
  color: #1f2329;
  padding: 8px 14px;
  border-radius: 4px;
  font-size: 12.5px;
  outline: none;
}

.runbook-table {
  table-layout: fixed;
  width: 100%;

  th, td {
    vertical-align: top;
    word-break: break-word;
  }
}

.btn-action {
  padding: 3px 8px;
  font-size: 11px;
  border-radius: 4px;
  border: 1px solid transparent;
  cursor: pointer;
  text-align: center;
  transition: all 0.2s;
  white-space: nowrap;

  &-primary {
    background: rgba(0, 94, 235, 0.15);
    color: #005eeb;
    border-color: rgba(0, 94, 235, 0.3);
    &:hover { background: #005eeb; color: #fff; }
  }

  &-default {
    background: rgba(0, 94, 235, 0.12);
    color: #005eeb;
    border-color: rgba(0, 94, 235, 0.25);
    &:hover { background: #005eeb; color: #fff; }
  }

  &-danger {
    background: rgba(245, 108, 108, 0.12);
    color: #f56c6c;
    border-color: rgba(245, 108, 108, 0.25);
    &:hover { background: #f56c6c; color: #fff; }
  }
}

.modal-overlay {
  position: fixed;
  top: 0;
  left: 0;
  width: 100vw;
  height: 100vh;
  background: rgba(0, 0, 0, 0.45);
  z-index: 999;
  display: flex;
  align-items: center;
  justify-content: center;
}

.modal-card {
  width: 640px;
  max-width: 90vw;
  max-height: 85vh;
  overflow-y: auto;
  background: #ffffff;
  border: 1px solid var(--panel-border);
  border-radius: 8px;
  padding: 20px;
  display: flex;
  flex-direction: column;
}

.modal-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  margin-bottom: 16px;
  padding-bottom: 10px;
  border-bottom: 1px solid #ebeef5;
}

.modal-title {
  font-size: 15px;
  font-weight: 600;
  color: #1f2329;
}

.close-btn {
  background: none;
  border: none;
  color: #646a73;
  font-size: 20px;
  cursor: pointer;
  &:hover { color: #1f2329; }
}

.modal-body {
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.form-row {
  display: flex;
  gap: 12px;
}

.flex-1 { flex: 1; }
.flex-2 { flex: 2; }

.form-group {
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.form-label {
  font-size: 11.5px;
  color: #606266;
  font-weight: 500;
}

.form-input, .form-textarea {
  background: #fafafa;
  border: 1px solid #dcdfe6;
  border-radius: 4px;
  padding: 7px 10px;
  font-size: 12px;
  color: #1f2329;
  outline: none;
  &:focus { border-color: #005eeb; }
}

.code-font {
  font-family: var(--font-mono, monospace);
  font-size: 11.5px;
}

.checkbox-label, .radio-label {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: 12px;
  color: #606266;
  cursor: pointer;
}

.file-picker-bar {
  display: flex;
  align-items: center;
  gap: 12px;
  padding: 8px 12px;
  background: #fafafa;
  border: 1px dashed var(--panel-border);
  border-radius: 4px;
}

.selected-file-tip {
  font-size: 11.5px;
  color: #005eeb;
  font-family: var(--font-mono);
}

.import-tip {
  padding: 8px 12px;
  border-radius: 4px;
  font-size: 12px;
  &.success-tip { background: rgba(103, 194, 58, 0.15); color: #67c23a; }
  &.error-tip { background: rgba(245, 108, 108, 0.15); color: #f56c6c; }
}

.modal-footer {
  margin-top: 16px;
  padding-top: 12px;
  border-top: 1px solid #ebeef5;
  display: flex;
  justify-content: flex-end;
  gap: 8px;
}
</style>
