<template>
  <div class="hosts-view" style="padding: 16px;">
    <div class="el-card" style="padding: 16px; margin-bottom: 16px;">
      <div style="display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 12px;">
        <div>
          <h2 style="margin: 0; font-size: 16px; font-weight: 600;">Linux 虚拟机真实主机接入中心 (SSH / Ops-Daemon)</h2>
          <div style="font-size: 12px; color: #646a73; margin-top: 4px;">
            激活 Linux 主机后，大盘、微服务真实 Systemd/Docker 拓扑、日志拉取与 AI Copilot 自动联动切换。
          </div>
        </div>
        <div style="display: flex; gap: 8px;">
          <button class="el-button el-button--primary el-button--small" @click="openModal()">+ 接入新 Linux 主机</button>
          <button class="el-button el-button--default el-button--small" @click="loadAll(true)">刷新状态与遥测</button>
          <button class="el-button el-button--warning el-button--small" @click="switchActive(null)">切回沙箱模式</button>
        </div>
      </div>
    </div>

    <div style="display: grid; grid-template-columns: repeat(auto-fill, minmax(300px, 1fr)); gap: 14px; margin-bottom: 16px;">
      <div v-for="h in hosts" :key="h.host_id" class="el-card" :style="{ padding: '14px', borderColor: h.host_id === activeHostId ? '#005eeb' : '#ebeef5' }">
        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px;">
          <strong>{{ h.name }}</strong>
          <div>
            <span v-if="h.host_id === activeHostId" class="el-tag el-tag--primary el-tag--small" style="margin-right: 4px;">已激活</span>
            <span class="el-tag el-tag--small" :class="h.status === 'ONLINE' ? 'el-tag--success' : 'el-tag--info'">{{ h.status }}</span>
          </div>
        </div>
        <div style="font-size: 12px; color: #646a73; line-height: 1.7; margin-bottom: 10px;">
          <div>地址: {{ h.username }}@{{ h.ip }}:{{ h.port }} ({{ h.connection_mode }})</div>
          <div>系统: {{ h.os_info || '待探测' }} | 主机名: {{ h.hostname || '-' }}</div>
          <div v-if="h.last_error" style="color: #f56c6c;">错误: {{ h.last_error }}</div>
        </div>
        <div style="display: flex; gap: 6px;">
          <button class="el-button el-button--primary el-button--small" @click="switchActive(h.host_id)">{{ h.host_id === activeHostId ? '刷新遥测' : '设为活跃' }}</button>
          <button class="el-button el-button--default el-button--small" @click="openModal(h)">编辑</button>
          <button class="el-button el-button--danger el-button--small" @click="removeHost(h.host_id)">移除</button>
        </div>
      </div>
    </div>

    <div v-if="telemetry" class="el-card" style="padding: 16px;">
      <div style="font-size: 14px; font-weight: 600; margin-bottom: 10px;">
        实时资源画像: {{ telemetry.hostname }} ({{ telemetry.os_info }})
      </div>
      <div style="display: flex; gap: 16px; flex-wrap: wrap; font-size: 13px; margin-bottom: 12px;">
        <span>CPU: <b>{{ telemetry.cpu_pct }}%</b></span>
        <span>内存: <b>{{ telemetry.mem_pct }}%</b></span>
        <span>磁盘: <b>{{ telemetry.disk_pct }}%</b></span>
        <span>Load(1m): <b>{{ telemetry.load_1m }}</b></span>
        <span>TCP连接: <b>{{ telemetry.tcp_established }}</b></span>
      </div>
    </div>

    <div v-if="modalOpen" class="modal-overlay" style="display: flex;">
      <div class="modal-card" style="max-width: 520px;">
        <div class="modal-header">
          <h3 style="margin: 0; font-size: 15px;">接入 Linux 虚拟机</h3>
          <button class="btn-close" @click="modalOpen = false">&times;</button>
        </div>
        <div class="modal-body">
          <div class="form-row">
            <div class="form-group"><label>主机名</label><input v-model="form.name" class="chat-input" /></div>
            <div class="form-group"><label>模式</label><select v-model="form.connection_mode" class="chat-input"><option value="ssh">ssh</option><option value="ops_daemon">ops_daemon</option></select></div>
          </div>
          <div class="form-row">
            <div class="form-group"><label>IP</label><input v-model="form.ip" class="chat-input" placeholder="192.168.x.x" /></div>
            <div class="form-group"><label>端口</label><input v-model.number="form.port" type="number" class="chat-input" /></div>
          </div>
          <div class="form-row">
            <div class="form-group"><label>用户名</label><input v-model="form.username" class="chat-input" /></div>
            <div class="form-group"><label>密码</label><input v-model="form.password" type="password" class="chat-input" /></div>
          </div>
          <div v-if="modalMsg" style="font-size: 12px; color: #005eeb;">{{ modalMsg }}</div>
        </div>
        <div class="modal-footer">
          <button class="el-button el-button--default" @click="modalOpen = false">取消</button>
          <button class="el-button el-button--info" @click="testModal">测试连接</button>
          <button class="el-button el-button--primary" @click="saveModal">保存并激活</button>
        </div>
      </div>
    </div>
  </div>
</template>

<script setup lang="ts">
import { ref, onMounted } from 'vue';
import { ElMessage } from 'element-plus';
import {
  getLinuxHosts, saveLinuxHost, testLinuxHost, activateLinuxHost,
  deleteLinuxHost, getLinuxHostTelemetry, type LinuxHostItem,
} from '@/api/ops';

const hosts = ref<LinuxHostItem[]>([]);
const activeHostId = ref<string | null>(null);
const telemetry = ref<any>(null);
const modalOpen = ref(false);
const modalMsg = ref('');
const form = ref<any>({ name: 'Ubuntu-VM-01', ip: '', port: 22, username: 'root', password: '', connection_mode: 'ssh' });

const loadAll = async (force = false) => {
  const res = await getLinuxHosts();
  hosts.value = res.hosts || [];
  activeHostId.value = res.active_host_id || null;
  if (activeHostId.value) {
    const tRes = await getLinuxHostTelemetry(activeHostId.value, force);
    telemetry.value = tRes.telemetry || null;
  } else {
    telemetry.value = null;
  }
};

const openModal = (h?: LinuxHostItem) => {
  form.value = h
    ? { host_id: h.host_id, name: h.name, ip: h.ip, port: h.port, username: h.username, password: '', connection_mode: h.connection_mode }
    : { name: 'Ubuntu-VM-01', ip: '', port: 22, username: 'root', password: '', connection_mode: 'ssh' };
  modalMsg.value = '';
  modalOpen.value = true;
};

const testModal = async () => {
  modalMsg.value = '正在测试连接...';
  const res = await testLinuxHost(form.value);
  modalMsg.value = res.success ? `连接成功 (${res.result?.os_info || 'Linux'})` : `连接失败: ${res.result?.error || res.error || '未知错误'}`;
};

const saveModal = async () => {
  const res = await saveLinuxHost({ ...form.value, test_and_activate: true });
  if (res.success) {
    modalOpen.value = false;
    ElMessage.success('Linux 主机已保存');
    await loadAll(true);
  }
};

const switchActive = async (id: string | null) => {
  await activateLinuxHost(id);
  ElMessage.success(id ? '已切换至 Linux 真实主机' : '已切回沙箱模式');
  await loadAll(true);
};

const removeHost = async (id: string) => {
  await deleteLinuxHost(id);
  ElMessage.info('已移除主机');
  await loadAll(false);
};

onMounted(() => loadAll(false));
</script>
