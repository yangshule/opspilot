import apiClient from './client';

export interface SystemStatus {
  service: string;
  version: string;
  timestamp: string;
  go_daemon: { connected: boolean; endpoint: string; last_heartbeat?: string };
  llm: { configured: boolean; provider: string; model: string };
  stats: {
    today_healed: number;
    success_rate: number;
    avg_recovery_seconds: number;
    security_blocks_count: number;
    pending_approvals: number;
  };
}

export interface MetricHistoryItem {
  time: string;
  qps: number;
  latency: number;
  error_rate: number;
  mem: number;
  cpu: number;
}

export interface ServiceMetrics {
  name: string;
  status: 'healthy' | 'warning' | 'critical';
  tier: string;
  replicas: string;
  qps: number;
  latency_p99: number;
  error_rate: number;
}

export interface AlertItem {
  id: string;
  service_name: string;
  alert_name: string;
  severity: 'P0' | 'P1' | 'P2' | 'P3';
  status: 'PENDING' | 'HEALED' | 'FILTERED_FALSE_ALARM' | 'REQUIRES_APPROVAL';
  timestamp: string;
  raw_logs?: string;
  remediation_cmd?: string;
  rollback_cmd?: string;
}

export interface ApprovalTicket {
  ticket_id: string;
  incident_id: string;
  service_name: string;
  alert_name: string;
  proposed_command: string;
  rollback_command: string;
  risk_level: string;
  status: string;
  alert_trigger_time?: string;
  created_at?: string;
  root_cause_summary?: string;
  execution?: { exit_code: number; stdout: string; duration_ms: number; sandbox_env: string };
  rollback_execution?: { exit_code: number; stdout: string; duration_ms: number };
  blast_radius?: {
    score: number;
    level: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
    affected_components: string[];
    requires_two_person: boolean;
    safe_maintenance_window: boolean;
    rationale: string;
  };
  signatures?: Array<{
    operator: string;
    role: string;
    stage: number;
    timestamp: string;
    comment?: string;
  }>;
  break_glass_info?: {
    operator: string;
    reason: string;
    timestamp: string;
  };
  source_type?: string;
  source_ref?: string;
  external_id?: string;
  environment?: string;
  callback_url?: string | null;
  notification_deliveries?: Array<{
    event_type: string;
    target: string;
    timestamp: string;
    ok?: boolean;
    status_code?: number;
    error?: string;
  }>;
}

export interface ChaosScenario {
  name: string;
  service: string;
  port: number;
  description: string;
  sop_id: string;
  remediation_cmd: string;
  probe: {
    status: 'HEALTHY' | 'CRITICAL';
    http_code: number;
    latency_ms: number;
    history: number[];
    last_probe_time: string;
    message: string;
  };
}

export interface RunbookItem {
  id: string;
  title: string;
  target_component: string;
  symptoms: string;
  standard_remediation: {
    command: string;
    rollback_command: string;
    description: string;
    is_dry_run?: boolean;
    requires_approval?: boolean;
  };
  status: string;
}

export const getSystemStatus = (): Promise<SystemStatus> => apiClient.get('/status');
export const getMetrics = (): Promise<{ services: ServiceMetrics[]; history: MetricHistoryItem[] }> => apiClient.get('/metrics');
export const getAlerts = (): Promise<{ alerts: AlertItem[] }> => apiClient.get('/alerts');
export const triggerAlert = (payload: any): Promise<any> => apiClient.post('/alerts/trigger', payload);
export const getApprovals = (): Promise<{ tickets: ApprovalTicket[] }> => apiClient.get('/approvals');
export const submitApprovalDecision = (payload: { ticket_id: string; action: string; reason?: string; modified_command?: string }): Promise<any> => apiClient.post('/approvals/decision', payload);
export const validateCommandAST = (command: string): Promise<any> => apiClient.post('/security/ast_validate', { command });
export const getChaosScenarios = (): Promise<{ scenarios: Record<string, ChaosScenario> }> => apiClient.get('/chaos/scenarios');
export const probeChaos = (scenarioId?: string): Promise<any> => apiClient.get(`/chaos/probe${scenarioId ? `?scenario_id=${encodeURIComponent(scenarioId)}` : ''}`);
export const injectChaos = (scenarioId: string): Promise<any> => apiClient.post('/chaos/inject', { scenario_id: scenarioId });
export const healChaos = (scenarioId: string): Promise<any> => apiClient.post('/chaos/heal', { scenario_id: scenarioId });
export const getRunbooks = (): Promise<{ runbooks: RunbookItem[] }> => apiClient.get('/runbooks');
export const createRunbook = (payload: {
  id?: string;
  title: string;
  target_component: string;
  keywords?: string[] | string;
  symptoms?: string;
  diagnostic_steps?: string[] | string;
  command: string;
  rollback_command: string;
  description?: string;
  requires_approval?: boolean;
}): Promise<any> => apiClient.post('/runbooks', payload);
export const importRunbooks = (payload: { content: string; format?: string; filename?: string }): Promise<any> => apiClient.post('/runbooks/import', payload);
export const deleteRunbook = (id: string): Promise<any> => apiClient.delete(`/runbooks/${encodeURIComponent(id)}`);
export const getCopilotHistory = (): Promise<any> => apiClient.get('/copilot/history');
export const sendCopilotMessage = (payload: string | { message: string; attachments?: Array<{ filename: string; content: string; size?: number }> }): Promise<any> => {
  if (typeof payload === 'string') {
    return apiClient.post('/copilot/chat', { message: payload });
  }
  return apiClient.post('/copilot/chat', payload);
};
export const uploadCopilotFile = (payload: { filename: string; content: string }): Promise<any> => apiClient.post('/copilot/upload', payload);
export const executeCopilotAction = (
  command: string,
  service: string,
  options?: { submit_for_approval?: boolean; rollback_command?: string; description?: string; environment?: string }
): Promise<any> => apiClient.post('/copilot/execute_action', { command, service, ...(options || {}) });
export const submitChangeRequest = (payload: {
  service_name: string;
  environment?: string;
  risk_level?: string;
  title?: string;
  change_id?: string;
  proposed_command: string;
  rollback_command: string;
  target_host?: string;
  callback_url?: string;
  rationale?: string;
  requester?: string;
}): Promise<any> => apiClient.post('/webhooks/change_request', payload);
export const resetCopilot = (): Promise<any> => apiClient.post('/copilot/reset');

// Module 16: 用户鉴权与 RBAC
export const loginAuth = (payload: { username: string; password: string }): Promise<any> => apiClient.post('/auth/login', payload);
export const refreshAuth = (refreshToken: string): Promise<any> => apiClient.post('/auth/refresh', { refresh_token: refreshToken });
export const logoutAuth = (): Promise<any> => apiClient.post('/auth/logout', {});
export const getCurrentUser = (): Promise<any> => apiClient.get('/auth/me');
export const listUsers = (): Promise<any> => apiClient.get('/auth/users');

// Module 17: Web 交互式受控终端
export const executeTerminalCommand = (payload: { command: string; session_id?: string; active_username?: string; target_host?: string }): Promise<any> => apiClient.post('/terminal/execute', payload);
export const getTerminalHistory = (sessionId: string = 'default'): Promise<any> => apiClient.get(`/terminal/history?session_id=${encodeURIComponent(sessionId)}`);
export const getSecurityViolations = (): Promise<any> => apiClient.get('/security/violations');

// Module 18: 安全合规画像与审计 (Phase B)
export const getSecurityAnalytics = (): Promise<any> => apiClient.get('/security/analytics');
export const getSecurityReport = (format: string = 'text'): Promise<any> => apiClient.get(`/security/report?format=${format}`);
export const updateSecurityCredit = (payload: { username: string; credit_score: number }): Promise<any> => apiClient.post('/security/credit/update', payload);

// Module 19: 多级审批 (双人会签 & 破窗机制) (Phase B)
export const submitTwoPersonSign = (payload: { ticket_id: string; operator: string; role: string; stage: number; comment?: string }): Promise<any> => apiClient.post('/approvals/two_person_sign', payload);
export const triggerBreakGlass = (payload: { ticket_id: string; operator?: string; role?: string; break_glass_key: string; emergency_reason?: string; justification?: string }): Promise<any> => apiClient.post('/approvals/break_glass', payload);
export const assessBlastRadius = (payload: { command: string; service: string }): Promise<any> => apiClient.post('/approvals/blast_radius', payload);

// Module 20: 统一日志检索与 Drain 模板分析 (Phase C)
export interface LogEntryItem {
  id: string;
  timestamp: string;
  service: string;
  level: string;
  message: string;
  source: string;
  template_id?: string;
  parameters?: string[];
  metadata?: Record<string, any>;
}

export interface LogTemplateItem {
  template_id: string;
  pattern: string;
  sample_message: string;
  count: number;
  services: string[];
  anomaly_score: number;
  is_anomaly: boolean;
}

export const queryLogs = (params: { service?: string; level?: string; keyword?: string; template_id?: string; limit?: number; start_time?: string; end_time?: string }): Promise<any> => {
  const query = new URLSearchParams();
  if (params.service) query.set('service', params.service);
  if (params.level) query.set('level', params.level);
  if (params.keyword) query.set('keyword', params.keyword);
  if (params.template_id) query.set('template_id', params.template_id);
  if (params.start_time) query.set('start_time', params.start_time);
  if (params.end_time) query.set('end_time', params.end_time);
  if (params.limit) query.set('limit', String(params.limit));
  return apiClient.get(`/logs/query?${query.toString()}`);
};
export const getLogTemplates = (): Promise<any> => apiClient.get('/logs/templates');
export const ingestLog = (payload: { service: string; level: string; message: string; source?: string }): Promise<any> => apiClient.post('/logs/ingest', payload);

// Module 21: 微服务精细化状态与拓扑治理 (Phase C)
export interface MicroserviceDetail {
  name: string;
  tier: string;
  status: string;
  desired_replicas: number;
  ready_replicas: number;
  replicas_str: string;
  restart_count: number;
  uptime_seconds: number;
  cpu_usage_pct: number;
  memory_usage_mb: number;
  memory_limit_mb: number;
  memory_pct: number;
  node_name: string;
  last_event: string;
  is_live?: boolean;
  runtime_mode?: string;
  endpoint?: string;
  latency_ms?: number;
}

export interface TopologyEdgeItem {
  source: string;
  target: string;
  call_type: string;
  criticality: string;
  qps: number;
  error_rate: number;
}

export const getServicesTopology = (): Promise<any> => apiClient.get('/services/topology');
export const getServicesStatus = (): Promise<any> => apiClient.get('/services/status');
export const executeServiceAction = (payload: { action: 'restart' | 'scale' | 'isolate'; service: string; mode?: string; replicas?: number; enable?: boolean }): Promise<any> => apiClient.post('/services/action', payload);
export const manageRuntimeCluster = (action: 'start' | 'stop' | 'sync'): Promise<any> => apiClient.post('/services/runtime/cluster', { action });

// Linux 真实主机接入与遥测
export interface LinuxHostItem {
  host_id: string;
  name: string;
  ip: string;
  port: number;
  username: string;
  has_password?: boolean;
  key_path?: string;
  connection_mode: string;
  daemon_port?: number;
  status: string;
  hostname?: string;
  os_info?: string;
  kernel?: string;
  last_error?: string;
}

export const getLinuxHosts = (): Promise<{ success: boolean; hosts: LinuxHostItem[]; active_host_id: string | null }> => apiClient.get('/hosts');
export const saveLinuxHost = (payload: Record<string, any>): Promise<any> => apiClient.post('/hosts', payload);
export const testLinuxHost = (payload: Record<string, any>): Promise<any> => apiClient.post('/hosts/test', payload);
export const activateLinuxHost = (hostId: string | null): Promise<any> => apiClient.post('/hosts/activate', { host_id: hostId });
export const deleteLinuxHost = (hostId: string): Promise<any> => apiClient.delete(`/hosts/${encodeURIComponent(hostId)}`);
export const getLinuxHostTelemetry = (hostId?: string, force: boolean = false): Promise<any> => apiClient.get(`/hosts/telemetry?host_id=${encodeURIComponent(hostId || '')}&force=${force ? 1 : 0}`);
export const pullLinuxHostLogs = (payload: { host_id?: string; source?: string; lines?: number; unit?: string; keyword?: string }): Promise<any> => apiClient.post('/hosts/logs/pull', payload);

// Linux 虚拟机参数化混沌实验室
export const getLinuxChaosState = (): Promise<any> => apiClient.get('/chaos/linux/state');
export const injectLinuxChaos = (payload: { host_id?: string; fault_type: string; params: Record<string, any>; trigger_alert?: boolean }): Promise<any> => apiClient.post('/chaos/linux/inject', payload);
export const stopLinuxChaos = (payload: { exp_id?: string; all?: boolean }): Promise<any> => apiClient.post('/chaos/linux/stop', payload);
export const saveLinuxChaosTemplate = (payload: { id?: string; name: string; fault_type: string; params: Record<string, any> }): Promise<any> => apiClient.post('/chaos/linux/templates', payload);
export const deleteLinuxChaosTemplate = (id: string): Promise<any> => apiClient.delete(`/chaos/linux/templates/${encodeURIComponent(id)}`);
