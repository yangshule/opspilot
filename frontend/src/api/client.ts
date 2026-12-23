import axios from 'axios';
import { ElMessage } from 'element-plus';

const apiClient = axios.create({
  baseURL: '/api',
  timeout: 15000,
  headers: {
    'Content-Type': 'application/json'
  }
});

const TOKEN_KEY = 'opspilot_jwt_token';
const REFRESH_KEY = 'opspilot_jwt_refresh';
const DEFAULT_DEMO_USER = 'admin';
const DEFAULT_DEMO_PASSWORD = 'Admin@2026!';

// 使用原生 axios 处理登录 / 刷新，避免触发本文件的响应拦截器造成递归
const rawClient = axios.create({
  baseURL: '/api',
  timeout: 15000,
  headers: { 'Content-Type': 'application/json' }
});

let sessionPromise: Promise<any> | null = null;

/**
 * 获取/续期会话：优先使用 Refresh Token 续期，失败则静默登录演示管理员。
 * 多请求并发 401 时共享同一个登录 Promise，避免重复登录。
 */
async function obtainSession(): Promise<any> {
  if (sessionPromise) return sessionPromise;

  sessionPromise = (async () => {
    const refreshToken = localStorage.getItem(REFRESH_KEY);
    if (refreshToken) {
      try {
        const res = await rawClient.post('/auth/refresh', { refresh_token: refreshToken });
        if (res.data?.data?.access_token) return res.data.data;
      } catch (e) {
        // Refresh Token 失效，继续走默认登录
      }
    }
    try {
      const res = await rawClient.post('/auth/login', {
        username: DEFAULT_DEMO_USER,
        password: DEFAULT_DEMO_PASSWORD
      });
      return res.data?.data || null;
    } catch (e) {
      return null;
    }
  })().finally(() => {
    sessionPromise = null;
  });

  return sessionPromise;
}

function persistSession(data: any) {
  if (!data?.access_token) return;
  localStorage.setItem(TOKEN_KEY, data.access_token);
  if (data.refresh_token) localStorage.setItem(REFRESH_KEY, data.refresh_token);
}

/**
 * 首次进入（无本地 token）时静默建立演示会话，避免首屏出现“登录已过期”。
 */
export async function bootstrapSession(): Promise<void> {
  if (localStorage.getItem(TOKEN_KEY)) return;
  const data = await obtainSession();
  persistSession(data);
}

apiClient.interceptors.request.use((config) => {
  const token = localStorage.getItem(TOKEN_KEY);
  if (token && config.headers) {
    config.headers.Authorization = `Bearer ${token}`;
  }
  return config;
});

apiClient.interceptors.response.use(
  (response) => response.data,
  async (error) => {
    const config: any = error.config || {};
    const status = error.response?.status;
    const url: string = config.url || '';
    const isAuthProbe = url.includes('/auth/me');

    // 401：尝试静默续期 / 重新登录，成功后自动重放原请求（仅重试一次）
    if (status === 401 && !config._authRetried) {
      config._authRetried = true;
      const hadToken = !!localStorage.getItem(TOKEN_KEY);

      const data = await obtainSession();
      if (data?.access_token) {
        persistSession(data);
        config.headers = config.headers || {};
        config.headers.Authorization = `Bearer ${data.access_token}`;
        return apiClient(config);
      }

      // 无法建立会话，清理失效凭据
      localStorage.removeItem(TOKEN_KEY);
      localStorage.removeItem(REFRESH_KEY);

      // 身份探测接口静默失败；只有确实持有过过期 token 时才提示
      if (!isAuthProbe && hadToken) {
        ElMessage.error(error.response?.data?.error || '登录已过期，请重新登录或切换身份');
      }
      return Promise.reject(error);
    }

    const msg = error.response?.data?.error || error.message || '网络通信异常';
    if (!isAuthProbe) {
      ElMessage.error(msg);
    }
    return Promise.reject(error);
  }
);

export default apiClient;
