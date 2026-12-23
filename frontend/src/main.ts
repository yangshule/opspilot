import { createApp } from 'vue';
import { createPinia } from 'pinia';
import ElementPlus from 'element-plus';
import 'element-plus/dist/index.css';

import App from './App.vue';
import router from './router';
import './styles/theme.scss';
import { bootstrapSession } from './api/client';

const app = createApp(App);

app.use(createPinia());
app.use(router);
app.use(ElementPlus);

// 首屏先静默建立/恢复演示会话，避免页面刚打开就弹出“登录已过期”
bootstrapSession().finally(() => {
  app.mount('#app');
});
