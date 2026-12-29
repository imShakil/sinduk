import DefaultTheme from 'vitepress/theme';
import SindukPortal from './SindukPortal.vue';
import './custom.css';

export default {
  extends: DefaultTheme,
  enhanceApp({ app }) {
    app.component('SindukPortal', SindukPortal);
  },
};
