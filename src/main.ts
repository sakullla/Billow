import { createApp } from 'vue'
import App from './App.vue'
import { installDensity } from './lib/ui/density'
import './styles/tokens.css'
import './styles/palettes.css'
import './styles/base.css'
import './styles/views.css'

// Before mount, so the first frame already has its final sizes.
installDensity()
createApp(App).mount('#app')
