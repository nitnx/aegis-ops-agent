import './ui/styles.css'
import { mountAegisApp } from './ui/app'

const root = document.querySelector<HTMLElement>('#app')
if (root) {
  mountAegisApp(root)
}
