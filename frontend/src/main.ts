import { mount } from 'svelte';
import './styles/app.css';
import App from './App.svelte';
import { setUnauthenticatedHandler } from './lib/api';
import { store } from './lib/store.svelte';

// A 401 from any request means the session is gone; the store clears local
// state so the shell falls back to the login screen instead of showing a
// half-authenticated UI.
setUnauthenticatedHandler(() => store.sessionLost());

const target = document.getElementById('app');
if (!target) throw new Error('mount point #app is missing from index.html');

const app = mount(App, { target });

export default app;
