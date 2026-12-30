/// <reference types="svelte" />
/// <reference types="vite/client" />

// Vite handles CSS side-effect imports; TypeScript needs to be told they exist.
declare module '*.css';
