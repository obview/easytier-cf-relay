import { register } from 'node:module';
register(new URL('./wasm_loader_hook.mjs', import.meta.url));
