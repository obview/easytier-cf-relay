export async function load(url, context, nextLoad) {
  if (url.startsWith('file:') && url.endsWith('.wasm')) {
    return {
      format: 'module',
      shortCircuit: true,
      source: `import { readFileSync } from 'node:fs'; import { fileURLToPath } from 'node:url'; const bytes = readFileSync(fileURLToPath(${JSON.stringify(url)})); export default new WebAssembly.Module(bytes);`,
    };
  }
  return nextLoad(url, context);
}
