// Loads the extension's own detection files into Node, so the server and the extension share one set of rules.
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { JSDOM } from 'jsdom';

const ROOT = process.env.ROE_ENGINE_DIR || path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const require = createRequire(import.meta.url);
const pdfDir = path.dirname(require.resolve('pdfjs-dist/package.json'));

const { window } = new JSDOM('');
globalThis.self = globalThis;
globalThis.DOMParser = window.DOMParser;
globalThis.NodeFilter = window.NodeFilter;
// pdfscan.js asks Chrome for the PDF.js files; point it at the Node-compatible build instead.
const PDF_FILES = {
  'vendor/pdf.min.mjs': pathToFileURL(path.join(pdfDir, 'legacy/build/pdf.mjs')).href,
  'vendor/pdf.worker.min.mjs': pathToFileURL(path.join(pdfDir, 'legacy/build/pdf.worker.mjs')).href,
  'vendor/wasm/': path.join(pdfDir, 'wasm') + path.sep
};
globalThis.chrome = { runtime: { getURL: (p) => PDF_FILES[p] || '' } };

for (const f of ['detector.js', 'surfaces.js', 'exposure.js', 'zip.js', 'filescan.js', 'office.js', 'pdfscan.js', 'imagescan.js']) {
  (0, eval)(readFileSync(path.join(ROOT, f), 'utf8') + '\n//# sourceURL=roe/' + f);
}
export const Roe = globalThis.Roe;
