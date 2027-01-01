// Scans run here so that a hostile input cannot hang the server: the pool kills slow workers.
import './quiet.mjs';
import { parentPort } from 'node:worker_threads';
import * as scan from './scan.mjs';

parentPort.on('message', async ({ id, op, args }) => {
  try { parentPort.postMessage({ id, ok: await scan[op](...args) }); }
  catch (e) { parentPort.postMessage({ id, error: String(e?.message || e) }); }
});
