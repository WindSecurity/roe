import { Worker } from 'node:worker_threads';

const TIMEOUT = Number(process.env.ROE_SCAN_TIMEOUT_MS || 20000);
const MAX_QUEUE = 20;
let worker, chain = Promise.resolve(), waiting = 0, seq = 0;

function once(op, args) {
  worker ||= new Worker(new URL('./worker.mjs', import.meta.url), { resourceLimits: { maxOldGenerationSizeMb: 512 } });
  const w = worker, id = ++seq;
  w.ref();
  return new Promise((resolve, reject) => {
    const done = (fn, v, kill) => {
      clearTimeout(t); w.removeAllListeners('message'); w.removeAllListeners('error'); w.removeAllListeners('exit');
      if (kill) { worker = undefined; w.terminate(); } else w.unref();
      fn(v);
    };
    const t = setTimeout(() => done(reject, new Error('Scan took too long and was stopped. Treat this content as unchecked.'), true), TIMEOUT);
    w.on('message', (m) => m.id === id && done(m.error ? reject : resolve, m.error ? new Error(m.error) : m.ok));
    w.on('error', (e) => done(reject, e, true));
    w.on('exit', () => done(reject, new Error('The scanner stopped unexpectedly. Treat this content as unchecked.'), true));
    w.postMessage({ id, op, args });
  });
}

export function run(op, ...args) {
  if (waiting >= MAX_QUEUE) return Promise.reject(new Error('The server is busy. Try again shortly.'));
  waiting++;
  const p = chain.then(() => once(op, args)).finally(() => waiting--);
  chain = p.catch(() => {});
  return p;
}
