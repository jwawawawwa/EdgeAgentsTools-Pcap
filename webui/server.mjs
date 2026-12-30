// Zero-dependency local HTTP bridge for the EdgeTools PCAP CTFer Web Workbench.
// Strictly binds to 127.0.0.1, runs single-pass Rust analysis (`--web-bundle`),
// and keeps temporary uploads/artifacts under the OS temp directory.

import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');

const CTF_EXE = path.join(ROOT_DIR, 'edgetools-pcap-ctf-rs', 'target', 'release', 'edgetools-pcap-ctf-rs.exe');
const AI_EXE = path.join(ROOT_DIR, 'edgetools-pcap-rs', 'target', 'release', 'edgetools-pcap-rs.exe');
const SAMPLES_DIR = path.join(ROOT_DIR, 'edgetools-pcap-ctf-rs', 'samples');
const INDEX_HTML_PATH = path.join(__dirname, 'index.html');

const SESSION_DIR = path.join(os.tmpdir(), 'edgetools-pcap-webui', `dev_${process.pid}`);
fs.mkdirSync(SESSION_DIR, { recursive: true });

const MAX_UPLOAD_BYTES = 64 * 1024 * 1024;
const FLAT_NAME_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$/;
const STREAM_ID_RE = /^(tcp|udp):\d+$/;

/** @type {Map<string, { id: string, filePath: string, fileName: string, displayName: string, outDir: string, upDir?: string }>} */
const handles = new Map();

function cleanup() {
  try {
    fs.rmSync(SESSION_DIR, { recursive: true, force: true });
  } catch {
    // best-effort cleanup
  }
}
process.on('exit', cleanup);
process.on('SIGINT', () => { cleanup(); process.exit(0); });
process.on('SIGTERM', () => { cleanup(); process.exit(0); });

function isSafeFlat(name) {
  return typeof name === 'string' && FLAT_NAME_RE.test(name) && !name.includes('..');
}

function runProcess(exe, args, { stdinText = null, envExtra = {}, timeoutMs = 45000 } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(exe, args, {
      env: { ...process.env, ...envExtra },
      stdio: ['pipe', 'pipe', 'pipe'],
      windowsHide: true,
    });
    let stdout = '';
    let stderr = '';
    let settled = false;
    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        child.kill();
        reject(new Error(`timeout after ${timeoutMs}ms`));
      }
    }, timeoutMs);

    child.stdout.on('data', (d) => { stdout += d.toString('utf8'); });
    child.stderr.on('data', (d) => { stderr += d.toString('utf8'); });
    child.on('error', (err) => {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        reject(err);
      }
    });
    child.on('close', (code) => {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        resolve({ code: code ?? -1, stdout, stderr });
      }
    });

    if (stdinText !== null) {
      child.stdin.write(stdinText);
    }
    child.stdin.end();
  });
}

function sendJson(res, status, obj) {
  const body = Buffer.from(JSON.stringify(obj), 'utf8');
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': body.length,
    'Cache-Control': 'no-store',
  });
  res.end(body);
}

function readBodyBuffer(req, maxBytes) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        reject(new Error(`payload exceeds ${maxBytes} bytes`));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

function listSamples() {
  if (!fs.existsSync(SAMPLES_DIR)) return [];
  return fs.readdirSync(SAMPLES_DIR)
    .filter((f) => /\.(pcap|pcapng|cap)$/i.test(f) && isSafeFlat(f))
    .sort()
    .map((name) => {
      const st = fs.statSync(path.join(SAMPLES_DIR, name));
      return { name, sizeBytes: st.size };
    });
}

function registerHandle(filePath, fileName, upDir, displayName) {
  const id = crypto.randomBytes(10).toString('hex');
  const outDir = path.join(SESSION_DIR, `out_${id}`);
  fs.mkdirSync(outDir, { recursive: true });
  const entry = { id, filePath, fileName, displayName: displayName || fileName, outDir, upDir };
  handles.set(id, entry);
  return entry;
}

function getHandleByIdOrSample(handleId, sampleName) {
  if (handleId && handles.has(handleId)) {
    return handles.get(handleId);
  }
  if (sampleName && isSafeFlat(sampleName)) {
    const sp = path.join(SAMPLES_DIR, sampleName);
    if (fs.existsSync(sp) && fs.statSync(sp).isFile()) {
      return registerHandle(sp, sampleName);
    }
  }
  return null;
}

async function analyzeCapture(entry, { key = '', flagPrefix = '', invertY = false } = {}) {
  const t0 = performance.now();
  const extraFlags = ['--json', '--no-color', '--web-bundle'];
  if (key && key.trim()) extraFlags.push('--key', key.trim());
  if (flagPrefix && flagPrefix.trim()) extraFlags.push('--flag', flagPrefix.trim());
  if (invertY) extraFlags.push('--invert-y');

  fs.rmSync(entry.outDir, { recursive: true, force: true });
  fs.mkdirSync(entry.outDir, { recursive: true });

  // Single-pass Rust analysis (`--web-bundle`) + optional AI triage envelope comparison
  const ctfPromise = runProcess(CTF_EXE, ['all', entry.filePath, '-o', entry.outDir, ...extraFlags]);
  const aiPromise = fs.existsSync(AI_EXE)
    ? runProcess(AI_EXE, [], {
        stdinText: JSON.stringify({ action: 'triage', input_file: entry.fileName }),
        envExtra: { EDGETOOLS_INPUT_DIR: path.dirname(entry.filePath) },
      })
    : Promise.resolve({ code: -1, stdout: '', stderr: 'ai binary missing' });

  const [ctfRes, aiRes] = await Promise.all([ctfPromise, aiPromise]);
  const elapsedMs = Math.round(performance.now() - t0);

  const bundlePath = path.join(entry.outDir, 'web_bundle.json');
  if (ctfRes.code !== 0 || !fs.existsSync(bundlePath)) {
    return {
      ok: false,
      error: ctfRes.stderr.trim() || ctfRes.stdout.trim() || `analyzer exited ${ctfRes.code}`,
    };
  }

  let bundle;
  try {
    bundle = JSON.parse(fs.readFileSync(bundlePath, 'utf8'));
  } catch (err) {
    return { ok: false, error: `failed parsing web_bundle.json: ${err.message}` };
  }

  const exportedFiles = fs.readdirSync(entry.outDir)
    .filter((f) => isSafeFlat(f) && f !== 'web_bundle.json')
    .sort()
    .map((name) => {
      const st = fs.statSync(path.join(entry.outDir, name));
      return { name, sizeBytes: st.size };
    });

  const mouseSvgFiles = exportedFiles
    .filter((f) => /^mouse_\d+\.svg$/i.test(f.name))
    .map((f) => f.name);

  let aiParsed = null;
  try { aiParsed = JSON.parse(aiRes.stdout.trim()); } catch { aiParsed = null; }
  const aiBytes = Buffer.byteLength(aiRes.stdout.trim(), 'utf8');

  return {
    ok: true,
    elapsedMs,
    fileName: entry.displayName || entry.fileName,
    displayName: entry.displayName || entry.fileName,
    diskName: entry.fileName,
    triage: bundle.triage,
    hunt: bundle.hunt,
    decode: bundle.decode,
    carve: bundle.carve,
    forensics: bundle.forensics || null,
    packets: bundle.packets || [],
    packetsTotal: bundle.packetsTotal || (bundle.triage?.file?.packetCount ?? 0),
    streams: bundle.streams || bundle.triage?.topStreams || [],
    exportedFiles,
    mouseSvgFiles,
    aiTriage: {
      exitCode: aiRes.code,
      byteLength: aiBytes,
      raw: aiRes.stdout.trim(),
      parsed: aiParsed,
    },
  };
}

function guessContentType(name) {
  const ext = path.extname(name).toLowerCase();
  const map = {
    '.svg': 'image/svg+xml; charset=utf-8',
    '.png': 'image/png',
    '.jpg': 'image/jpeg',
    '.jpeg': 'image/jpeg',
    '.gif': 'image/gif',
    '.json': 'application/json; charset=utf-8',
    '.txt': 'text/plain; charset=utf-8',
    '.csv': 'text/csv; charset=utf-8',
    '.pdf': 'application/pdf',
    '.zip': 'application/zip',
    '.gz': 'application/gzip',
    '.class': 'application/java-vm',
    '.ser': 'application/x-java-serialized-object',
  };
  return map[ext] || 'application/octet-stream';
}

const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url || '/', 'http://127.0.0.1');
    const p = url.pathname;

    if (req.method === 'GET' && p === '/') {
      const html = fs.readFileSync(INDEX_HTML_PATH);
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
      res.end(html);
      return;
    }

    if (req.method === 'GET' && p === '/api/health') {
      const addr = server.address();
      sendJson(res, 200, {
        ok: true,
        version: '1.0.0',
        port: typeof addr === 'object' && addr ? addr.port : 0,
        mode: 'node-dev',
      });
      return;
    }

    if (req.method === 'GET' && p === '/api/samples') {
      sendJson(res, 200, {
        ctfReady: fs.existsSync(CTF_EXE),
        aiReady: fs.existsSync(AI_EXE),
        samples: listSamples(),
      });
      return;
    }

    if (req.method === 'POST' && p === '/api/analyze') {
      const buf = await readBodyBuffer(req, 64 * 1024);
      const body = JSON.parse(buf.toString('utf8') || '{}');
      const entry = getHandleByIdOrSample(body.handleId, body.sample);
      if (!entry) {
        sendJson(res, 404, { ok: false, error: 'capture handle or sample not found' });
        return;
      }
      const result = await analyzeCapture(entry, {
        key: body.key || '',
        flagPrefix: body.flagPrefix || '',
        invertY: Boolean(body.invertY),
      });
      sendJson(res, result.ok ? 200 : 400, { handleId: entry.id, ...result });
      return;
    }

    if (req.method === 'POST' && p === '/api/upload') {
      const rawName = decodeURIComponent(url.searchParams.get('name') || 'upload.pcap');
      const displayName = path.basename(rawName).slice(0, 128) || 'upload.pcap';
      const ext = (path.extname(displayName).match(/^\.[a-zA-Z0-9]{1,8}$/) || ['.pcap'])[0].toLowerCase();
      const asciiBase = path.basename(displayName, path.extname(displayName)).replace(/[^a-zA-Z0-9._-]/g, '_').replace(/\.\.+/g, '_').replace(/^[_.-]+/, '').slice(0, 64);
      const cleanName = (asciiBase ? `${asciiBase}${ext}` : `cap_${crypto.randomBytes(4).toString('hex')}${ext}`);
      const data = await readBodyBuffer(req, MAX_UPLOAD_BYTES);
      if (data.length === 0) {
        sendJson(res, 400, { ok: false, error: 'empty upload' });
        return;
      }
      const id = crypto.randomBytes(10).toString('hex');
      const upDir = path.join(SESSION_DIR, `up_${id}`);
      const outDir = path.join(SESSION_DIR, `out_${id}`);
      fs.mkdirSync(upDir, { recursive: true });
      fs.mkdirSync(outDir, { recursive: true });
      const filePath = path.join(upDir, cleanName);
      fs.writeFileSync(filePath, data);
      const entry = { id, filePath, fileName: cleanName, displayName, outDir, upDir };
      handles.set(id, entry);

      const result = await analyzeCapture(entry, {
        key: url.searchParams.get('key') || '',
        flagPrefix: url.searchParams.get('flagPrefix') || '',
        invertY: url.searchParams.get('invertY') === '1',
      });
      sendJson(res, result.ok ? 200 : 400, { handleId: id, ...result });
      return;
    }

    if (req.method === 'POST' && p === '/api/stream') {
      const buf = await readBodyBuffer(req, 16 * 1024);
      const body = JSON.parse(buf.toString('utf8') || '{}');
      const entry = handles.get(body.handleId);
      if (!entry) {
        sendJson(res, 404, { ok: false, error: 'handle not found' });
        return;
      }
      const streamId = String(body.streamId || 'tcp:0');
      if (!STREAM_ID_RE.test(streamId)) {
        sendJson(res, 400, { ok: false, error: 'invalid stream_id' });
        return;
      }
      const view = ['utf8', 'http', 'hex', 'raw_b64'].includes(body.view) ? body.view : 'utf8';
      const direction = ['both', 'c2s', 's2c'].includes(body.direction) ? body.direction : 'both';
      const length = Math.min(4096, Math.max(16, Number(body.length) || 4096));
      const offset = Math.max(0, Number(body.offset) || 0);
      const targetExe = fs.existsSync(AI_EXE) ? AI_EXE : CTF_EXE;
      const sres = await runProcess(
        targetExe,
        [],
        {
          stdinText: JSON.stringify({
            action: 'stream',
            input_file: entry.fileName,
            stream_id: streamId,
            view,
            direction,
            offset,
            length,
          }),
          envExtra: { EDGETOOLS_INPUT_DIR: path.dirname(entry.filePath) },
        }
      );
      try {
        sendJson(res, sres.code === 0 ? 200 : 400, JSON.parse(sres.stdout.trim()));
      } catch {
        sendJson(res, 500, { ok: false, error: sres.stderr || sres.stdout });
      }
      return;
    }

    if (req.method === 'DELETE' && p === '/api/handle') {
      const handleId = url.searchParams.get('handleId') || '';
      const entry = handles.get(handleId);
      if (entry) {
        handles.delete(handleId);
        try { fs.rmSync(entry.outDir, { recursive: true, force: true }); } catch {}
        if (entry.upDir) {
          try { fs.rmSync(entry.upDir, { recursive: true, force: true }); } catch {}
        }
      }
      sendJson(res, 200, { ok: true });
      return;
    }

    if (req.method === 'GET' && p === '/api/artifact') {
      const handleId = url.searchParams.get('handleId') || '';
      const name = url.searchParams.get('name') || '';
      const inline = url.searchParams.get('inline') === '1';
      const entry = handles.get(handleId);
      if (!entry || !isSafeFlat(name)) {
        sendJson(res, 400, { ok: false, error: 'invalid handleId or filename' });
        return;
      }
      const fp = path.join(entry.outDir, name);
      if (!fs.existsSync(fp) || !fs.statSync(fp).isFile()) {
        sendJson(res, 404, { ok: false, error: 'artifact not found' });
        return;
      }
      const data = fs.readFileSync(fp);
      const headers = {
        'Content-Type': guessContentType(name),
        'Content-Length': data.length,
        'Cache-Control': 'no-store',
        'X-Content-Type-Options': 'nosniff',
      };
      if (!inline) {
        headers['Content-Disposition'] = `attachment; filename="${name}"`;
      }
      res.writeHead(200, headers);
      res.end(data);
      return;
    }

    sendJson(res, 404, { ok: false, error: 'not found' });
  } catch (err) {
    sendJson(res, 500, { ok: false, error: err instanceof Error ? err.message : String(err) });
  }
});

const basePort = Number(process.env.PORT) || 18765;
function tryListen(port, triesLeft) {
  server.once('error', (err) => {
    if (err.code === 'EADDRINUSE' || err.code === 'EACCES') {
      if (triesLeft > 0) {
        tryListen(port + 1, triesLeft - 1);
      } else if (port !== 0) {
        tryListen(0, 0);
      } else {
        console.error('Server failed:', err.message);
        process.exit(1);
      }
    } else {
      console.error('Server failed:', err.message);
      process.exit(1);
    }
  });
  server.listen(port, '127.0.0.1', () => {
    const addr = server.address();
    const actualPort = typeof addr === 'object' && addr ? addr.port : port;
    const url = `http://127.0.0.1:${actualPort}`;
    console.log(`EdgeTools Traffic Web Workbench listening at ${url}`);
    if (process.argv.includes('--open')) {
      spawn('cmd.exe', ['/c', 'start', '', url], { detached: true, stdio: 'ignore', windowsHide: true }).unref();
    }
  });
}

tryListen(basePort, 10);
