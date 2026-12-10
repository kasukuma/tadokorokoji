import dns from 'node:dns/promises';
import http from 'node:http';
import http2 from 'node:http2';
import https from 'node:https';
import tls from 'node:tls';
import zlib from 'node:zlib';
import dotenv from 'dotenv';
import express, { type Request, type Response } from 'express';
import defaultProxyConfig from './proxy.config.js';
import {
  buildUpstreamRequestHeaders,
  isKnownHost,
  isPrivateIp,
  rewriteCss,
  rewriteHtml,
  rewriteJavaScript,
  rewriteJson,
  rewriteResponseHeaders,
  validateTargetDomain,
  type ProxyConfigState,
  type RewriteContext,
} from './src/proxy/urlRewriter.ts';

dotenv.config();

const PORT = Number(process.env.PORT || 3000);
const MAX_BODY_BYTES = 16 * 1024 * 1024; // 16 MB

const initialDomainCheck = validateTargetDomain(defaultProxyConfig.targetDomain);

const activeConfig: ProxyConfigState = {
  targetDomain:
    initialDomainCheck.valid && initialDomainCheck.domain
      ? initialDomainCheck.domain
      : 'discord.com',
  companionDomains: Array.isArray(defaultProxyConfig.companionDomains)
    ? defaultProxyConfig.companionDomains
        .map((d) => validateTargetDomain(d))
        .filter((r): r is { valid: true; domain: string } => r.valid && Boolean(r.domain))
        .map((r) => r.domain)
    : [
        'discordapp.com',
        'discordapp.net',
        'discordcdn.com',
        'discord.gg',
        'discord.media',
        'discordstatus.com',
        'discordsays.com',
        'discordsez.com',
        'discord.new',
        'discord.gift',
        'discord.co',
        'discord.design',
        'discord.dev',
        'dis.gd',
        'discordmerch.com',
        'watchanimeattheoffice.com',
        'hcaptcha.com',
        'challenges.cloudflare.com',
      ],
  rewrite: {
    rewriteHtmlCssUrls: defaultProxyConfig.rewrite?.rewriteHtmlCssUrls ?? true,
    injectClientHook: defaultProxyConfig.rewrite?.injectClientHook ?? true,
    stripSecurityHeaders: defaultProxyConfig.rewrite?.stripSecurityHeaders ?? true,
    rewriteCookiesAndLocation: defaultProxyConfig.rewrite?.rewriteCookiesAndLocation ?? true,
  },
};

function getRewriteContext(proxyOrigin: string): RewriteContext {
  return {
    targetDomain: activeConfig.targetDomain,
    companionDomains: activeConfig.companionDomains,
    proxyPrefix: '',
    proxyOrigin,
    flags: activeConfig.rewrite,
  };
}

function isAllowedTargetHost(host: string): boolean {
  return isKnownHost(host, activeConfig);
}

async function assertPublicHost(hostname: string): Promise<string> {
  const validation = validateTargetDomain(hostname);
  if (!validation.valid || !validation.domain) {
    throw new Error(validation.error || '無効なドメインです。');
  }

  const records = await dns.lookup(validation.domain, { all: true });
  if (!records || records.length === 0) {
    throw new Error(`DNS lookup failed: ${validation.domain}`);
  }

  for (const record of records) {
    if (isPrivateIp(record.address)) {
      throw new Error(`Blocked private/loopback address: ${record.address}`);
    }
  }

  return validation.domain;
}

function normalizeProxyPath(rawPath: string | undefined): string {
  const cleaned = (rawPath || '/').trim();
  if (!cleaned) return '/';
  const withLeadingSlash = cleaned.startsWith('/') ? cleaned : `/${cleaned}`;
  return '/' + withLeadingSlash.replace(/^\/+/, '');
}

const CHROME_TLS_CIPHERS = [
  'TLS_AES_128_GCM_SHA256',
  'TLS_AES_256_GCM_SHA384',
  'TLS_CHACHA20_POLY1305_SHA256',
  'ECDHE-ECDSA-AES128-GCM-SHA256',
  'ECDHE-RSA-AES128-GCM-SHA256',
  'ECDHE-ECDSA-AES256-GCM-SHA384',
  'ECDHE-RSA-AES256-GCM-SHA384',
  'ECDHE-ECDSA-CHACHA20-POLY1305',
  'ECDHE-RSA-CHACHA20-POLY1305',
].join(':');

const CHROME_TLS_SIGALGS = [
  'ecdsa_secp256r1_sha256',
  'rsa_pss_rsae_sha256',
  'rsa_pkcs1_sha256',
  'ecdsa_secp384r1_sha384',
  'rsa_pss_rsae_sha384',
  'rsa_pkcs1_sha384',
  'rsa_pss_rsae_sha512',
  'rsa_pkcs1_sha512',
].join(':');

const CHROME_ECDH_CURVE = 'X25519:prime256v1:secp384r1';

const tlsSessionCache = new Map<string, Buffer>();
const http2SessionPool = new Map<string, http2.ClientHttp2Session>();
const http1FallbackHosts = new Set<string>();

const httpsAgent = new https.Agent({
  keepAlive: true,
  maxSockets: 64,
  minVersion: 'TLSv1.2',
  maxVersion: 'TLSv1.3',
  ciphers: CHROME_TLS_CIPHERS,
  ecdhCurve: CHROME_ECDH_CURVE,
  sigalgs: CHROME_TLS_SIGALGS,
  honorCipherOrder: false,
  ALPNProtocols: ['http/1.1'],
});

function rememberTlsSession(key: string, session: Buffer): void {
  if (tlsSessionCache.size >= 64 && !tlsSessionCache.has(key)) {
    const firstKey = tlsSessionCache.keys().next().value;
    if (firstKey) tlsSessionCache.delete(firstKey);
  }
  tlsSessionCache.set(key, session);
}

function getHttp2Session(host: string): http2.ClientHttp2Session {
  const existing = http2SessionPool.get(host);
  if (existing && !existing.closed && !existing.destroyed) {
    return existing;
  }

  const cachedSession = tlsSessionCache.get(`h2:${host}`);
  const client = http2.connect(`https://${host}`, {
    minVersion: 'TLSv1.2',
    maxVersion: 'TLSv1.3',
    ciphers: CHROME_TLS_CIPHERS,
    ecdhCurve: CHROME_ECDH_CURVE,
    sigalgs: CHROME_TLS_SIGALGS,
    honorCipherOrder: false,
    ALPNProtocols: ['h2', 'http/1.1'],
    ...(cachedSession ? { session: cachedSession } : {}),
  });

  client.on('connect', (_session, socket) => {
    const tlsSock = socket as tls.TLSSocket;
    if (typeof tlsSock.on === 'function') {
      tlsSock.on('session', (ticket: Buffer) => rememberTlsSession(`h2:${host}`, ticket));
    }
    if (tlsSock.alpnProtocol && tlsSock.alpnProtocol !== 'h2') {
      http1FallbackHosts.add(host);
    }
  });

  client.setTimeout(60000, () => {
    if (!client.closed && !client.destroyed) {
      client.close();
    }
  });

  const cleanup = (): void => {
    if (http2SessionPool.get(host) === client) {
      http2SessionPool.delete(host);
    }
  };
  client.on('close', cleanup);
  client.on('goaway', cleanup);
  client.on('error', cleanup);

  http2SessionPool.set(host, client);
  return client;
}

function decompressBuffer(buffer: Buffer, encodingHeader: string | string[] | undefined): Buffer {
  const encoding = (Array.isArray(encodingHeader) ? encodingHeader[0] : encodingHeader || '')
    .toLowerCase()
    .trim();
  try {
    if (encoding === 'gzip') return zlib.gunzipSync(buffer);
    if (encoding === 'deflate') return zlib.inflateSync(buffer);
    if (encoding === 'br') return zlib.brotliDecompressSync(buffer);
    if (encoding === 'zstd' && typeof zlib.zstdDecompressSync === 'function') {
      return zlib.zstdDecompressSync(buffer);
    }
  } catch {
    return buffer;
  }
  return buffer;
}

function resolveRootTarget(reqOriginalUrl: string): { targetHost: string; upstreamPath: string } | { error: string } {
  const url = reqOriginalUrl || '/';

  if (url.startsWith('/__host/')) {
    const rest = url.slice('/__host/'.length);
    const slashIdx = rest.search(/[/?]/);
    const candidateHost = (slashIdx === -1 ? rest : rest.slice(0, slashIdx)).toLowerCase();
    const tail = slashIdx === -1 ? '/' : rest.slice(slashIdx);
    const upstreamPath = tail.startsWith('?') ? '/' + tail : tail || '/';

    if (!isAllowedTargetHost(candidateHost)) {
      return { error: `Forbidden host: ${candidateHost}` };
    }
    return { targetHost: candidateHost, upstreamPath };
  }

  return {
    targetHost: activeConfig.targetDomain,
    upstreamPath: url.startsWith('?') ? '/' + url : normalizeProxyPath(url),
  };
}

function readRawRequestBody(req: Request): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    if (req.method === 'GET' || req.method === 'HEAD') {
      resolve(Buffer.alloc(0));
      return;
    }
    const chunks: Buffer[] = [];
    let size = 0;
    req.on('data', (chunk: Buffer) => {
      size += chunk.length;
      if (size > MAX_BODY_BYTES) {
        reject(new Error('Request body too large'));
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

function handleUpstreamResponse(
  statusCode: number,
  rawUpstreamHeaders: Record<string, string | string[] | undefined>,
  upstreamStream: NodeJS.ReadableStream,
  res: Response,
  proxyOrigin: string,
): void {
  const ctx = getRewriteContext(proxyOrigin);
  const contentType = String(rawUpstreamHeaders['content-type'] || 'application/octet-stream');
  const lowerCt = contentType.toLowerCase();
  const isHtml = lowerCt.includes('text/html');
  const isCss = lowerCt.includes('text/css');
  const isJs = lowerCt.includes('javascript') || lowerCt.includes('ecmascript');
  const isJson = lowerCt.includes('application/json');

  const headerRewrite = rewriteResponseHeaders(rawUpstreamHeaders, ctx);

  if (headerRewrite.headers['access-control-allow-origin']) {
    headerRewrite.headers['access-control-allow-origin'] = proxyOrigin;
    headerRewrite.headers['access-control-allow-credentials'] = 'true';
  }

  if (!isHtml && !isCss && !isJs && !isJson) {
    const passthroughHeaders = { ...headerRewrite.headers };
    if (rawUpstreamHeaders['content-encoding']) {
      passthroughHeaders['content-encoding'] = rawUpstreamHeaders['content-encoding'];
    }
    if (rawUpstreamHeaders['content-length']) {
      passthroughHeaders['content-length'] = rawUpstreamHeaders['content-length'];
    }
    for (const [k, v] of Object.entries(passthroughHeaders)) {
      res.setHeader(k, v);
    }
    res.status(statusCode);
    upstreamStream.pipe(res);
    return;
  }

  const chunks: Buffer[] = [];
  let total = 0;
  let overflowed = false;
  upstreamStream.on('data', (chunk: Buffer) => {
    total += chunk.length;
    if (total <= MAX_BODY_BYTES) {
      chunks.push(chunk);
    } else {
      overflowed = true;
    }
  });

  upstreamStream.on('end', () => {
    if (overflowed) {
      if (!res.headersSent) {
        res.status(502).type('text/plain').send('Upstream response exceeded buffer limit');
      }
      return;
    }

    for (const [k, v] of Object.entries(headerRewrite.headers)) {
      res.setHeader(k, v);
    }

    if (statusCode === 204 || statusCode === 304 || chunks.length === 0) {
      res.status(statusCode).end();
      return;
    }

    const rawBuffer = decompressBuffer(Buffer.concat(chunks), rawUpstreamHeaders['content-encoding']);
    const text = rawBuffer.toString('utf8');

    let rewritten = text;
    if (isHtml) {
      rewritten = rewriteHtml(text, ctx);
    } else if (isCss) {
      rewritten = rewriteCss(text, ctx);
    } else if (isJs) {
      rewritten = rewriteJavaScript(text, ctx);
    } else if (isJson) {
      rewritten = rewriteJson(text, ctx);
    }

    res.status(statusCode).send(Buffer.from(rewritten, 'utf8'));
  });
}

function proxyRequestHttp1(
  targetHost: string,
  finalPath: string,
  method: string,
  headers: Record<string, string | string[]>,
  finalBody: Buffer,
  res: Response,
  proxyOrigin: string,
): void {
  const h1Headers: Record<string, string | string[]> = {
    ...headers,
    host: targetHost,
  };
  if (finalBody.length > 0) {
    h1Headers['content-length'] = String(finalBody.length);
  }

  const upstreamReq = https.request(
    {
      hostname: targetHost,
      port: 443,
      path: finalPath,
      method,
      headers: h1Headers,
      agent: httpsAgent,
      timeout: 20000,
    },
    (upstreamRes) => {
      handleUpstreamResponse(
        upstreamRes.statusCode || 200,
        upstreamRes.headers as Record<string, string | string[] | undefined>,
        upstreamRes,
        res,
        proxyOrigin,
      );
    },
  );

  upstreamReq.on('timeout', () => {
    upstreamReq.destroy(new Error('Upstream connection timed out'));
  });

  upstreamReq.on('error', (err) => {
    if (!res.headersSent) {
      res.status(502).type('text/plain; charset=utf-8').send(`Proxy error: ${err.message}`);
    }
  });

  if (finalBody.length > 0) {
    upstreamReq.write(finalBody);
  }
  upstreamReq.end();
}

function proxyRequest(
  targetHost: string,
  reqPath: string,
  req: Request,
  res: Response,
  requestBody: Buffer,
): void {
  const headers = buildUpstreamRequestHeaders({
    rawHeaders: req.headers as Record<string, string | string[] | undefined>,
    method: req.method,
    targetHost,
    primaryTargetDomain: activeConfig.targetDomain,
    companionDomains: activeConfig.companionDomains,
  });

  const hostHeader = req.get('host') || `localhost:${PORT}`;
  const proxyHostname = hostHeader.split(':')[0].toLowerCase();
  const proxyOrigin = `${req.protocol}://${hostHeader}`;

  let finalPath = reqPath;
  let finalBody = requestBody;
  const isHcaptchaTarget = targetHost === 'hcaptcha.com' || targetHost.endsWith('.hcaptcha.com');

  if (isHcaptchaTarget) {
    // Rewrite host=<proxy-host> query param so hCaptcha checksiteconfig/getcaptcha validates against targetDomain
    finalPath = finalPath.replace(
      /([?&]host=)([^&]+)/gi,
      (_m, keyPart: string) => `${keyPart}${encodeURIComponent(activeConfig.targetDomain)}`,
    );

    if (finalBody.length > 0) {
      const reqCt = String(req.headers['content-type'] || '').toLowerCase();
      if (reqCt.includes('application/x-www-form-urlencoded') || reqCt.includes('application/json')) {
        let bodyStr = finalBody.toString('utf8');
        const hostsToReplace = Array.from(new Set([proxyHostname, 'localhost', '127.0.0.1']));
        for (const h of hostsToReplace) {
          const escaped = h.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
          bodyStr = bodyStr.replace(
            new RegExp(`(^|&)host=${escaped}(?=&|$)`, 'gi'),
            `$1host=${encodeURIComponent(activeConfig.targetDomain)}`,
          );
          bodyStr = bodyStr.replace(
            new RegExp(`("host"\\s*:\\s*")${escaped}(")`, 'gi'),
            `$1${activeConfig.targetDomain}$2`,
          );
        }
        finalBody = Buffer.from(bodyStr, 'utf8');
      }
    }
  }

  if (http1FallbackHosts.has(targetHost)) {
    proxyRequestHttp1(targetHost, finalPath, req.method, headers, finalBody, res, proxyOrigin);
    return;
  }

  const session = getHttp2Session(targetHost);
  const h2Headers: http2.OutgoingHttpHeaders = {
    ':method': req.method,
    ':path': finalPath,
    ':authority': targetHost,
    ':scheme': 'https',
    ...headers,
  };
  if (finalBody.length > 0) {
    h2Headers['content-length'] = String(finalBody.length);
  }

  let h2Req: http2.ClientHttp2Stream;
  try {
    h2Req = session.request(h2Headers);
  } catch {
    http1FallbackHosts.add(targetHost);
    proxyRequestHttp1(targetHost, finalPath, req.method, headers, finalBody, res, proxyOrigin);
    return;
  }

  let gotResponse = false;
  h2Req.setTimeout(20000, () => {
    h2Req.close(http2.constants.NGHTTP2_CANCEL);
    if (!res.headersSent) {
      res.status(504).type('text/plain; charset=utf-8').send('Proxy timeout');
    }
  });

  h2Req.on('response', (upstreamHeaders) => {
    gotResponse = true;
    const statusCode = Number(upstreamHeaders[':status'] || 200);
    handleUpstreamResponse(
      statusCode,
      upstreamHeaders as Record<string, string | string[] | undefined>,
      h2Req,
      res,
      proxyOrigin,
    );
  });

  h2Req.on('error', (err) => {
    if (!gotResponse && !res.headersSent) {
      const code = (err as NodeJS.ErrnoException).code;
      if (
        code === 'ERR_HTTP2_SESSION_ERROR' ||
        code === 'ERR_HTTP2_CONNECT_ERROR' ||
        h2Req.rstCode === http2.constants.NGHTTP2_HTTP_1_1_REQUIRED
      ) {
        http1FallbackHosts.add(targetHost);
        proxyRequestHttp1(targetHost, finalPath, req.method, headers, finalBody, res, proxyOrigin);
        return;
      }
      res.status(502).type('text/plain; charset=utf-8').send(`Proxy error: ${err.message}`);
    }
  });

  if (finalBody.length > 0) {
    h2Req.write(finalBody);
  }
  h2Req.end();
}

const app = express();
app.set('trust proxy', true);

app.use(async (req: Request, res: Response) => {
  const resolved = resolveRootTarget(req.originalUrl);
  if ('error' in resolved) {
    res.status(403).type('text/plain').send(resolved.error);
    return;
  }

  try {
    const verifiedHost = await assertPublicHost(resolved.targetHost);
    const body = await readRawRequestBody(req);
    proxyRequest(verifiedHost, resolved.upstreamPath, req, res, body);
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Proxy error';
    res.status(502).type('text/plain; charset=utf-8').send(`Proxy error: ${message}`);
  }
});

const server = http.createServer(app);

server.on('upgrade', async (req, socket, head) => {
  const url = req.url || '/';
  let candidateHost = 'gateway.discord.gg';
  let wsPath = url;

  if (url.startsWith('/__ws/')) {
    const rest = url.slice('/__ws/'.length);
    const slashIdx = rest.search(/[/?]/);
    candidateHost = (slashIdx === -1 ? rest : rest.slice(0, slashIdx)).toLowerCase();
    wsPath = slashIdx === -1 ? '/' : rest.slice(slashIdx);
  }

  if (!isAllowedTargetHost(candidateHost)) {
    socket.destroy();
    return;
  }

  try {
    const verifiedHost = await assertPublicHost(candidateHost);
    const cachedWsSession = tlsSessionCache.get(`ws:${verifiedHost}`);
    const upstreamSocket = tls.connect(
      {
        host: verifiedHost,
        port: 443,
        servername: verifiedHost,
        minVersion: 'TLSv1.2',
        maxVersion: 'TLSv1.3',
        ciphers: CHROME_TLS_CIPHERS,
        ecdhCurve: CHROME_ECDH_CURVE,
        sigalgs: CHROME_TLS_SIGALGS,
        honorCipherOrder: false,
        ALPNProtocols: ['http/1.1'],
        ...(cachedWsSession ? { session: cachedWsSession } : {}),
      },
      () => {
        const strippedWsHeaders = new Set([
          'host',
          'origin',
          'x-forwarded-for',
          'x-forwarded-host',
          'x-forwarded-proto',
          'x-forwarded-port',
          'x-real-ip',
          'forwarded',
          'via',
          'cdn-loop',
          'x-cloud-trace-context',
          'traceparent',
          'tracestate',
        ]);
        const headerLines = Object.entries(req.headers)
          .filter(([k]) => {
            const lower = k.toLowerCase();
            return !strippedWsHeaders.has(lower) && !lower.startsWith('cf-');
          })
          .map(([k, v]) => `${k}: ${Array.isArray(v) ? v.join(', ') : v}`)
          .join('\r\n');

        upstreamSocket.write(
          `${req.method} ${wsPath.startsWith('?') ? '/' + wsPath : wsPath || '/'} HTTP/1.1\r\n` +
            `Host: ${verifiedHost}\r\n` +
            `Origin: https://${activeConfig.targetDomain}\r\n` +
            `${headerLines}\r\n\r\n`,
        );
        if (head.length > 0) {
          upstreamSocket.write(head);
        }
        upstreamSocket.pipe(socket);
        socket.pipe(upstreamSocket);
      },
    );

    upstreamSocket.on('session', (ticket: Buffer) => rememberTlsSession(`ws:${verifiedHost}`, ticket));
    upstreamSocket.on('error', () => socket.destroy());
    socket.on('error', () => upstreamSocket.destroy());
  } catch {
    socket.destroy();
  }
});

server.listen(PORT, '0.0.0.0', () => {
  console.log(`Reverse proxy listening at http://localhost:${PORT}/ -> https://${activeConfig.targetDomain}/`);
});
