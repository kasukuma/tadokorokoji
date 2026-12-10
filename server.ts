import dns from 'node:dns/promises';
import http from 'node:http';
import https from 'node:https';
import tls from 'node:tls';
import zlib from 'node:zlib';
import dotenv from 'dotenv';
import express, { type Request, type Response } from 'express';
import defaultProxyConfig from './proxy.config.js';
import {
  isKnownHost,
  isPrivateIp,
  reconstructUpstreamOriginAndReferer,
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

function decompressBuffer(buffer: Buffer, encodingHeader: string | string[] | undefined): Buffer {
  const encoding = (Array.isArray(encodingHeader) ? encodingHeader[0] : encodingHeader || '')
    .toLowerCase()
    .trim();
  try {
    if (encoding === 'gzip') return zlib.gunzipSync(buffer);
    if (encoding === 'deflate') return zlib.inflateSync(buffer);
    if (encoding === 'br') return zlib.brotliDecompressSync(buffer);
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

function proxyRequest(
  targetHost: string,
  reqPath: string,
  req: Request,
  res: Response,
  requestBody: Buffer,
): void {
  const headers: Record<string, string | string[]> = {};
  for (const [k, v] of Object.entries(req.headers)) {
    if (!v) continue;
    const lower = k.toLowerCase();
    if (
      lower === 'host' ||
      lower === 'connection' ||
      lower === 'content-length' ||
      lower === 'accept-encoding' ||
      lower === 'origin' ||
      lower === 'referer' ||
      lower === 'x-forwarded-for' ||
      lower === 'x-forwarded-host' ||
      lower === 'x-forwarded-proto'
    ) {
      continue;
    }
    headers[k] = v;
  }

  const mapped = reconstructUpstreamOriginAndReferer(
    typeof req.headers.referer === 'string' ? req.headers.referer : undefined,
    targetHost,
    activeConfig.targetDomain,
    activeConfig.companionDomains,
  );

  headers['host'] = targetHost;
  headers['origin'] = mapped.origin;
  headers['referer'] = mapped.referer;
  headers['accept-encoding'] = 'gzip, deflate, br';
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

  if (finalBody.length > 0) {
    headers['content-length'] = String(finalBody.length);
  }

  const upstreamReq = https.request(
    {
      hostname: targetHost,
      port: 443,
      path: finalPath,
      method: req.method,
      headers,
      timeout: 20000,
    },
    (upstreamRes) => {
      const ctx = getRewriteContext(proxyOrigin);
      const contentType = String(upstreamRes.headers['content-type'] || 'application/octet-stream');
      const lowerCt = contentType.toLowerCase();
      const isHtml = lowerCt.includes('text/html');
      const isCss = lowerCt.includes('text/css');
      const isJs =
        lowerCt.includes('javascript') ||
        lowerCt.includes('ecmascript');
      const isJson = lowerCt.includes('application/json');

      const headerRewrite = rewriteResponseHeaders(
        upstreamRes.headers as Record<string, string | string[] | undefined>,
        ctx,
      );

      if (headerRewrite.headers['access-control-allow-origin']) {
        headerRewrite.headers['access-control-allow-origin'] = proxyOrigin;
        headerRewrite.headers['access-control-allow-credentials'] = 'true';
      }

      if (!isHtml && !isCss && !isJs && !isJson) {
        const passthroughHeaders = { ...headerRewrite.headers };
        if (upstreamRes.headers['content-encoding']) {
          passthroughHeaders['content-encoding'] = upstreamRes.headers['content-encoding'];
        }
        if (upstreamRes.headers['content-length']) {
          passthroughHeaders['content-length'] = upstreamRes.headers['content-length'];
        }
        for (const [k, v] of Object.entries(passthroughHeaders)) {
          res.setHeader(k, v);
        }
        res.status(upstreamRes.statusCode || 200);
        upstreamRes.pipe(res);
        return;
      }

      const chunks: Buffer[] = [];
      let total = 0;
      let overflowed = false;
      upstreamRes.on('data', (chunk: Buffer) => {
        total += chunk.length;
        if (total <= MAX_BODY_BYTES) {
          chunks.push(chunk);
        } else {
          overflowed = true;
        }
      });

      upstreamRes.on('end', () => {
        if (overflowed) {
          res.status(502).type('text/plain').send('Upstream response exceeded buffer limit');
          return;
        }

        const rawBuffer = decompressBuffer(Buffer.concat(chunks), upstreamRes.headers['content-encoding']);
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

        for (const [k, v] of Object.entries(headerRewrite.headers)) {
          res.setHeader(k, v);
        }
        res.status(upstreamRes.statusCode || 200).send(Buffer.from(rewritten, 'utf8'));
      });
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
    const upstreamSocket = tls.connect(
      {
        host: verifiedHost,
        port: 443,
        servername: verifiedHost,
      },
      () => {
        const headerLines = Object.entries(req.headers)
          .filter(([k]) => !['host', 'origin'].includes(k.toLowerCase()))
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

    upstreamSocket.on('error', () => socket.destroy());
    socket.on('error', () => upstreamSocket.destroy());
  } catch {
    socket.destroy();
  }
});

server.listen(PORT, '0.0.0.0', () => {
  console.log(`Reverse proxy listening at http://localhost:${PORT}/ -> https://${activeConfig.targetDomain}/`);
});
