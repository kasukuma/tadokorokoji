import test from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import {
  buildClientHookScript,
  buildUpstreamRequestHeaders,
  computeSecFetchSite,
  isKnownHost,
  isPrivateIp,
  reconstructUpstreamOriginAndReferer,
  rewriteCss,
  rewriteHtml,
  rewriteJavaScript,
  rewriteJson,
  rewriteResponseHeaders,
  toProxyUrl,
  validateTargetDomain,
  type RewriteContext,
} from './urlRewriter';

const baseCtx: RewriteContext = {
  targetDomain: 'discord.com',
  companionDomains: ['discordapp.com', 'discordapp.net', 'discord.gg', 'hcaptcha.com'],
  proxyPrefix: '',
  proxyOrigin: 'http://localhost:3000',
  flags: {
    rewriteHtmlCssUrls: true,
    injectClientHook: true,
    stripSecurityHeaders: true,
    rewriteCookiesAndLocation: true,
  },
};

test('validateTargetDomain accepts valid public domains and strips schemes/paths', () => {
  assert.deepEqual(validateTargetDomain('discord.com'), { valid: true, domain: 'discord.com' });
  assert.deepEqual(validateTargetDomain('https://discord.com/login'), {
    valid: true,
    domain: 'discord.com',
  });
  assert.deepEqual(validateTargetDomain('  PTB.DISCORD.COM  '), {
    valid: true,
    domain: 'ptb.discord.com',
  });
});

test('validateTargetDomain rejects localhost, private IPs, and invalid schemes', () => {
  assert.equal(validateTargetDomain('localhost').valid, false);
  assert.equal(validateTargetDomain('http://127.0.0.1:8080').valid, false);
  assert.equal(validateTargetDomain('http://169.254.169.254/latest').valid, false);
  assert.equal(validateTargetDomain('ftp://discord.com').valid, false);
  assert.equal(validateTargetDomain('myhost.local').valid, false);
  assert.equal(validateTargetDomain('').valid, false);
});

test('isPrivateIp detects loopback, private, and metadata ranges', () => {
  assert.equal(isPrivateIp('127.0.0.1'), true);
  assert.equal(isPrivateIp('10.24.1.5'), true);
  assert.equal(isPrivateIp('172.16.0.1'), true);
  assert.equal(isPrivateIp('192.168.1.10'), true);
  assert.equal(isPrivateIp('169.254.169.254'), true);
  assert.equal(isPrivateIp('::1'), true);
  assert.equal(isPrivateIp('fe80::1'), true);
  assert.equal(isPrivateIp('162.159.135.232'), false);
});

test('isKnownHost matches primary, Discord subdomains, and hCaptcha subdomains', () => {
  assert.equal(isKnownHost('discord.com', baseCtx), true);
  assert.equal(isKnownHost('ptb.discord.com', baseCtx), true);
  assert.equal(isKnownHost('cdn.discordapp.com', baseCtx), true);
  assert.equal(isKnownHost('remote-auth-gateway.discord.gg', baseCtx), true);
  assert.equal(isKnownHost('newassets.hcaptcha.com', baseCtx), true);
  assert.equal(isKnownHost('api2.hcaptcha.com', baseCtx), true);
  assert.equal(isKnownHost('evil.example.org', baseCtx), false);
});

test('toProxyUrl rewrites Discord and hCaptcha URLs cleanly on root', () => {
  assert.equal(toProxyUrl('/assets/app.js', baseCtx), '/assets/app.js');
  assert.equal(toProxyUrl('https://discord.com/login?redirect=/app', baseCtx), '/login?redirect=/app');
  assert.equal(
    toProxyUrl('https://cdn.discordapp.com/assets/logo.png', baseCtx),
    '/__host/cdn.discordapp.com/assets/logo.png',
  );
  assert.equal(
    toProxyUrl('https://js.hcaptcha.com/1/api.js', baseCtx),
    '/__host/js.hcaptcha.com/1/api.js',
  );
  assert.equal(
    toProxyUrl('//newassets.hcaptcha.com', baseCtx),
    '/__host/newassets.hcaptcha.com',
  );
});

test('rewriteJavaScript rewrites Discord and hCaptcha endpoints while preserving syntax', () => {
  const input =
    `var a="https://newassets.hcaptcha.com",b="https://api2.hcaptcha.com",c="//discord.com/api",w="wss://gateway.discord.gg";`;
  const out = rewriteJavaScript(input, baseCtx);
  assert.equal(out.includes('http://localhost:3000/__host/newassets.hcaptcha.com'), true);
  assert.equal(out.includes('http://localhost:3000/__host/api2.hcaptcha.com'), true);
  assert.equal(out.includes('//localhost:3000/api'), true);
  assert.equal(out.includes('ws://localhost:3000/__ws/gateway.discord.gg'), true);
});

test('rewriteJson rewrites hCaptcha image and Discord API URLs', () => {
  const input = JSON.stringify({ image: 'https://imgs.hcaptcha.com/challenge/1.jpg' });
  const out = rewriteJson(input, baseCtx);
  assert.equal(out.includes('http://localhost:3000/__host/imgs.hcaptcha.com/challenge/1.jpg'), true);
});

test('rewriteHtml strips meta CSP, preserves inline JS identifiers like createBundleUrl(t), and injects client hooks', () => {
  const input =
    '<html><head><meta http-equiv="Content-Security-Policy" content="script-src \'self\'"><style>.bg{background:url(https://cdn.discordapp.com/bg.png)}</style><script src="https://js.hcaptcha.com/1/api.js" integrity="sha384-abc"></script><script>var e="https://api2.hcaptcha.com";function createBundleUrl(t){return e+"/"+t;}</script></head><body><a href="https://discord.com/login">Login</a></body></html>';
  const output = rewriteHtml(input, baseCtx);

  assert.equal(output.includes('Content-Security-Policy'), false);
  assert.equal(output.includes('integrity='), false);
  assert.equal(output.includes('src="/__host/js.hcaptcha.com/1/api.js"'), true);
  assert.equal(output.includes('http://localhost:3000/__host/api2.hcaptcha.com'), true);
  assert.equal(output.includes('createBundleUrl(t)'), true);
  assert.equal(output.includes('url(/__host/cdn.discordapp.com/bg.png)'), true);
  assert.equal(output.includes('href="/login"'), true);
  assert.equal(output.includes('GLOBAL_ENV'), true);
  assert.equal(output.includes('postMessage'), true);
  assert.equal(output.includes('HTMLIFrameElement'), true);
});

test('rewriteCss rewrites url() and @import rules', () => {
  const css = `@import "/fonts/gg.css"; body { background: url("https://cdn.discordapp.com/bg.webp"); }`;
  const output = rewriteCss(css, baseCtx);
  assert.equal(output.includes('@import "/fonts/gg.css"'), true);
  assert.equal(output.includes('url("/__host/cdn.discordapp.com/bg.webp")'), true);
});

test('rewriteResponseHeaders strips CSP/X-Frame-Options and rewrites Location and Set-Cookie', () => {
  const result = rewriteResponseHeaders(
    {
      'content-type': 'text/html; charset=utf-8',
      'x-frame-options': 'DENY',
      'content-security-policy': "default-src 'self'",
      location: 'https://discord.com/app',
      'set-cookie': ['__dcfduid=abc123; Domain=.discord.com; Path=/; Secure; HttpOnly; SameSite=None'],
    },
    baseCtx,
  );

  assert.equal(result.headers['x-frame-options'], undefined);
  assert.equal(result.headers['content-security-policy'], undefined);
  assert.equal(result.headers['location'], '/app');
  const cookies = result.headers['set-cookie'] as string[];
  assert.equal(cookies[0].includes('Domain='), false);
  assert.equal(cookies[0].includes('Secure'), false);
  assert.equal(cookies[0].includes('SameSite=Lax'), true);
});

test('reconstructUpstreamOriginAndReferer maps hCaptcha and Discord referers accurately', () => {
  const hc = reconstructUpstreamOriginAndReferer(
    'http://localhost:3000/__host/newassets.hcaptcha.com/captcha/v1/123/hcaptcha.html',
    'api2.hcaptcha.com',
    'discord.com',
    baseCtx.companionDomains,
  );
  assert.equal(hc.origin, 'https://newassets.hcaptcha.com');
  assert.equal(hc.referer, 'https://newassets.hcaptcha.com/captcha/v1/123/hcaptcha.html');

  const dc = reconstructUpstreamOriginAndReferer(
    'http://localhost:3000/login',
    'discord.com',
    'discord.com',
    baseCtx.companionDomains,
  );
  assert.equal(dc.origin, 'https://discord.com');
  assert.equal(dc.referer, 'https://discord.com/login');
});

test('buildClientHookScript rewrites hCaptcha iframe src hash host=localhost even when host is already proxy host', () => {
  const scriptHtml = buildClientHookScript(baseCtx);
  const code = scriptHtml.replace(/^<script[^>]*>/, '').replace(/<\/script>$/, '');

  let capturedSrc = '';
  const fakeWindow: Record<string, unknown> = {
    fetch: () => {},
  };
  fakeWindow.window = fakeWindow;

  class FakeElement {
    setAttribute(_k: string, v: string): void {
      capturedSrc = v;
    }
  }
  class FakeIFrame {
    get src(): string {
      return capturedSrc;
    }
    set src(v: string) {
      capturedSrc = v;
    }
  }

  const sandbox = {
    window: fakeWindow,
    location: {
      host: 'localhost:3000',
      origin: 'http://localhost:3000',
      protocol: 'http:',
    },
    history: {
      pushState: () => {},
      replaceState: () => {},
    },
    document: {
      addEventListener: () => {},
    },
    navigator: {},
    XMLHttpRequest: { prototype: { open: () => {} } },
    Element: FakeElement,
    HTMLIFrameElement: FakeIFrame,
    URL,
    Request: undefined,
    Window: undefined,
  };

  vm.runInNewContext(code, sandbox);

  const iframe = new FakeIFrame();
  iframe.src =
    'http://localhost:3000/__host/newassets.hcaptcha.com/captcha/v1/abc/static/hcaptcha.html#frame=checkbox&id=1&host=localhost&origin=http%3A%2F%2Flocalhost%3A3000';

  assert.equal(capturedSrc.includes('host=discord.com'), true);
  assert.equal(capturedSrc.includes('host=localhost'), false);
  assert.equal(capturedSrc.includes('origin=http%3A%2F%2Flocalhost%3A3000'), true);
});

test('computeSecFetchSite accurately distinguishes same-origin, same-site, and cross-site', () => {
  assert.equal(computeSecFetchSite(undefined, 'discord.com'), 'none');
  assert.equal(computeSecFetchSite('discord.com', 'discord.com'), 'same-origin');
  assert.equal(computeSecFetchSite('discord.com', 'ptb.discord.com'), 'same-site');
  assert.equal(computeSecFetchSite('discord.com', 'cdn.discordapp.com'), 'cross-site');
});

test('buildUpstreamRequestHeaders strips Cloud Run/proxy headers and aligns Origin, Referer, and Sec-Fetch-Site', () => {
  const navGet = buildUpstreamRequestHeaders({
    rawHeaders: {
      host: 'ais-dev.run.app',
      'user-agent': 'Mozilla/5.0',
      'x-cloud-trace-context': 'abc/123',
      'x-forwarded-for': '1.2.3.4',
      forwarded: 'for=1.2.3.4',
      'cf-connecting-ip': '1.2.3.4',
      'sec-fetch-site': 'same-origin',
      'sec-fetch-mode': 'navigate',
    },
    method: 'GET',
    targetHost: 'discord.com',
    primaryTargetDomain: 'discord.com',
    companionDomains: baseCtx.companionDomains,
  });

  assert.equal(navGet['origin'], undefined);
  assert.equal(navGet['referer'], undefined);
  assert.equal(navGet['x-cloud-trace-context'], undefined);
  assert.equal(navGet['x-forwarded-for'], undefined);
  assert.equal(navGet['forwarded'], undefined);
  assert.equal(navGet['cf-connecting-ip'], undefined);
  assert.equal(navGet['sec-fetch-site'], 'none');
  assert.equal(navGet['accept-encoding'], 'gzip, deflate, br, zstd');

  const cdnAsset = buildUpstreamRequestHeaders({
    rawHeaders: {
      referer: 'http://localhost:3000/login',
      'sec-fetch-site': 'same-origin',
      'sec-fetch-mode': 'no-cors',
    },
    method: 'GET',
    targetHost: 'cdn.discordapp.com',
    primaryTargetDomain: 'discord.com',
    companionDomains: baseCtx.companionDomains,
  });

  assert.equal(cdnAsset['referer'], 'https://discord.com/login');
  assert.equal(cdnAsset['sec-fetch-site'], 'cross-site');
  assert.equal(cdnAsset['origin'], undefined);

  const loginPost = buildUpstreamRequestHeaders({
    rawHeaders: {
      origin: 'http://localhost:3000',
      referer: 'http://localhost:3000/login',
      'sec-fetch-site': 'same-origin',
      'sec-fetch-mode': 'cors',
    },
    method: 'POST',
    targetHost: 'discord.com',
    primaryTargetDomain: 'discord.com',
    companionDomains: baseCtx.companionDomains,
  });

  assert.equal(loginPost['origin'], 'https://discord.com');
  assert.equal(loginPost['referer'], 'https://discord.com/login');
  assert.equal(loginPost['sec-fetch-site'], 'same-origin');
});

test('rewriteResponseHeaders skips HTTP/2 pseudo-headers such as :status', () => {
  const res = rewriteResponseHeaders(
    {
      ':status': '200',
      'content-type': 'application/json',
    },
    baseCtx,
  );
  assert.equal(res.headers[':status'], undefined);
  assert.equal(res.headers['content-type'], 'application/json');
});


