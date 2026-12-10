export interface RewriteFlags {
  rewriteHtmlCssUrls: boolean;
  injectClientHook: boolean;
  stripSecurityHeaders: boolean;
  rewriteCookiesAndLocation: boolean;
}

export interface ProxyConfigState {
  targetDomain: string;
  companionDomains: string[];
  rewrite: RewriteFlags;
}

export interface RewriteContext {
  targetDomain: string;
  companionDomains: string[];
  proxyPrefix: string; // '' when mounted on root /, or '/proxy'
  proxyOrigin?: string; // e.g. 'http://localhost:3000' or 'https://example.run.app'
  flags: RewriteFlags;
}

export interface DomainValidationResult {
  valid: boolean;
  domain?: string;
  error?: string;
}

export interface HeaderRewriteResult {
  headers: Record<string, string | string[]>;
  strippedHeaders: string[];
  modifiedHeaders: Array<{ name: string; before: string; after: string }>;
}

const IPV4_REGEX = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
const DOMAIN_LABEL_REGEX = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i;

export function isPrivateIp(ip: string): boolean {
  const normalized = ip.trim().toLowerCase().replace(/^\[|\]$/g, '');

  if (
    normalized === '::1' ||
    normalized === '::' ||
    normalized.startsWith('fe80:') ||
    normalized.startsWith('fc') ||
    normalized.startsWith('fd')
  ) {
    return true;
  }

  const v4Mapped = normalized.startsWith('::ffff:') ? normalized.slice(7) : normalized;
  const match = IPV4_REGEX.exec(v4Mapped);
  if (!match) {
    return normalized.includes(':');
  }

  const octets = [Number(match[1]), Number(match[2]), Number(match[3]), Number(match[4])];
  if (octets.some((o) => Number.isNaN(o) || o < 0 || o > 255)) {
    return true;
  }

  const [a, b] = octets;
  if (a === 0) return true;
  if (a === 10) return true;
  if (a === 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a >= 224) return true;

  return false;
}

export function validateTargetDomain(rawInput: string): DomainValidationResult {
  const trimmed = (rawInput || '').trim();
  if (!trimmed) {
    return { valid: false, error: 'ドメイン名を入力してください（例: discord.com）。' };
  }

  let hostname = trimmed;
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed)) {
    try {
      const parsed = new URL(trimmed);
      if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
        return { valid: false, error: 'http または https スキームのみ指定できます。' };
      }
      hostname = parsed.hostname;
    } catch {
      return { valid: false, error: 'URL の形式が正しくありません。' };
    }
  } else {
    hostname = trimmed.split('/')[0].split('?')[0].split('#')[0].split(':')[0];
  }

  hostname = hostname.toLowerCase().replace(/\.+$/, '');

  if (
    !hostname ||
    hostname === 'localhost' ||
    hostname.endsWith('.localhost') ||
    hostname.endsWith('.local') ||
    hostname.endsWith('.internal')
  ) {
    return { valid: false, error: 'ローカルホストや内部ドメインはプロキシ対象に指定できません。' };
  }

  if (IPV4_REGEX.test(hostname) || hostname.includes(':')) {
    return { valid: false, error: 'IP アドレス直接指定は禁止されています。公開ドメイン名を指定してください。' };
  }

  const labels = hostname.split('.');
  if (labels.length < 2 || hostname.length > 253) {
    return { valid: false, error: 'discord.com のような有効な公開ドメイン名を指定してください。' };
  }

  if (!labels.every((label) => DOMAIN_LABEL_REGEX.test(label))) {
    return { valid: false, error: 'ドメイン名に使用できない文字が含まれています。' };
  }

  const tld = labels[labels.length - 1];
  if (/^\d+$/.test(tld) || tld.length < 2) {
    return { valid: false, error: '有効なトップレベルドメイン（.com など）が必要です。' };
  }

  return { valid: true, domain: hostname };
}

export function isKnownHost(host: string, ctx: Pick<RewriteContext, 'targetDomain' | 'companionDomains'>): boolean {
  const h = host.trim().toLowerCase();
  const target = ctx.targetDomain.trim().toLowerCase();
  if (!h) return false;
  if (h === target || h.endsWith('.' + target)) {
    return true;
  }
  for (const rawDomain of ctx.companionDomains) {
    const base = rawDomain.trim().toLowerCase();
    if (!base) continue;
    if (h === base || h.endsWith('.' + base)) {
      return true;
    }
  }
  return false;
}

export function toProxyUrl(rawUrl: string, ctx: RewriteContext): string {
  const trimmed = rawUrl.trim();
  if (
    !trimmed ||
    trimmed.startsWith('data:') ||
    trimmed.startsWith('blob:') ||
    trimmed.startsWith('mailto:') ||
    trimmed.startsWith('tel:') ||
    trimmed.startsWith('javascript:') ||
    trimmed.startsWith('#') ||
    (ctx.proxyPrefix !== '' && trimmed.startsWith(ctx.proxyPrefix + '/'))
  ) {
    return rawUrl;
  }

  const target = ctx.targetDomain.toLowerCase();

  if (trimmed.startsWith('//')) {
    try {
      const parsed = new URL('https:' + trimmed);
      const host = parsed.hostname.toLowerCase();
      const suffix =
        parsed.pathname === '/' && !trimmed.slice(2).includes('/')
          ? `${parsed.search}${parsed.hash}`
          : `${parsed.pathname}${parsed.search}${parsed.hash}`;
      if (host === target) {
        return `${ctx.proxyPrefix}${suffix || '/'}`;
      }
      if (isKnownHost(host, ctx)) {
        return `${ctx.proxyPrefix}/__host/${host}${suffix}`;
      }
    } catch {
      return rawUrl;
    }
    return rawUrl;
  }

  if (/^https?:\/\//i.test(trimmed)) {
    try {
      const parsed = new URL(trimmed);
      const host = parsed.hostname.toLowerCase();
      const hasExplicitSlash = /^https?:\/\/[^/?#]+\//i.test(trimmed);
      const suffix =
        parsed.pathname === '/' && !hasExplicitSlash
          ? `${parsed.search}${parsed.hash}`
          : `${parsed.pathname}${parsed.search}${parsed.hash}`;
      if (host === target) {
        return `${ctx.proxyPrefix}${suffix || '/'}`;
      }
      if (isKnownHost(host, ctx)) {
        return `${ctx.proxyPrefix}/__host/${host}${suffix}`;
      }
    } catch {
      return rawUrl;
    }
    return rawUrl;
  }

  if (/^wss?:\/\//i.test(trimmed)) {
    try {
      const parsed = new URL(trimmed);
      const host = parsed.hostname.toLowerCase();
      if (isKnownHost(host, ctx)) {
        const wsOrigin = ctx.proxyOrigin
          ? ctx.proxyOrigin.replace(/^http/i, 'ws')
          : '';
        return `${wsOrigin}${ctx.proxyPrefix}/__ws/${host}${parsed.pathname}${parsed.search}`;
      }
    } catch {
      return rawUrl;
    }
    return rawUrl;
  }

  if (trimmed.startsWith('/')) {
    return ctx.proxyPrefix ? `${ctx.proxyPrefix}${trimmed}` : trimmed;
  }

  return rawUrl;
}

export function rewriteJavaScript(js: string, ctx: RewriteContext): string {
  if (!ctx.flags.rewriteHtmlCssUrls) {
    return js;
  }

  const proxyOrigin = (ctx.proxyOrigin || '').replace(/\/+$/, '');
  const proxyHost = proxyOrigin ? proxyOrigin.replace(/^https?:\/\//i, '') : '';
  const wsOrigin = proxyOrigin ? proxyOrigin.replace(/^http/i, 'ws') : '';
  const target = ctx.targetDomain.toLowerCase();

  // 1. Rewrite explicit http(s):// and wss(s):// URLs pointing to Discord / hCaptcha / companion hosts
  let out = js.replace(
    /\b(https?|wss?):\/\/([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})(:\d+)?(\/[^\s"'`\\)<>,;]*)?/gi,
    (full, scheme: string, host: string, _port: string | undefined, restPath: string | undefined) => {
      const lowerHost = host.toLowerCase();
      if (!isKnownHost(lowerHost, ctx)) {
        return full;
      }

      const pathPart = restPath || '';
      const lowerScheme = scheme.toLowerCase();
      if (lowerScheme === 'ws' || lowerScheme === 'wss') {
        return `${wsOrigin}${ctx.proxyPrefix}/__ws/${lowerHost}${pathPart}`;
      }

      if (lowerHost === target) {
        return `${proxyOrigin}${ctx.proxyPrefix}${pathPart}`;
      }
      return `${proxyOrigin}${ctx.proxyPrefix}/__host/${lowerHost}${pathPart}`;
    },
  );

  // 2. Rewrite quoted protocol-relative URLs like "//discord.com/api" or "//newassets.hcaptcha.com"
  if (proxyHost) {
    out = out.replace(
      /(["'`])\/\/([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})(\/[^"'`\\]*)?\1/g,
      (full, quote: string, host: string, restPath: string | undefined) => {
        const lowerHost = host.toLowerCase();
        if (!isKnownHost(lowerHost, ctx)) {
          return full;
        }
        const pathPart = restPath || '';
        if (lowerHost === target) {
          return `${quote}//${proxyHost}${ctx.proxyPrefix}${pathPart}${quote}`;
        }
        return `${quote}//${proxyHost}${ctx.proxyPrefix}/__host/${lowerHost}${pathPart}${quote}`;
      },
    );
  }

  return out;
}

export function rewriteJson(jsonText: string, ctx: RewriteContext): string {
  if (!ctx.flags.rewriteHtmlCssUrls) {
    return jsonText;
  }

  const proxyOrigin = (ctx.proxyOrigin || '').replace(/\/+$/, '');
  const wsOrigin = proxyOrigin ? proxyOrigin.replace(/^http/i, 'ws') : '';
  const target = ctx.targetDomain.toLowerCase();

  return jsonText.replace(
    /(https?|wss?):\/\/([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})(:\d+)?(\/[^\s"'\\]*)?/gi,
    (full, scheme: string, host: string, _port: string | undefined, restPath: string | undefined) => {
      const lowerHost = host.toLowerCase();
      if (!isKnownHost(lowerHost, ctx)) {
        return full;
      }
      const pathPart = restPath || '';
      const lowerScheme = scheme.toLowerCase();
      if (lowerScheme === 'ws' || lowerScheme === 'wss') {
        return `${wsOrigin}${ctx.proxyPrefix}/__ws/${lowerHost}${pathPart}`;
      }
      if (lowerHost === target) {
        return `${proxyOrigin}${ctx.proxyPrefix}${pathPart}`;
      }
      return `${proxyOrigin}${ctx.proxyPrefix}/__host/${lowerHost}${pathPart}`;
    },
  );
}

export function buildClientHookScript(ctx: RewriteContext): string {
  const configJson = JSON.stringify({
    prefix: ctx.proxyPrefix,
    targetDomain: ctx.targetDomain,
    companionDomains: ctx.companionDomains,
  });

  return `<script data-relaygate-hook="true">
(function(){
  if (window.__PROXY_HOOKED__) return;
  window.__PROXY_HOOKED__ = true;
  var cfg = ${configJson};
  var prefix = cfg.prefix || '';
  var target = cfg.targetDomain.toLowerCase();
  var companions = cfg.companionDomains.map(function(h){ return h.toLowerCase(); });

  function isKnownHost(host) {
    var h = String(host || '').toLowerCase();
    if (!h) return false;
    if (h === target || h.endsWith('.' + target)) return true;
    for (var i = 0; i < companions.length; i++) {
      var c = companions[i];
      if (h === c || h.endsWith('.' + c)) return true;
    }
    return false;
  }

  function rewriteHcaptchaHash(urlStr) {
    if (
      urlStr.indexOf('/__host/newassets.hcaptcha.com/') !== -1 ||
      urlStr.indexOf('hcaptcha.html') !== -1 ||
      urlStr.indexOf('.hcaptcha.com') !== -1
    ) {
      return urlStr.replace(/([#&]host=)([^&]+)/gi, '$1' + encodeURIComponent(target));
    }
    return urlStr;
  }

  function rewriteUrl(input, keepAbsoluteOrigin) {
    if (typeof input !== 'string') return input;
    var s = input.trim();
    if (!s || s.indexOf('data:') === 0 || s.indexOf('blob:') === 0 || s.indexOf('javascript:') === 0 || s.indexOf('mailto:') === 0) {
      return input;
    }
    if (prefix && s.indexOf(prefix + '/') === 0) {
      return rewriteHcaptchaHash(input);
    }
    if (s.indexOf('/__host/') === 0 || s.indexOf('/__ws/') === 0) {
      return rewriteHcaptchaHash(prefix + s);
    }
    if (s.indexOf('//') === 0) {
      try {
        var pu = new URL('https:' + s);
        var ph = pu.hostname.toLowerCase();
        var pHasSlash = s.slice(2).indexOf('/') !== -1;
        var pSuffix = (pu.pathname === '/' && !pHasSlash) ? (pu.search + pu.hash) : (pu.pathname + pu.search + pu.hash);
        if (pu.host.toLowerCase() === location.host.toLowerCase()) {
          pSuffix = rewriteHcaptchaHash(pSuffix);
          return keepAbsoluteOrigin ? ('//' + location.host + (pSuffix || (pHasSlash ? '/' : ''))) : (pSuffix || '/');
        }
        if (ph === target) {
          var relTarget = prefix + (pSuffix || (pHasSlash ? '/' : ''));
          return keepAbsoluteOrigin ? ('//' + location.host + relTarget) : (relTarget || '/');
        }
        if (isKnownHost(ph)) {
          var relComp = rewriteHcaptchaHash(prefix + '/__host/' + ph + pSuffix);
          return keepAbsoluteOrigin ? ('//' + location.host + relComp) : relComp;
        }
      } catch (e) {}
      return input;
    }
    if (/^https?:\\/\\//i.test(s)) {
      try {
        var u = new URL(s);
        var h = u.hostname.toLowerCase();
        var hasSlash = /^https?:\\/\\/[^/?#]+\\//i.test(s);
        var suffix = (u.pathname === '/' && !hasSlash) ? (u.search + u.hash) : (u.pathname + u.search + u.hash);
        if (h === 'newassets.hcaptcha.com' || h.endsWith('.hcaptcha.com') || suffix.indexOf('/__host/newassets.hcaptcha.com/') !== -1 || suffix.indexOf('hcaptcha.html') !== -1) {
          suffix = suffix.replace(/([#&]host=)([^&]+)/gi, '$1' + encodeURIComponent(target));
        }
        if (u.host.toLowerCase() === location.host.toLowerCase()) {
          return keepAbsoluteOrigin ? (location.origin + (suffix || (hasSlash ? '/' : ''))) : (suffix || '/');
        }
        if (h === target) {
          var tUrl = prefix + (suffix || (hasSlash ? '/' : ''));
          return keepAbsoluteOrigin ? (location.origin + tUrl) : (tUrl || '/');
        }
        if (isKnownHost(h)) {
          var cUrl = prefix + '/__host/' + h + suffix;
          return keepAbsoluteOrigin ? (location.origin + cUrl) : cUrl;
        }
      } catch (e) {}
      return input;
    }
    if (/^wss?:\\/\\//i.test(s)) {
      try {
        var wu = new URL(s);
        var wh = wu.hostname.toLowerCase();
        if (isKnownHost(wh)) {
          var wsHasSlash = /^wss?:\\/\\/[^/?#]+\\//i.test(s);
          var wsSuffix = (wu.pathname === '/' && !wsHasSlash) ? wu.search : (wu.pathname + wu.search);
          var proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
          return proto + '//' + location.host + prefix + '/__ws/' + wh + wsSuffix;
        }
      } catch (e) {}
      return input;
    }
    if (s.charAt(0) === '/') {
      return prefix ? (prefix + s) : s;
    }
    return input;
  }

  function rewriteGlobalEnv(env) {
    if (!env || typeof env !== 'object') return env;
    try {
      var endpointKeys = [
        'API_ENDPOINT', 'ASSET_ENDPOINT', 'MEDIA_PROXY_ENDPOINT',
        'DEVELOPERS_ENDPOINT', 'MARKETING_ENDPOINT', 'WEBAPP_ENDPOINT',
        'WIDGET_ENDPOINT', 'ADS_MANAGER_ENDPOINT', 'NETWORKING_ENDPOINT',
        'RTC_LATENCY_ENDPOINT', 'GATEWAY_ENDPOINT', 'REMOTE_AUTH_ENDPOINT',
        'MIGRATION_SOURCE_ORIGIN', 'MIGRATION_DESTINATION_ORIGIN'
      ];
      for (var i = 0; i < endpointKeys.length; i++) {
        var k = endpointKeys[i];
        if (typeof env[k] === 'string' && env[k]) {
          env[k] = rewriteUrl(env[k], true);
        }
      }
      if (typeof env.IMAGE_PROXY_ENDPOINTS === 'string' && env.IMAGE_PROXY_ENDPOINTS) {
        env.IMAGE_PROXY_ENDPOINTS = env.IMAGE_PROXY_ENDPOINTS.split(',').map(function(part) {
          return rewriteUrl(part.trim(), true);
        }).join(',');
      }
      if (typeof env.CDN_HOST === 'string' && isKnownHost(env.CDN_HOST)) {
        env.CDN_HOST = location.host + prefix + '/__host/' + env.CDN_HOST.toLowerCase();
      }
      if (typeof env.PRIMARY_DOMAIN === 'string') {
        env.PRIMARY_DOMAIN = location.host;
      }
      if (typeof env.API_PROTOCOL === 'string') {
        env.API_PROTOCOL = location.protocol;
      }
    } catch (e) {}
    return env;
  }

  // Intercept Discord's window.GLOBAL_ENV before inline scripts assign it
  var _globalEnvVal = window.GLOBAL_ENV ? rewriteGlobalEnv(window.GLOBAL_ENV) : undefined;
  try {
    Object.defineProperty(window, 'GLOBAL_ENV', {
      configurable: true,
      enumerable: true,
      get: function() { return _globalEnvVal; },
      set: function(val) { _globalEnvVal = rewriteGlobalEnv(val); }
    });
  } catch (e) {}

  var origFetch = window.fetch;
  if (origFetch) {
    window.fetch = function(resource, init) {
      if (typeof resource === 'string') {
        resource = rewriteUrl(resource);
      } else if (resource && typeof Request !== 'undefined' && resource instanceof Request) {
        var nextUrl = rewriteUrl(resource.url);
        if (nextUrl !== resource.url) {
          resource = new Request(nextUrl, resource);
        }
      }
      return origFetch.call(this, resource, init);
    };
  }

  var origXhrOpen = XMLHttpRequest.prototype.open;
  XMLHttpRequest.prototype.open = function(method, url) {
    var args = Array.prototype.slice.call(arguments);
    if (typeof url === 'string') {
      args[1] = rewriteUrl(url);
    }
    return origXhrOpen.apply(this, args);
  };

  if (navigator && typeof navigator.sendBeacon === 'function') {
    var origBeacon = navigator.sendBeacon.bind(navigator);
    navigator.sendBeacon = function(url, data) {
      return origBeacon(typeof url === 'string' ? rewriteUrl(url) : url, data);
    };
  }

  var OrigWS = window.WebSocket;
  if (OrigWS) {
    window.WebSocket = function(url, protocols) {
      var rewritten = typeof url === 'string' ? rewriteUrl(url) : url;
      return protocols !== undefined ? new OrigWS(rewritten, protocols) : new OrigWS(rewritten);
    };
    window.WebSocket.prototype = OrigWS.prototype;
    window.WebSocket.CONNECTING = OrigWS.CONNECTING;
    window.WebSocket.OPEN = OrigWS.OPEN;
    window.WebSocket.CLOSING = OrigWS.CLOSING;
    window.WebSocket.CLOSED = OrigWS.CLOSED;
  }

  if (typeof window.Worker === 'function') {
    var OrigWorker = window.Worker;
    window.Worker = function(scriptURL, options) {
      var rewritten = typeof scriptURL === 'string' ? rewriteUrl(scriptURL) : scriptURL;
      return options !== undefined ? new OrigWorker(rewritten, options) : new OrigWorker(rewritten);
    };
    window.Worker.prototype = OrigWorker.prototype;
  }

  if (typeof window.EventSource === 'function') {
    var OrigES = window.EventSource;
    window.EventSource = function(url, init) {
      var rewritten = typeof url === 'string' ? rewriteUrl(url) : url;
      return init !== undefined ? new OrigES(rewritten, init) : new OrigES(rewritten);
    };
    window.EventSource.prototype = OrigES.prototype;
  }

  // Rewrite cross-frame postMessage targetOrigin for proxied frames (hCaptcha <-> Discord)
  if (typeof Window !== 'undefined' && Window.prototype && typeof Window.prototype.postMessage === 'function') {
    var origPostMsg = Window.prototype.postMessage;
    Window.prototype.postMessage = function(message, targetOrigin, transfer) {
      if (typeof targetOrigin === 'string' && /^https?:\\/\\//i.test(targetOrigin)) {
        try {
          var tu = new URL(targetOrigin);
          if (isKnownHost(tu.hostname)) {
            targetOrigin = location.origin;
          }
        } catch (e) {}
      }
      return arguments.length >= 3
        ? origPostMsg.call(this, message, targetOrigin, transfer)
        : origPostMsg.call(this, message, targetOrigin);
    };
  }

  var origOpen = window.open;
  if (origOpen) {
    window.open = function(url, name, specs) {
      if (typeof url === 'string') {
        url = rewriteUrl(url);
      }
      return origOpen.call(this, url, name, specs);
    };
  }

  // Prevent anchor clicks from jumping out to discord.com
  document.addEventListener('click', function(ev) {
    var node = ev.target;
    while (node && node !== document) {
      if (node.tagName === 'A' && node.getAttribute) {
        var rawHref = node.getAttribute('href');
        if (rawHref) {
          var nextHref = rewriteUrl(rawHref);
          if (nextHref !== rawHref) {
            node.setAttribute('href', nextHref);
          }
        }
        break;
      }
      node = node.parentNode;
    }
  }, true);

  var origPush = history.pushState;
  history.pushState = function(state, title, url) {
    if (typeof url === 'string') url = rewriteUrl(url);
    return origPush.call(this, state, title, url);
  };
  var origReplace = history.replaceState;
  history.replaceState = function(state, title, url) {
    if (typeof url === 'string') url = rewriteUrl(url);
    return origReplace.call(this, state, title, url);
  };

  var origSetAttr = Element.prototype.setAttribute;
  Element.prototype.setAttribute = function(name, value) {
    var lower = String(name).toLowerCase();
    if ((lower === 'src' || lower === 'href' || lower === 'action') && typeof value === 'string') {
      value = rewriteUrl(value);
    }
    return origSetAttr.call(this, name, value);
  };

  function hookProp(Proto, prop) {
    if (!Proto) return;
    var desc = Object.getOwnPropertyDescriptor(Proto, prop);
    if (!desc || !desc.set || !desc.get) return;
    Object.defineProperty(Proto, prop, {
      configurable: true,
      enumerable: desc.enumerable,
      get: function() { return desc.get.call(this); },
      set: function(val) {
        return desc.set.call(this, typeof val === 'string' ? rewriteUrl(val) : val);
      }
    });
  }
  hookProp(typeof HTMLScriptElement !== 'undefined' ? HTMLScriptElement.prototype : null, 'src');
  hookProp(typeof HTMLImageElement !== 'undefined' ? HTMLImageElement.prototype : null, 'src');
  hookProp(typeof HTMLIFrameElement !== 'undefined' ? HTMLIFrameElement.prototype : null, 'src');
  hookProp(typeof HTMLLinkElement !== 'undefined' ? HTMLLinkElement.prototype : null, 'href');
  hookProp(typeof HTMLAnchorElement !== 'undefined' ? HTMLAnchorElement.prototype : null, 'href');
  hookProp(typeof HTMLFormElement !== 'undefined' ? HTMLFormElement.prototype : null, 'action');
})();
</script>`;
}

export function rewriteHtml(html: string, ctx: RewriteContext): string {
  let output = html;

  if (ctx.flags.stripSecurityHeaders) {
    // Strip <meta http-equiv="Content-Security-Policy"> tags (used by hCaptcha static HTML)
    output = output.replace(
      /<meta\b[^>]*\bhttp-equiv\s*=\s*(?:["']?Content-Security-Policy(?:-Report-Only)?["']?)[^>]*>/gi,
      '',
    );
  }

  if (ctx.flags.rewriteHtmlCssUrls) {
    // Extract <script>...</script> blocks first so HTML/CSS regexes (especially CSS url(...))
    // never mutate JavaScript identifiers like createBundleUrl(t).
    const scriptBlocks: string[] = [];
    output = output.replace(
      /(<script\b[^>]*>)([\s\S]*?)(<\/script>)/gi,
      (_m, openTag: string, body: string, closeTag: string) => {
        let nextOpenTag = openTag.replace(/\s+integrity=(["'])[^"']*\1/gi, '');
        nextOpenTag = nextOpenTag.replace(
          /\b(src)=(["'])([^"']+)\2/gi,
          (_am, attr: string, quote: string, url: string) =>
            `${attr}=${quote}${toProxyUrl(url, ctx)}${quote}`,
        );
        const nextBody =
          !body.trim() || openTag.includes('data-relaygate-hook')
            ? body
            : rewriteJavaScript(body, ctx);
        const idx = scriptBlocks.length;
        scriptBlocks.push(`${nextOpenTag}${nextBody}${closeTag}`);
        return `\u0000__RELAY_SCRIPT_${idx}__\u0000`;
      },
    );

    output = output.replace(/\s+integrity=(["'])[^"']*\1/gi, '');

    output = output.replace(
      /\b(href|src|action|poster|data-src)=(["'])([^"']+)\2/gi,
      (_match, attr: string, quote: string, url: string) => {
        const rewritten = toProxyUrl(url, ctx);
        return `${attr}=${quote}${rewritten}${quote}`;
      },
    );

    // Rewrite meta http-equiv="refresh" redirect URLs
    output = output.replace(
      /(<meta[^>]+http-equiv=["']refresh["'][^>]+content=["'][^"']*;\s*url=)([^"']+)(["'][^>]*>)/gi,
      (_m, before: string, url: string, after: string) => `${before}${toProxyUrl(url, ctx)}${after}`,
    );

    output = output.replace(/\bsrcset=(["'])([^"']+)\1/gi, (_match, quote: string, value: string) => {
      const rewritten = value
        .split(',')
        .map((entry) => {
          const parts = entry.trim().split(/\s+/);
          if (!parts[0]) return entry;
          parts[0] = toProxyUrl(parts[0], ctx);
          return parts.join(' ');
        })
        .join(', ');
      return `srcset=${quote}${rewritten}${quote}`;
    });

    output = output.replace(
      /(^|[^a-zA-Z0-9_$-])url\(\s*(["']?)([^)"']+)\2\s*\)/gi,
      (_m, boundary: string, quote: string, url: string) => {
        const rewritten = toProxyUrl(url, ctx);
        return `${boundary}url(${quote}${rewritten}${quote})`;
      },
    );

    output = output.replace(
      /\u0000__RELAY_SCRIPT_(\d+)__\u0000/g,
      (_m, idxStr: string) => scriptBlocks[Number(idxStr)] ?? '',
    );
  }

  if (ctx.flags.injectClientHook) {
    const hook = buildClientHookScript(ctx);
    if (/<head[^>]*>/i.test(output)) {
      output = output.replace(/<head[^>]*>/i, (headTag) => `${headTag}\n${hook}`);
    } else if (/<html[^>]*>/i.test(output)) {
      output = output.replace(/<html[^>]*>/i, (htmlTag) => `${htmlTag}\n<head>${hook}</head>`);
    } else {
      output = `${hook}\n${output}`;
    }
  }

  return output;
}

export function rewriteCss(css: string, ctx: RewriteContext): string {
  if (!ctx.flags.rewriteHtmlCssUrls) {
    return css;
  }

  let output = css.replace(
    /(^|[^a-zA-Z0-9_$-])url\(\s*(["']?)([^)"']+)\2\s*\)/gi,
    (_m, boundary: string, quote: string, url: string) => {
      const rewritten = toProxyUrl(url, ctx);
      return `${boundary}url(${quote}${rewritten}${quote})`;
    },
  );

  output = output.replace(/@import\s+(["'])([^"']+)\1/gi, (_m, quote: string, url: string) => {
    const rewritten = toProxyUrl(url, ctx);
    return `@import ${quote}${rewritten}${quote}`;
  });

  return output;
}

const HOP_BY_HOP_HEADERS = new Set([
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
  'content-length',
  'content-encoding',
]);

const SECURITY_HEADERS_TO_STRIP = new Set([
  'x-frame-options',
  'content-security-policy',
  'content-security-policy-report-only',
  'cross-origin-embedder-policy',
  'cross-origin-opener-policy',
  'cross-origin-resource-policy',
  'strict-transport-security',
  'x-content-type-options',
]);

export function rewriteResponseHeaders(
  rawHeaders: Record<string, string | string[] | undefined>,
  ctx: RewriteContext,
): HeaderRewriteResult {
  const headers: Record<string, string | string[]> = {};
  const strippedHeaders: string[] = [];
  const modifiedHeaders: Array<{ name: string; before: string; after: string }> = [];

  for (const [rawKey, rawVal] of Object.entries(rawHeaders)) {
    if (rawVal === undefined) continue;
    const key = rawKey.toLowerCase();
    if (key.startsWith(':')) continue;

    if (HOP_BY_HOP_HEADERS.has(key)) {
      strippedHeaders.push(key);
      continue;
    }

    if (ctx.flags.stripSecurityHeaders && SECURITY_HEADERS_TO_STRIP.has(key)) {
      strippedHeaders.push(key);
      continue;
    }

    if (key === 'location' && ctx.flags.rewriteCookiesAndLocation) {
      const before = Array.isArray(rawVal) ? rawVal[0] : rawVal;
      const after = toProxyUrl(before, ctx);
      headers[key] = after;
      if (after !== before) {
        modifiedHeaders.push({ name: 'location', before, after });
      }
      continue;
    }

    if (key === 'set-cookie' && ctx.flags.rewriteCookiesAndLocation) {
      const cookieList = Array.isArray(rawVal) ? rawVal : [rawVal];
      const rewrittenCookies = cookieList.map((cookie) => {
        let next = cookie
          .replace(/;\s*Domain=[^;]+/gi, '')
          .replace(/;\s*Secure/gi, '')
          .replace(/;\s*SameSite=None/gi, '; SameSite=Lax')
          .replace(/;\s*SameSite=Strict/gi, '; SameSite=Lax');
        if (!/;\s*Path=/i.test(next)) {
          next += `; Path=${ctx.proxyPrefix || '/'}`;
        }
        return next;
      });
      headers[key] = rewrittenCookies;
      modifiedHeaders.push({
        name: 'set-cookie',
        before: `${cookieList.length} cookie(s) with upstream Domain/Secure`,
        after: `${rewrittenCookies.length} cookie(s) scoped to proxy host`,
      });
      continue;
    }

    headers[key] = rawVal;
  }

  return { headers, strippedHeaders, modifiedHeaders };
}

export function reconstructUpstreamOriginAndReferer(
  incomingReferer: string | undefined,
  targetHost: string,
  primaryTargetDomain: string,
  companionDomains: string[],
): { origin: string; referer: string } {
  const ctxHosts = { targetDomain: primaryTargetDomain, companionDomains };
  const isHcaptchaTarget = targetHost === 'hcaptcha.com' || targetHost.endsWith('.hcaptcha.com');

  if (incomingReferer) {
    try {
      const refUrl = new URL(incomingReferer);
      if (refUrl.pathname.startsWith('/__host/')) {
        const rest = refUrl.pathname.slice('/__host/'.length);
        const slashIdx = rest.indexOf('/');
        const refHost = (slashIdx === -1 ? rest : rest.slice(0, slashIdx)).toLowerCase();
        const refPath = slashIdx === -1 ? '/' : rest.slice(slashIdx);
        if (isKnownHost(refHost, ctxHosts)) {
          return {
            origin: `https://${refHost}`,
            referer: `https://${refHost}${refPath}${refUrl.search}`,
          };
        }
      }
      if (!isHcaptchaTarget) {
        return {
          origin: `https://${primaryTargetDomain}`,
          referer: `https://${primaryTargetDomain}${refUrl.pathname}${refUrl.search}`,
        };
      }
    } catch {
      // fall through
    }
  }

  if (isHcaptchaTarget) {
    return {
      origin: 'https://newassets.hcaptcha.com',
      referer: 'https://newassets.hcaptcha.com/',
    };
  }

  return {
    origin: `https://${primaryTargetDomain}`,
    referer: `https://${primaryTargetDomain}/`,
  };
}

function getRegistrableSite(host: string): string {
  const parts = host.toLowerCase().split('.').filter(Boolean);
  if (parts.length <= 2) return parts.join('.');
  return parts.slice(-2).join('.');
}

export function computeSecFetchSite(
  originOrRefererHost: string | undefined,
  targetHost: string,
): 'none' | 'same-origin' | 'same-site' | 'cross-site' {
  if (!originOrRefererHost) return 'none';
  const fromHost = originOrRefererHost.trim().toLowerCase();
  const toHost = targetHost.trim().toLowerCase();
  if (!fromHost) return 'none';
  if (fromHost === toHost) return 'same-origin';
  if (getRegistrableSite(fromHost) === getRegistrableSite(toHost)) return 'same-site';
  return 'cross-site';
}

const STRIPPED_UPSTREAM_REQUEST_HEADERS = new Set([
  'host',
  'connection',
  'keep-alive',
  'proxy-connection',
  'proxy-authenticate',
  'proxy-authorization',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
  'content-length',
  'accept-encoding',
  'origin',
  'referer',
  'x-forwarded-for',
  'x-forwarded-host',
  'x-forwarded-proto',
  'x-forwarded-port',
  'x-forwarded-server',
  'x-real-ip',
  'forwarded',
  'via',
  'cdn-loop',
  'x-cloud-trace-context',
  'traceparent',
  'tracestate',
]);

export function buildUpstreamRequestHeaders(params: {
  rawHeaders: Record<string, string | string[] | undefined>;
  method: string;
  targetHost: string;
  primaryTargetDomain: string;
  companionDomains: string[];
}): Record<string, string | string[]> {
  const headers: Record<string, string | string[]> = {};

  for (const [rawKey, val] of Object.entries(params.rawHeaders)) {
    if (val === undefined) continue;
    const lower = rawKey.toLowerCase();
    if (lower.startsWith(':')) continue;
    if (STRIPPED_UPSTREAM_REQUEST_HEADERS.has(lower) || lower.startsWith('cf-')) {
      continue;
    }
    headers[lower] = val;
  }

  const rawReferer =
    typeof params.rawHeaders.referer === 'string'
      ? params.rawHeaders.referer
      : Array.isArray(params.rawHeaders.referer)
        ? params.rawHeaders.referer[0]
        : undefined;
  const rawOrigin =
    typeof params.rawHeaders.origin === 'string'
      ? params.rawHeaders.origin
      : Array.isArray(params.rawHeaders.origin)
        ? params.rawHeaders.origin[0]
        : undefined;

  const mapped = reconstructUpstreamOriginAndReferer(
    rawReferer,
    params.targetHost,
    params.primaryTargetDomain,
    params.companionDomains,
  );

  const upperMethod = (params.method || 'GET').toUpperCase();
  const isMutating = upperMethod !== 'GET' && upperMethod !== 'HEAD' && upperMethod !== 'OPTIONS';

  if (rawOrigin !== undefined || isMutating) {
    headers['origin'] = mapped.origin;
  }

  if (rawReferer) {
    headers['referer'] = mapped.referer;
  }

  if (headers['sec-fetch-site'] !== undefined || headers['sec-fetch-mode'] !== undefined) {
    let refHost: string | undefined;
    try {
      if (rawReferer) {
        refHost = new URL(mapped.referer).hostname;
      } else if (rawOrigin) {
        refHost = new URL(mapped.origin).hostname;
      }
    } catch {
      refHost = undefined;
    }
    headers['sec-fetch-site'] = computeSecFetchSite(refHost, params.targetHost);
  }

  headers['accept-encoding'] = 'gzip, deflate, br, zstd';
  return headers;
}

