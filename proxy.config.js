/**
 * プロキシ対象ドメイン設定 (.js)
 * ここに記載した targetDomain と companionDomains を変更するだけで、
 * Discord 本体・CDN・Gateway WebSocket・hCaptcha までまとめて / から中継されます。
 */
export const proxyConfig = {
  targetDomain: 'discord.com',

  companionDomains: [
    // Discord 関連ドメイン (*.discord.com は targetDomain 配下として自動許可)
    'discordapp.com',
    'discordapp.net',
    'discord.gg',
    'discord.media',
    'discordstatus.com',
    'discordsays.com',
    'discord.new',
    'discord.gift',
    'dis.gd',

    // hCaptcha 関連ドメイン (js.hcaptcha.com, newassets.hcaptcha.com, api.hcaptcha.com, api2.hcaptcha.com, imgs*.hcaptcha.com 等)
    'hcaptcha.com',

    // Cloudflare チャレンジ関連
    'challenges.cloudflare.com',
  ],

  rewrite: {
    rewriteHtmlCssUrls: true,
    injectClientHook: true,
    stripSecurityHeaders: true,
    rewriteCookiesAndLocation: true,
  },
};

export default proxyConfig;
