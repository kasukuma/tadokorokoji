/**
 * プロキシ対象ドメイン設定 (.js)
 * ここに記載した targetDomain と companionDomains を変更するだけで、
 * Discord 関連の全ドメインと hCaptcha・Cloudflare チャレンジが / からまとめて中継されます。
 */
export const proxyConfig = {
  targetDomain: 'discord.com',

  companionDomains: [
    // Discord 関連ドメイン (*.discord.com は targetDomain 配下として自動許可)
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

    // hCaptcha 関連ドメイン (js / newassets / api / api2 / imgs* / cloudflare / accounts / pst-issuer / sentry 等)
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
