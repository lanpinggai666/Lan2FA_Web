// 57 Built-in 2FA Providers (compatible with Lan2FA Windows iconValue)
export const PROVIDERS = [
  {
    "id": "google",
    "name": "Google",
    "aliases": [
      "gmail",
      "google.com",
      "googlemail"
    ],
    "colorHex": "#4285F4",
    "group": "常用",
    "hasDark": true
  },
  {
    "id": "microsoft",
    "name": "Microsoft",
    "aliases": [
      "outlook",
      "hotmail",
      "live.com",
      "office",
      "msn",
      "entra"
    ],
    "colorHex": "#00A4EF",
    "group": "常用",
    "hasDark": true
  },
  {
    "id": "apple",
    "name": "Apple",
    "aliases": [
      "icloud",
      "apple.com",
      "me.com"
    ],
    "colorHex": "#1D1D1F",
    "group": "常用",
    "hasDark": true
  },
  {
    "id": "github",
    "name": "GitHub",
    "aliases": [
      "github.com",
      "gh"
    ],
    "colorHex": "#24292F",
    "group": "开发",
    "hasDark": true
  },
  {
    "id": "gitlab",
    "name": "GitLab",
    "aliases": [
      "gitlab.com"
    ],
    "colorHex": "#FC6D26",
    "group": "开发",
    "hasDark": true
  },
  {
    "id": "bitbucket",
    "name": "Bitbucket",
    "aliases": [
      "bitbucket.org",
      "atlassian"
    ],
    "colorHex": "#0052CC",
    "group": "开发",
    "hasDark": true
  },
  {
    "id": "aliyun",
    "name": "阿里云",
    "aliases": [
      "alibaba",
      "alibabacloud",
      "aliyun.com",
      "ram"
    ],
    "colorHex": "#FF6A00",
    "group": "云服务",
    "hasDark": true
  },
  {
    "id": "tencentcloud",
    "name": "腾讯云",
    "aliases": [
      "qcloud",
      "tencent",
      "dnspod"
    ],
    "colorHex": "#0052D9",
    "group": "云服务",
    "hasDark": true
  },
  {
    "id": "huaweicloud",
    "name": "华为云",
    "aliases": [
      "huawei",
      "huaweicloud.com"
    ],
    "colorHex": "#CF0A2C",
    "group": "云服务",
    "hasDark": true
  },
  {
    "id": "baidu",
    "name": "百度",
    "aliases": [
      "baidu.com",
      "bce"
    ],
    "colorHex": "#2932E1",
    "group": "国内",
    "hasDark": true
  },
  {
    "id": "wechat",
    "name": "微信",
    "aliases": [
      "weixin",
      "wechat.com",
      "mp.weixin"
    ],
    "colorHex": "#07C160",
    "group": "社交",
    "hasDark": true
  },
  {
    "id": "qq",
    "name": "QQ",
    "aliases": [
      "tencent qq",
      "qq.com"
    ],
    "colorHex": "#12B7F5",
    "group": "社交",
    "hasDark": true
  },
  {
    "id": "alipay",
    "name": "支付宝",
    "aliases": [
      "alipay.com",
      "antgroup"
    ],
    "colorHex": "#1677FF",
    "group": "金融",
    "hasDark": true
  },
  {
    "id": "taobao",
    "name": "淘宝",
    "aliases": [
      "taobao.com",
      "tmall"
    ],
    "colorHex": "#FF5000",
    "group": "购物",
    "hasDark": true
  },
  {
    "id": "jd",
    "name": "京东",
    "aliases": [
      "jd.com",
      "jingdong"
    ],
    "colorHex": "#E1251B",
    "group": "购物",
    "hasDark": true
  },
  {
    "id": "bilibili",
    "name": "哔哩哔哩",
    "aliases": [
      "bili",
      "bilibili.com"
    ],
    "colorHex": "#FB7299",
    "group": "娱乐",
    "hasDark": true
  },
  {
    "id": "bytedance",
    "name": "字节跳动",
    "aliases": [
      "douyin",
      "tiktok",
      "volcengine",
      "feishu",
      "lark"
    ],
    "colorHex": "#161823",
    "group": "国内",
    "hasDark": true
  },
  {
    "id": "netease",
    "name": "网易",
    "aliases": [
      "163.com",
      "126.com",
      "netease.com"
    ],
    "colorHex": "#D43C33",
    "group": "国内",
    "hasDark": true
  },
  {
    "id": "xiaomi",
    "name": "小米",
    "aliases": [
      "mi.com",
      "miui",
      "hyperos"
    ],
    "colorHex": "#FF6900",
    "group": "国内",
    "hasDark": true
  },
  {
    "id": "weibo",
    "name": "微博",
    "aliases": [
      "sina",
      "weibo.com"
    ],
    "colorHex": "#E6162D",
    "group": "社交",
    "hasDark": true
  },
  {
    "id": "cloudflare",
    "name": "Cloudflare",
    "aliases": [
      "cloudflare.com",
      "cf"
    ],
    "colorHex": "#F38020",
    "group": "云服务",
    "hasDark": true
  },
  {
    "id": "aws",
    "name": "AWS",
    "aliases": [
      "amazon",
      "amazonaws",
      "aws.amazon"
    ],
    "colorHex": "#232F3E",
    "group": "云服务",
    "hasDark": true
  },
  {
    "id": "azure",
    "name": "Azure",
    "aliases": [
      "microsoft azure",
      "portal.azure"
    ],
    "colorHex": "#0078D4",
    "group": "云服务",
    "hasDark": true
  },
  {
    "id": "gcp",
    "name": "Google Cloud",
    "aliases": [
      "gcloud",
      "cloud.google"
    ],
    "colorHex": "#4285F4",
    "group": "云服务",
    "hasDark": true
  },
  {
    "id": "digitalocean",
    "name": "DigitalOcean",
    "aliases": [
      "do",
      "digitalocean.com"
    ],
    "colorHex": "#0080FF",
    "group": "云服务",
    "hasDark": true
  },
  {
    "id": "vercel",
    "name": "Vercel",
    "aliases": [
      "vercel.com",
      "zeit"
    ],
    "colorHex": "#111111",
    "group": "开发",
    "hasDark": true
  },
  {
    "id": "netlify",
    "name": "Netlify",
    "aliases": [
      "netlify.com"
    ],
    "colorHex": "#00C7B7",
    "group": "开发",
    "hasDark": true
  },
  {
    "id": "oracle",
    "name": "Oracle",
    "aliases": [
      "oci",
      "oracle.com"
    ],
    "colorHex": "#F80000",
    "group": "云服务",
    "hasDark": true
  },
  {
    "id": "docker",
    "name": "Docker",
    "aliases": [
      "docker.com",
      "dockerhub"
    ],
    "colorHex": "#2496ED",
    "group": "开发",
    "hasDark": true
  },
  {
    "id": "npm",
    "name": "npm",
    "aliases": [
      "npmjs",
      "npmjs.com"
    ],
    "colorHex": "#CB3837",
    "group": "开发",
    "hasDark": true
  },
  {
    "id": "pypi",
    "name": "PyPI",
    "aliases": [
      "python",
      "pypi.org"
    ],
    "colorHex": "#3775A9",
    "group": "开发",
    "hasDark": true
  },
  {
    "id": "openai",
    "name": "OpenAI",
    "aliases": [
      "chatgpt",
      "openai.com"
    ],
    "colorHex": "#101010",
    "group": "AI",
    "hasDark": true
  },
  {
    "id": "anthropic",
    "name": "Anthropic",
    "aliases": [
      "claude",
      "claude.ai"
    ],
    "colorHex": "#191919",
    "group": "AI",
    "hasDark": true
  },
  {
    "id": "discord",
    "name": "Discord",
    "aliases": [
      "discord.com",
      "discordapp"
    ],
    "colorHex": "#5865F2",
    "group": "社交",
    "hasDark": true
  },
  {
    "id": "telegram",
    "name": "Telegram",
    "aliases": [
      "t.me",
      "telegram.org"
    ],
    "colorHex": "#26A5E4",
    "group": "社交",
    "hasDark": true
  },
  {
    "id": "x",
    "name": "X (Twitter)",
    "aliases": [
      "twitter",
      "x.com"
    ],
    "colorHex": "#0F1419",
    "group": "社交",
    "hasDark": true
  },
  {
    "id": "facebook",
    "name": "Facebook",
    "aliases": [
      "meta",
      "fb.com",
      "facebook.com"
    ],
    "colorHex": "#1877F2",
    "group": "社交",
    "hasDark": true
  },
  {
    "id": "instagram",
    "name": "Instagram",
    "aliases": [
      "ig",
      "instagram.com"
    ],
    "colorHex": "#E4405F",
    "group": "社交",
    "hasDark": true
  },
  {
    "id": "reddit",
    "name": "Reddit",
    "aliases": [
      "reddit.com"
    ],
    "colorHex": "#FF4500",
    "group": "社交",
    "hasDark": true
  },
  {
    "id": "linkedin",
    "name": "LinkedIn",
    "aliases": [
      "linkedin.com"
    ],
    "colorHex": "#0A66C2",
    "group": "社交",
    "hasDark": true
  },
  {
    "id": "slack",
    "name": "Slack",
    "aliases": [
      "slack.com"
    ],
    "colorHex": "#4A154B",
    "group": "办公",
    "hasDark": true
  },
  {
    "id": "notion",
    "name": "Notion",
    "aliases": [
      "notion.so"
    ],
    "colorHex": "#191919",
    "group": "办公",
    "hasDark": true
  },
  {
    "id": "figma",
    "name": "Figma",
    "aliases": [
      "figma.com"
    ],
    "colorHex": "#F24E1E",
    "group": "办公",
    "hasDark": true
  },
  {
    "id": "steam",
    "name": "Steam",
    "aliases": [
      "steampowered",
      "valve"
    ],
    "colorHex": "#1B2838",
    "group": "游戏",
    "hasDark": true
  },
  {
    "id": "epic",
    "name": "Epic Games",
    "aliases": [
      "epicgames",
      "unreal"
    ],
    "colorHex": "#2A2A2A",
    "group": "游戏",
    "hasDark": true
  },
  {
    "id": "battlenet",
    "name": "Battle.net",
    "aliases": [
      "blizzard",
      "暴雪"
    ],
    "colorHex": "#00AEFF",
    "group": "游戏",
    "hasDark": true
  },
  {
    "id": "riot",
    "name": "Riot Games",
    "aliases": [
      "valorant",
      "lol",
      "riotgames"
    ],
    "colorHex": "#D13639",
    "group": "游戏",
    "hasDark": true
  },
  {
    "id": "ubisoft",
    "name": "Ubisoft",
    "aliases": [
      "uplay",
      "ubisoft.com"
    ],
    "colorHex": "#181818",
    "group": "游戏",
    "hasDark": true
  },
  {
    "id": "ea",
    "name": "EA",
    "aliases": [
      "electronic arts",
      "origin",
      "ea.com"
    ],
    "colorHex": "#1A1A1A",
    "group": "游戏",
    "hasDark": true
  },
  {
    "id": "nintendo",
    "name": "Nintendo",
    "aliases": [
      "任天堂",
      "nintendo.com"
    ],
    "colorHex": "#E60012",
    "group": "游戏",
    "hasDark": true
  },
  {
    "id": "playstation",
    "name": "PlayStation",
    "aliases": [
      "psn",
      "sony",
      "ps5"
    ],
    "colorHex": "#003791",
    "group": "游戏",
    "hasDark": true
  },
  {
    "id": "xbox",
    "name": "Xbox",
    "aliases": [
      "xbox live",
      "xbox.com"
    ],
    "colorHex": "#107C10",
    "group": "游戏",
    "hasDark": true
  },
  {
    "id": "paypal",
    "name": "PayPal",
    "aliases": [
      "paypal.com"
    ],
    "colorHex": "#003087",
    "group": "金融",
    "hasDark": true
  },
  {
    "id": "stripe",
    "name": "Stripe",
    "aliases": [
      "stripe.com"
    ],
    "colorHex": "#635BFF",
    "group": "金融",
    "hasDark": true
  },
  {
    "id": "binance",
    "name": "Binance",
    "aliases": [
      "币安",
      "binance.com"
    ],
    "colorHex": "#F0B90B",
    "group": "金融",
    "hasDark": true
  },
  {
    "id": "coinbase",
    "name": "Coinbase",
    "aliases": [
      "coinbase.com"
    ],
    "colorHex": "#0052FF",
    "group": "金融",
    "hasDark": true
  },
  {
    "id": "bitwarden",
    "name": "Bitwarden",
    "aliases": [
      "bitwarden.com",
      "vaultwarden"
    ],
    "colorHex": "#175DDC",
    "group": "安全",
    "hasDark": true
  }
];

const BY_ID = new Map(PROVIDERS.map(p => [p.id, p]));

export function getProviderById(id) {
  if (!id) return null;
  return BY_ID.get(String(id).toLowerCase()) || null;
}

export function matchProvider(issuer, account = '') {
  const hay = `${issuer || ''} ${account || ''}`.toLowerCase();
  if (!hay.trim()) return null;
  for (const p of PROVIDERS) {
    if (hay.includes(p.id) || hay.includes(p.name.toLowerCase())) return p;
    for (const alias of p.aliases) {
      if (hay.includes(alias.toLowerCase())) return p;
    }
  }
  return null;
}

export function getProviderIconUrl(iconType, iconValue, isDark = false) {
  if (iconType === 'url' && iconValue && /^https?:\/\//i.test(iconValue)) {
    return iconValue;
  }
  if (iconType === 'data' && iconValue && /^data:image\/(png|jpeg|webp|svg\+xml);base64,/i.test(iconValue)) {
    return iconValue;
  }
  const id = String(iconValue || '').toLowerCase().replace(/[^a-z0-9_-]/g, '');
  if (!id || !BY_ID.has(id)) return null;
  return isDark ? `/assets/providers/dark/${id}.svg` : `/assets/providers/${id}.svg`;
}
