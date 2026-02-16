/**
 * Advanced OSINT Search Worker
 * Security: Input Sanitization (Protects against Injection)
 * Logic: GET requests with Content Checks (Reduces False Negatives)
 */

const CONFIG = {
    TIMEOUT_MS: 5000,
    CACHE_TTL: 60,
    BATCH_SIZE: 5 // Reduced batch size to prevent rate-limit triggering
};

const USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
];

const getRandomAgent = () => USER_AGENTS[Math.floor(Math.random() * USER_AGENTS.length)];

// Enhanced Browser Headers
const BROWSER_HEADERS = {
    "Upgrade-Insecure-Requests": "1",
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0.0.0 Safari/537.36",
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7",
    "Accept-Encoding": "gzip, deflate, br",
    "Accept-Language": "en-US,en;q=0.9",
    "Sec-Fetch-Dest": "document",
    "Sec-Fetch-Mode": "navigate",
    "Sec-Fetch-Site": "none",
    "Sec-Fetch-User": "?1",
    "Cache-Control": "max-age=0"
};

// WAF/Bot Detection Signatures (Credits: Sherlock Project)
const WAF_HIT_MSGS = [
    'challenge-running', // Cloudflare
    'challenge-error-text', // Cloudflare
    'AwsWafIntegration', // AWS WAF
    'perimeterxIdentifiers', // PerimeterX
    'cloudflare-nginx',
    'why_captcha'
];

async function smartFetch(url) {
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), CONFIG.TIMEOUT_MS);

    try {
        const res = await fetch(url, {
            method: "GET",
            headers: {
                ...BROWSER_HEADERS,
                "User-Agent": getRandomAgent(), // Specific rotation
                "Referer": new URL(url).origin + "/" // Self-referer often helps
            },
            redirect: "follow",
            signal: controller.signal
        });
        clearTimeout(timeoutId);

        // Check for WAF blocks specifically
        if (res.status === 403 || res.status === 429) {
            // Clone to read text without consuming original body if needed later (though we return res)
            // Actually, we need to read it to check WAF. 
            // BUT, if we read it here, we must create a new Response to return, or just throw WAF error.
            // Let's just return res, but the CALLER should check for WAF signatures if status is suspicious.
            // OR we can do a quick check here if we are willing to consume body.
            // For now, let's keep it simple and just return res. The individual checks do the verify.
            // Wait, to be "smart", we should check WAF here.
            // Let's attach a "waf" property? No, Response is standard.
            // We'll leave specific WAF checking to the platform logic or a helper.
            return res;
        }

        return res;
    } catch (error) {
        clearTimeout(timeoutId);
        throw error;
    }
}

// Helper to check for WAF signatures in text
function isWafBlocked(text) {
    return WAF_HIT_MSGS.some(msg => text.includes(msg));
}

const PLATFORMS = [
    {
        name: "GitHub",
        url: "https://github.com/",
        check: async (username) => {
            const url = `https://github.com/${username}`;
            const res = await smartFetch(url);
            return { exists: res.status === 200, url };
        }
    },
    {
        name: "Reddit",
        url: "https://reddit.com/",
        check: async (username) => {
            const url = `https://www.reddit.com/user/${username}/about.json`;
            try {
                const res = await smartFetch(url);
                if (res.status === 200) return { exists: true, url: `https://www.reddit.com/user/${username}/` };
            } catch { }
            return { exists: false, url: `https://www.reddit.com/user/${username}/` };
        }
    },
    {
        name: "Twitch",
        url: "https://twitch.tv/",
        check: async (username) => {
            // Mobile endpoint is lighter
            const url = `https://m.twitch.tv/${username}`;
            const res = await smartFetch(url);
            if (res.status !== 200) return { exists: false, url: `https://twitch.tv/${username}` };

            const text = await res.text();
            if (isWafBlocked(text)) return { exists: false, url, error: "WAF Blocked" };
            // Expanded checks for "cam" or other short names that might return generic pages
            // "channel-header" usually exists on mobile profiles
            const exists = text.includes(`"name":"${username}"`) || text.includes(`content="${username}`) || text.includes("channel-header");
            return { exists, url: `https://twitch.tv/${username}` };
        }
    },
    {
        name: "Steam",
        url: "https://steamcommunity.com/",
        check: async (username) => {
            const url = `https://steamcommunity.com/id/${username}`;
            const res = await smartFetch(url);
            if (res.status !== 200) return { exists: false, url };
            const text = await res.text();
            if (isWafBlocked(text)) return { exists: false, url, error: "WAF Blocked" };
            return { exists: !text.includes("The specified profile could not be found"), url };
        }
    },
    {
        name: "Roblox",
        url: "https://roblox.com/",
        check: async (username) => {
            // Strict Username Check API - solves "cam" search issue
            try {
                const api = "https://users.roblox.com/v1/usernames/users";
                const res = await fetch(api, {
                    method: "POST",
                    headers: {
                        "Content-Type": "application/json",
                        "User-Agent": getRandomAgent()
                    },
                    body: JSON.stringify({
                        usernames: [username],
                        excludeBannedUsers: false
                    })
                });
                const data = await res.json();
                if (data.data && data.data.length > 0) {
                    // Exact match found
                    const user = data.data[0];
                    return { exists: true, url: `https://www.roblox.com/users/${user.id}/profile` };
                }
                return { exists: false, url: `https://www.roblox.com/search/users?keyword=${username}` };
            } catch {
                return { exists: false, url: "", error: "API Error" };
            }
        }
    },
    {
        name: "TikTok",
        url: "https://tiktok.com/",
        check: async (username) => {
            const url = `https://www.tiktok.com/@${username}`;
            const res = await smartFetch(url);
            if (res.status !== 200) return { exists: false, url };
            return { exists: true, url };
        }
    },
    {
        name: "Instagram",
        url: "https://instagram.com/",
        check: async (username) => {
            const url = `https://www.instagram.com/${username}/`;
            const res = await smartFetch(url);
            if (res.status !== 200) return { exists: false, url };
            const text = await res.text();
            if (isWafBlocked(text)) return { exists: false, url, error: "WAF Blocked" };

            if (text.includes("<title>Instagram</title>")) return { exists: false, url, error: "Login Wall" };
            if (text.includes("Page Not Found")) return { exists: false, url };

            // "mainProfileCard" or specific metadata usually indicates a real profile
            const exists = text.includes(`content="Instagram photos and videos"`) || text.includes(`@${username}`) || text.includes("mainProfileCard");
            return { exists, url };
        }
    },
    {
        name: "Spotify",
        url: "https://open.spotify.com/",
        check: async (username) => {
            const url = `https://open.spotify.com/user/${username}`;
            const res = await smartFetch(url);
            if (res.status !== 200) return { exists: false, url };
            const text = await res.text();
            if (isWafBlocked(text)) return { exists: false, url, error: "WAF Blocked" };
            if (text.includes("Page not found") || text.includes("Something went wrong")) return { exists: false, url };
            return { exists: true, url };
        }
    },
    {
        name: "Pinterest",
        url: "https://pinterest.com/",
        check: async (username) => {
            const url = `https://www.pinterest.com/${username}/`;
            const res = await smartFetch(url);
            if (res.status !== 200) return { exists: false, url };
            const text = await res.text();
            if (isWafBlocked(text)) return { exists: false, url, error: "WAF Blocked" };

            // Check for profile type
            const exists = text.includes('property="og:type" content="profile"') || text.includes(`"username":"${username}"`);
            return { exists, url };
        }
    },
    {
        name: "SoundCloud",
        url: "https://soundcloud.com/",
        check: async (username) => {
            const url = `https://soundcloud.com/${username}`;
            const res = await smartFetch(url);
            return { exists: res.status === 200, url };
        }
    },
    {
        name: "Dev.to",
        url: "https://dev.to/",
        check: async (username) => {
            const url = `https://dev.to/${username}`;
            const res = await smartFetch(url);
            return { exists: res.status === 200, url };
        }
    },
    {
        name: "Twitter/X",
        url: "https://x.com/",
        check: async (username) => {
            const url = `https://syndication.twitter.com/srv/timeline-profile/screen-name/${username}`;
            try {
                const res = await smartFetch(url);
                if (res.status === 404) return { exists: false, url: `https://x.com/${username}` };
                if (res.status !== 200) return { exists: false, url: `https://x.com/${username}` };

                const text = await res.text();
                if (isWafBlocked(text)) return { exists: false, url: `https://x.com/${username}`, error: "WAF Blocked" };
                if (text.length < 100) return { exists: false, url: `https://x.com/${username}` };

                return { exists: true, url: `https://x.com/${username}` };
            } catch {
                return { exists: false, url: `https://x.com/${username}`, error: "Rate Limited" };
            }
        }
    },
    {
        name: "YouTube",
        url: "https://youtube.com/",
        check: async (username) => {
            const url = `https://www.youtube.com/@${username}`;
            const res = await smartFetch(url);
            if (res.status !== 200) return { exists: false, url };
            const text = await res.text();
            if (isWafBlocked(text)) return { exists: false, url, error: "WAF Blocked" };
            // YouTube 404 detection
            if (text.includes("404 Not Found") || text.includes("This page isn't available")) return { exists: false, url };
            return { exists: true, url };
        }
    },
    {
        name: "Vimeo",
        url: "https://vimeo.com/",
        check: async (username) => {
            const url = `https://vimeo.com/${username}`;
            const res = await smartFetch(url);
            if (res.status !== 200) return { exists: false, url };
            return { exists: true, url };
        }
    },
    {
        name: "Patreon",
        url: "https://patreon.com/",
        check: async (username) => {
            const url = `https://www.patreon.com/${username}`;
            const res = await smartFetch(url);
            if (res.status !== 200) return { exists: false, url };
            const text = await res.text();
            if (text.includes("This page could not be found")) return { exists: false, url };
            return { exists: true, url };
        }
    },
    {
        name: "Linktree",
        url: "https://linktr.ee/",
        check: async (username) => {
            const url = `https://linktr.ee/${username}`;
            const res = await smartFetch(url);
            if (res.status !== 200) return { exists: false, url };
            const text = await res.text();
            if (text.includes("The page you’re looking for doesn’t exist")) return { exists: false, url };
            return { exists: true, url };
        }
    },
    {
        name: "About.me",
        url: "https://about.me/",
        check: async (username) => {
            const url = `https://about.me/${username}`;
            const res = await smartFetch(url);
            return { exists: res.status === 200, url };
        }
    },
    {
        name: "TikTok",
        url: "https://www.tiktok.com/@{}",
        check: async (username) => {
            const url = `https://www.tiktok.com/@${username}`;
            const res = await smartFetch(url);
            if (res.status === 404) return { exists: false, url };
            const text = await res.text();
            if (isWafBlocked(text)) return { exists: false, url, error: "WAF Blocked" };
            if (text.includes("Couldn't find this account")) return { exists: false, url };
            return { exists: res.status === 200, url };
        }
    },
    {
        name: "Spotify",
        url: "https://open.spotify.com/user/{}",
        check: async (username) => {
            const url = `https://open.spotify.com/user/${username}`;
            const res = await smartFetch(url);
            if (res.status === 404) return { exists: false, url };
            // Spotify often redirects to /search on fail, or 404s.
            if (res.url.includes("/search")) return { exists: false, url };
            return { exists: res.status === 200, url };
        }
    },
    {
        name: "SoundCloud",
        url: "https://soundcloud.com/{}",
        check: async (username) => {
            const url = `https://soundcloud.com/${username}`;
            const res = await smartFetch(url);
            if (res.status === 404) return { exists: false, url };
            return { exists: res.status === 200, url };
        }
    },
    {
        name: "DeviantArt",
        url: "https://www.deviantart.com/{}",
        check: async (username) => {
            const url = `https://www.deviantart.com/${username}`;
            const res = await smartFetch(url);
            if (res.status === 404) return { exists: false, url };
            if (res.status >= 500) return { exists: false, url, error: "Server Error" };
            // DeviantArt specific check
            const text = await res.text();
            if (isWafBlocked(text)) return { exists: false, url, error: "WAF Blocked" };
            if (text.includes("Deactivated Account")) return { exists: false, url };
            return { exists: res.status === 200, url };
        }
    },
    {
        name: "Wattpad",
        url: "https://www.wattpad.com/user/{}",
        check: async (username) => {
            const url = `https://www.wattpad.com/user/${username}`;
            const res = await smartFetch(url);
            if (res.status === 404) return { exists: false, url };
            return { exists: res.status === 200, url };
        }
    },
    {
        name: "Venmo",
        url: "https://account.venmo.com/u/{}",
        check: async (username) => {
            const url = `https://account.venmo.com/u/${username}`;
            const res = await smartFetch(url);
            if (res.status === 404) return { exists: false, url };
            return { exists: res.status === 200, url };
        }
    },
    {
        name: "CashApp",
        url: "https://cash.app/${}",
        check: async (username) => {
            const url = `https://cash.app/$${username}`;
            const res = await smartFetch(url);
            if (res.status === 404) return { exists: false, url };
            return { exists: res.status === 200, url };
        }
    },
    {
        name: "Telegram",
        url: "https://t.me/{}",
        check: async (username) => {
            const url = `https://t.me/${username}`;
            const res = await smartFetch(url);
            const text = await res.text();
            // Telegram returns 200 OK even for non-existent users, but with specific text
            if (text.includes('<div class="tgme_page_title">') && !text.includes('If you have <strong>Telegram</strong>, you can contact <a href="tg://resolve?domain=')) {
                if (text.includes('<div class="tgme_page_extra">') && text.includes("subscribers")) return { exists: true, url }; // Channel
                if (text.includes('<div class="tgme_page_title">') && text.includes(username)) return { exists: true, url }; // User
            }
            if (text.includes('<div class="tgme_page_description">') || text.includes('<div class="tgme_page_extra">')) {
                return { exists: true, url };
            }
            return { exists: false, url };
        }
    },
    {
        name: "Medium",
        url: "https://medium.com/@{}",
        check: async (username) => {
            const url = `https://medium.com/@${username}`;
            const res = await smartFetch(url);
            if (res.status === 404) return { exists: false, url };
            return { exists: res.status === 200, url };
        }
    },
    {
        name: "Replit",
        url: "https://replit.com/@{}",
        check: async (username) => {
            const url = `https://replit.com/@${username}`;
            const res = await smartFetch(url);
            if (res.status === 404) return { exists: false, url };
            return { exists: res.status === 200, url };
        }
    },
    {
        name: "Scratch",
        url: "https://scratch.mit.edu/users/{}",
        check: async (username) => {
            const url = `https://scratch.mit.edu/users/${username}`;
            const res = await smartFetch(url);
            if (res.status === 404) return { exists: false, url };
            return { exists: res.status === 200, url };
        }
    },
    {
        name: "Wikipedia",
        url: "https://en.wikipedia.org/wiki/User:{}",
        check: async (username) => {
            const url = `https://en.wikipedia.org/wiki/User:${username}`;
            const res = await smartFetch(url);
            if (res.status === 404) return { exists: false, url };
            return { exists: res.status === 200, url };
        }
    },
    {
        name: "HackerNews",
        url: "https://news.ycombinator.com/user?id={}",
        check: async (username) => {
            const url = `https://news.ycombinator.com/user?id=${username}`;
            const res = await smartFetch(url);
            const text = await res.text();
            if (text.includes("No such user")) return { exists: false, url };
            return { exists: res.status === 200, url };
        }
    },
    {
        name: "Bandcamp",
        url: "https://bandcamp.com/{}",
        check: async (username) => {
            const url = `https://bandcamp.com/${username}`;
            const res = await smartFetch(url);
            if (res.status === 404) return { exists: false, url };
            return { exists: res.status === 200, url };
        }
    },
    {
        name: "Flipboard",
        url: "https://flipboard.com/@{}",
        check: async (username) => {
            const url = `https://flipboard.com/@${username}`;
            const res = await smartFetch(url);
            if (res.status === 404) return { exists: false, url };
            return { exists: res.status === 200, url };
        }
    },
    {
        name: "guns.lol",
        url: "https://guns.lol/",
        check: async (username) => {
            const url = `https://guns.lol/${username}`;
            try {
                const res = await smartFetch(url);
                if (res.status === 404) return { exists: false, url };

                // If blocked, assume protected and let user check manually (marked as Error/Protected)
                if (res.status === 403 || res.status === 401 || res.status === 503) {
                    return { exists: false, url, error: "Protected" };
                }

                const text = await res.text();
                if (isWafBlocked(text)) return { exists: false, url, error: "WAF Blocked" };
                // Guns.lol specific 404 content
                if (text.includes("Claim this username") || text.includes("Username not found")) return { exists: false, url };
                return { exists: true, url };
            } catch {
                return { exists: false, url, error: "Error" };
            }
        }
    }
];

// Simple In-Memory Rate Limiter (Note: Per-Worker-Instance)
const RATE_LIMIT_MAP = new Map();
const RATE_LIMIT_WINDOW = 3000; // 3 seconds

export default {
    async fetch(request, env, ctx) {
        const corsHeaders = {
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Allow-Methods": "GET, HEAD, POST, OPTIONS",
            "Access-Control-Allow-Headers": "Content-Type",
        };

        if (request.method === "OPTIONS") {
            return new Response(null, { headers: corsHeaders });
        }

        const url = new URL(request.url);

        if (url.pathname === "/search" || (url.pathname === "/" && url.searchParams.has("username"))) {
            // RATE LIMIT CHECK
            const ip = request.headers.get("CF-Connecting-IP") || "unknown";
            const now = Date.now();
            const lastRequest = RATE_LIMIT_MAP.get(ip) || 0;

            if (now - lastRequest < RATE_LIMIT_WINDOW) {
                return new Response(JSON.stringify({ error: "Rate limit exceeded. Please wait 3 seconds." }, null, 2), {
                    status: 429,
                    headers: { "Content-Type": "application/json", ...corsHeaders }
                });
            }
            RATE_LIMIT_MAP.set(ip, now);

            const username = url.searchParams.get("username");
            const platformsParam = url.searchParams.get("platforms");

            // SECURITY: Input Validation / Sanitization
            // prevents injection attacks and blocks invalid username formats
            if (!username || !/^[a-zA-Z0-9._-]{1,30}$/.test(username)) {
                return new Response(JSON.stringify({ error: "Invalid username format. Use letters, numbers, dots, dashes, or underscores." }, null, 2), {
                    status: 400,
                    headers: { "Content-Type": "application/json", ...corsHeaders }
                });
            }

            let targetPlatforms = PLATFORMS;
            if (platformsParam) {
                const selectedNames = platformsParam.split(",").map(n => n.toLowerCase().trim());
                if (selectedNames.length > 0 && selectedNames[0] !== "") {
                    targetPlatforms = PLATFORMS.filter(p => selectedNames.includes(p.name.toLowerCase()));
                }
            }

            const results = [];
            // Process in batches
            for (let i = 0; i < targetPlatforms.length; i += CONFIG.BATCH_SIZE) {
                const batch = targetPlatforms.slice(i, i + CONFIG.BATCH_SIZE);
                const batchResults = await Promise.all(
                    batch.map(async (platform) => {
                        try {
                            // Jitter delay for organic behavior
                            await new Promise(r => setTimeout(r, Math.random() * 300));
                            const result = await platform.check(username);
                            return { platform: platform.name, ...result };
                        } catch (err) {
                            return { platform: platform.name, exists: false, url: "", error: "Timeout/Error" };
                        }
                    })
                );
                results.push(...batchResults);
            }

            return new Response(JSON.stringify({ results }, null, 2), {
                headers: {
                    "Content-Type": "application/json",
                    "Cache-Control": `public, max-age=${CONFIG.CACHE_TTL}`,
                    ...corsHeaders
                }
            });
        }

        return new Response(JSON.stringify({ message: "SearchDert API Secured" }, null, 2), {
            headers: { "Content-Type": "application/json", ...corsHeaders }
        });
    },
};
