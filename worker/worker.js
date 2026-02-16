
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

async function smartFetch(url) {
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), CONFIG.TIMEOUT_MS);

    try {
        const res = await fetch(url, {
            method: "GET", // GET is more reliable than HEAD for limiting false negatives
            headers: {
                "User-Agent": getRandomAgent(),
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8",
                "Accept-Language": "en-US,en;q=0.5",
                "Referer": "https://www.google.com/" // Makes traffic look organic
            },
            signal: controller.signal
        });
        clearTimeout(timeoutId);
        return res;
    } catch (error) {
        clearTimeout(timeoutId);
        throw error;
    }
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
            // Reddit JSON API is much more reliable than HTML scraping
            const url = `https://www.reddit.com/user/${username}/about.json`;
            try {
                const res = await smartFetch(url);
                // If JSON returns data, user exists. 404 or {error: 404} means not found.
                if (res.status === 200) return { exists: true, url: `https://www.reddit.com/user/${username}/` };
            } catch { }
            return { exists: false, url: `https://www.reddit.com/user/${username}/` };
        }
    },
    {
        name: "Twitch",
        url: "https://twitch.tv/",
        check: async (username) => {
            const url = `https://m.twitch.tv/${username}`;
            const res = await smartFetch(url);
            return { exists: res.status === 200, url: `https://twitch.tv/${username}` };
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
            return { exists: !text.includes("The specified profile could not be found"), url };
        }
    },
    {
        name: "Roblox",
        url: "https://roblox.com/",
        check: async (username) => {
            // Roblox API is robust
            const api = `https://users.roblox.com/v1/users/search?keyword=${username}&limit=10`;
            const res = await smartFetch(api);
            const data = await res.json();
            const found = data.data && data.data.some(u => u.name.toLowerCase() === username.toLowerCase());
            const user = found ? data.data.find(u => u.name.toLowerCase() === username.toLowerCase()) : null;
            return {
                exists: !!found,
                url: found ? `https://www.roblox.com/users/${user.id}/profile` : `https://www.roblox.com/search/users?keyword=${username}`
            };
        }
    },
    {
        name: "TikTok",
        url: "https://tiktok.com/",
        check: async (username) => {
            // TikTok is aggressive with bot protection. 
            // We assume usage of the embed or mobile web view is slightly easier.
            const url = `https://www.tiktok.com/@${username}`;
            const res = await smartFetch(url);
            return { exists: res.status === 200, url };
        }
    },
    {
        name: "Instagram",
        url: "https://instagram.com/",
        check: async (username) => {
            const url = `https://www.instagram.com/${username}/`;
            const res = await smartFetch(url);
            return { exists: res.status === 200, url };
        }
    },
    {
        name: "Spotify",
        url: "https://open.spotify.com/",
        check: async (username) => {
            const url = `https://open.spotify.com/user/${username}`;
            const res = await smartFetch(url);
            return { exists: res.status === 200, url };
        }
    },
    {
        name: "Pinterest",
        url: "https://pinterest.com/",
        check: async (username) => {
            const url = `https://www.pinterest.com/${username}/`;
            const res = await smartFetch(url);
            return { exists: res.status === 200, url };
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
            // Syndication is the most open endpoint for Twitter
            const url = `https://syndication.twitter.com/srv/timeline-profile/screen-name/${username}`;
            try {
                const res = await smartFetch(url);
                return { exists: res.status === 200, url: `https://x.com/${username}` };
            } catch {
                return { exists: false, url: `https://x.com/${username}`, error: "Rate Limited" };
            }
        }
    }
];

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
            const username = url.searchParams.get("username");
            const platformsParam = url.searchParams.get("platforms");

            // SECURITY: Input Validation / Sanitization
            // prevents injection attacks and blocks invalid username formats
            if (!username || !/^[a-zA-Z0-9._-]{1,30}$/.test(username)) {
                return new Response(JSON.stringify({ error: "Invalid username format. Use letters, numbers, dots, dashes, or underscores." }), {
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

            return new Response(JSON.stringify({ results }), {
                headers: {
                    "Content-Type": "application/json",
                    "Cache-Control": `public, max-age=${CONFIG.CACHE_TTL}`,
                    ...corsHeaders
                }
            });
        }

        return new Response(JSON.stringify({ message: "SearchDert API Secured" }), {
            headers: { "Content-Type": "application/json", ...corsHeaders }
        });
    },
};
