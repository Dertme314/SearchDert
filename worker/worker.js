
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
            // Twitch returns 200 for 404s on mobile. Check for specific meta tag that indicates a valid channel.
            // Valid channels usually have an og:description or similar.
            // Setup: If 200, check content.
            if (res.status !== 200) return { exists: false, url: `https://twitch.tv/${username}` };

            const text = await res.text();
            // "twitch.tv" in title or schema often indicates generic page if specific logic fails.
            // Better detection: Search for "channel-header__user" or specific script data.
            // Simple fallback: If text contains "content=\"Twitch\"", it might be the home page if redirected.
            // Only mark found if we find the username in the title or unique ID.
            const exists = text.includes(`"name":"${username}"`) || text.includes(`content="${username}`);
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
            if (res.status !== 200) return { exists: false, url };
            // TikTok can be tricky. Status 200 is usually good, but check for "not found" text just in case.
            // const text = await res.text();
            // if (text.includes("Couldn't find this account")) return { exists: false, url };
            return { exists: true, url };
        }
    },
    {
        name: "Instagram",
        url: "https://instagram.com/",
        check: async (username) => {
            const url = `https://www.instagram.com/${username}/`;
            const res = await smartFetch(url);
            // Instagram returns 200 for Login Page (False Positive).
            // If it redirects to login, the URL will change or content will have "Log In".
            // BUT strict fetch might not show URL change if handled internally.
            if (res.status !== 200) return { exists: false, url };

            const text = await res.text();
            // If title says "Login", it's a redirect (fail/protected).
            // If title says "Page Not Found", it's a 404.
            if (text.includes("<title>Instagram</title>")) return { exists: false, url, error: "Login Wall" };
            if (text.includes("Page Not Found")) return { exists: false, url };

            // If we get here, it might be a profile IF we are lucky, but usually IG blocks bots.
            // We often get a login wall. To define "False Negative" (User says "Opposite"), 
            // maybe they exist but we say missing? 
            // If we hit login wall, we can't know. Mark as "Error" or "Potentially Found"?
            // Let's mark as Found ONLY if we see specific metadata.
            const exists = text.includes(`content="Instagram photos and videos"`) || text.includes(`@${username}`);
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
            // Spotify redirects 404 to a generic page or error page with 200 OK sometimes?
            // Look for "Page not found" or "error"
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
            // Pinterest generic home page check
            if (text.includes(`<meta name="pinterest-app:app_name" content="Pinterest" />`) && !text.includes(`@${username}`)) {
                // If it's just the generic home page without user specific data, it's a redirect/404
                // Hard to distinguish without deeper parsing.
                // Check for specific profile meta
            }
            // "input class" often indicates login/signup flow (missing user)
            // Verified users usually have <meta property="og:type" content="profile" />
            const exists = text.includes('property="og:type" content="profile"');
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
                // Syndication returns 404 if user doesn't exist
                if (res.status === 404) return { exists: false, url: `https://x.com/${username}` };
                if (res.status !== 200) return { exists: false, url: `https://x.com/${username}` };

                // Double check content just in case
                const text = await res.text();
                // Empty body or specific error?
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
        name: "guns.lol",
        url: "https://guns.lol/",
        check: async (username) => {
            const url = `https://guns.lol/${username}`;
            const res = await smartFetch(url);
            if (res.status !== 200) return { exists: false, url };
            const text = await res.text();
            // Bio sites often have a specific 404 text or redirect.
            if (text.includes("Page not found") || text.includes("Username not found")) return { exists: false, url };
            return { exists: true, url };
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
                return new Response(JSON.stringify({ error: "Rate limit exceeded. Please wait 3 seconds." }), {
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
