
/**
 * Advanced OSINT Search Worker
 * Features:
 * - Request Timeouts (prevents hanging)
 * - User-Agent Rotation (avoids basic blocking)
 * - Response Caching (CDN/Browser level)
 * - Batch Processing (concurrency control)
 * - Error Classification
 */

const CONFIG = {
    TIMEOUT_MS: 4500, // 4.5s max per request
    CACHE_TTL: 60,    // Cache results for 60 seconds
    BATCH_SIZE: 10    // Requests to run in parallel
};

// Realistic User Agents to rotate
const USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Safari/605.1.15",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:109.0) Gecko/20100101 Firefox/121.0"
];

const getRandomAgent = () => USER_AGENTS[Math.floor(Math.random() * USER_AGENTS.length)];

// Helper: Fetch with timeout and UA rotation
async function smartFetch(url, method = "GET") {
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), CONFIG.TIMEOUT_MS);

    try {
        const res = await fetch(url, {
            method,
            headers: {
                "User-Agent": getRandomAgent(),
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                "Accept-Language": "en-US,en;q=0.5"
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

// Platform Definitions
const PLATFORMS = [
    {
        name: "GitHub",
        url: "https://github.com/",
        category: "coding",
        check: async (username) => {
            const res = await smartFetch(`https://github.com/${username}`);
            return { exists: res.status === 200, url: `https://github.com/${username}` };
        }
    },
    {
        name: "Reddit",
        url: "https://reddit.com/",
        category: "social",
        check: async (username) => {
            // Reddit often buckets, but 200 vs 404 on /user/ works mostly
            const res = await smartFetch(`https://www.reddit.com/user/${username}/`);
            return { exists: res.status === 200, url: `https://www.reddit.com/user/${username}/` };
        }
    },
    {
        name: "Twitch",
        url: "https://twitch.tv/",
        category: "gaming",
        check: async (username) => {
            const res = await smartFetch(`https://m.twitch.tv/${username}`);
            return { exists: res.status === 200, url: `https://twitch.tv/${username}` };
        }
    },
    {
        name: "Steam",
        url: "https://steamcommunity.com/",
        category: "gaming",
        check: async (username) => {
            const target = `https://steamcommunity.com/id/${username}`;
            const res = await smartFetch(target);
            if (res.status !== 200) return { exists: false, url: target };

            // Steam returns 200 even for custom 404 pages sometimes, check body text
            const text = await res.text();
            const exists = !text.includes("The specified profile could not be found");
            return { exists, url: target };
        }
    },
    {
        name: "Instagram",
        url: "https://instagram.com/",
        category: "social",
        check: async (username) => {
            const target = `https://www.instagram.com/${username}/`;
            const res = await smartFetch(target);
            return { exists: res.status === 200, url: target };
        }
    },
    {
        name: "Twitter/X",
        url: "https://x.com/",
        category: "social",
        check: async (username) => {
            // Twitter makes it hard. We check Nitter or similar if available, 
            // OR just check status. Often returns 200 for everything on main site due to SPA.
            // For efficiency in this demo, we'll try a nitter instance or fallback to generic check.
            // Nitter often ratelimits. We will try a generic fetch but mark as "Potential" if unsure.
            // NOTE: Twitter scraping is extremely difficult without API. 
            // We will try the Syndication URL which is often more open.
            const target = `https://syndication.twitter.com/srv/timeline-profile/screen-name/${username}`;
            try {
                const res = await smartFetch(target);
                return { exists: res.status === 200, url: `https://x.com/${username}` };
            } catch {
                return { exists: false, url: `https://x.com/${username}`, error: "Rate Limited" };
            }
        }
    },
    {
        name: "SoundCloud",
        url: "https://soundcloud.com/",
        category: "creative",
        check: async (username) => {
            const target = `https://soundcloud.com/${username}`;
            const res = await smartFetch(target);
            return { exists: res.status === 200, url: target };
        }
    },
    {
        name: "Dev.to",
        url: "https://dev.to/",
        category: "coding",
        check: async (username) => {
            const target = `https://dev.to/${username}`;
            const res = await smartFetch(target);
            return { exists: res.status === 200, url: target };
        }
    },
    {
        name: "Roblox",
        url: "https://www.roblox.com/",
        category: "gaming",
        check: async (username) => {
            // Use Roblox Public API for accuracy
            const api = `https://users.roblox.com/v1/users/search?keyword=${username}&limit=10`;
            try {
                const res = await smartFetch(api);
                const data = await res.json();
                // Check if any user in results matches exact username (case-insensitive)
                const exists = data.data && data.data.some(u => u.name.toLowerCase() === username.toLowerCase());
                // If found, link to profile. API returns ID, so we need that for the link ideally, 
                // but we can link to the user search or try to find the ID.
                // For simplicity, if found, we construct a profile link using the FIRST match's ID if possible.
                if (exists) {
                    const user = data.data.find(u => u.name.toLowerCase() === username.toLowerCase());
                    return { exists: true, url: `https://www.roblox.com/users/${user.id}/profile` };
                }
                return { exists: false, url: `https://www.roblox.com/search/users?keyword=${username}` };
            } catch {
                return { exists: false, url: `https://www.roblox.com/`, error: "Error" };
            }
        }
    },
    {
        name: "TikTok",
        url: "https://tiktok.com/",
        category: "social",
        check: async (username) => {
            const target = `https://www.tiktok.com/@${username}`;
            const res = await smartFetch(target);
            return { exists: res.status === 200, url: target };
        }
    },
    {
        name: "Spotify",
        url: "https://open.spotify.com/",
        category: "creative",
        check: async (username) => {
            const target = `https://open.spotify.com/user/${username}`;
            const res = await smartFetch(target);
            return { exists: res.status === 200, url: target };
        }
    },
    {
        name: "Pinterest",
        url: "https://pinterest.com/",
        category: "social",
        check: async (username) => {
            const target = `https://www.pinterest.com/${username}/`;
            const res = await smartFetch(target);
            return { exists: res.status === 200, url: target };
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

        if (url.pathname === "/search") {
            const username = url.searchParams.get("username");
            const platformsParam = url.searchParams.get("platforms");

            if (!username) {
                return new Response(JSON.stringify({ error: "Username is required" }), {
                    status: 400,
                    headers: { "Content-Type": "application/json", ...corsHeaders }
                });
            }

            // Filter Platforms
            let targetPlatforms = PLATFORMS;
            if (platformsParam) {
                const selectedNames = platformsParam.split(",").map(n => n.toLowerCase().trim());
                if (selectedNames.length > 0 && selectedNames[0] !== "") {
                    targetPlatforms = PLATFORMS.filter(p => selectedNames.includes(p.name.toLowerCase()));
                }
            }

            // Execution Logic
            const results = [];

            // Process in batches to control concurrency
            for (let i = 0; i < targetPlatforms.length; i += CONFIG.BATCH_SIZE) {
                const batch = targetPlatforms.slice(i, i + CONFIG.BATCH_SIZE);
                const batchResults = await Promise.all(
                    batch.map(async (platform) => {
                        try {
                            // Add a small random delay to avoid burst detection
                            await new Promise(r => setTimeout(r, Math.random() * 500));
                            const result = await platform.check(username);
                            return { platform: platform.name, ...result };
                        } catch (err) {
                            return {
                                platform: platform.name,
                                exists: false,
                                url: platform.url,
                                error: err.name === 'AbortError' ? "Timeout" : "Error"
                            };
                        }
                    })
                );
                results.push(...batchResults);
            }

            return new Response(JSON.stringify({ results, meta: { count: results.length } }), {
                headers: {
                    "Content-Type": "application/json",
                    "Cache-Control": `public, max-age=${CONFIG.CACHE_TTL}`, // Client-side caching
                    ...corsHeaders
                }
            });
        }

        return new Response(JSON.stringify({
            msg: "SearchDert API v2 (Optimized)",
            usage: "/search?username=..."
        }), {
            headers: { "Content-Type": "application/json", ...corsHeaders }
        });
    },
};
