const WORKER_URL = "https://searchdert-api.werewould4.workers.dev/search";
const PLATFORMS = [
    "GitHub", "Reddit", "Steam", "Twitch", "Instagram", "Roblox",
    "TikTok", "Spotify", "Pinterest", "Twitter/X", "SoundCloud",
    "DeviantArt", "Wattpad", "Venmo", "CashApp", "Telegram",
    "Medium", "Replit", "Scratch", "Wikipedia", "HackerNews",
    "Bandcamp", "Flipboard", "Dev.to", "YouTube", "Vimeo",
    "Patreon", "Linktree", "About.me", "guns.lol"
];

document.addEventListener("DOMContentLoaded", () => {
    // Reactive Background: Track Mouse
    document.addEventListener("mousemove", (e) => {
        document.body.style.setProperty("--mouse-x", `${e.clientX}px`);
        document.body.style.setProperty("--mouse-y", `${e.clientY}px`);
    });

    const platformList = document.getElementById("platform-list");
    const searchForm = document.getElementById("search-form");
    const usernameInput = document.getElementById("username-input");
    const searchBtn = document.getElementById("search-btn");
    const resultsContainer = document.getElementById("results-container");
    const statusMsg = document.getElementById("status-msg");
    const btnAll = document.getElementById("btn-all");
    const btnNone = document.getElementById("btn-none");
    const platformFilter = document.getElementById("platform-filter");

    // Initialize Checkboxes
    PLATFORMS.sort().forEach(p => {
        const label = document.createElement("label");
        label.className = "checkbox-label";
        label.innerHTML = `
            <input type="checkbox" value="${p}" checked>
            <span>${p}</span>
        `;
        platformList.appendChild(label);
    });

    // Platform Filter Logic
    platformFilter.addEventListener("input", (e) => {
        const term = e.target.value.toLowerCase();
        const labels = platformList.querySelectorAll(".checkbox-label");
        labels.forEach(label => {
            const text = label.textContent.toLowerCase();
            label.style.display = text.includes(term) ? "flex" : "none";
        });
    });

    // Select All/None
    btnAll.addEventListener("click", () => {
        const visibleCHECKBOXES = Array.from(platformList.querySelectorAll(".checkbox-label"))
            .filter(l => l.style.display !== "none")
            .map(l => l.querySelector("input"));

        visibleCHECKBOXES.forEach(cb => cb.checked = true);
    });

    // Deselect All matches current filter
    btnNone.addEventListener("click", () => {
        const visibleCHECKBOXES = Array.from(platformList.querySelectorAll(".checkbox-label"))
            .filter(l => l.style.display !== "none")
            .map(l => l.querySelector("input"));

        visibleCHECKBOXES.forEach(cb => cb.checked = false);
    });

    // Search Logic
    searchForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        const username = usernameInput.value.trim();
        if (!username) return;

        const selected = Array.from(document.querySelectorAll("input[type='checkbox']:checked"))
            .map(cb => cb.value);

        if (selected.length === 0) {
            alert("Please select at least one platform.");
            return;
        }

        // Reset UI
        searchBtn.disabled = true;
        searchBtn.textContent = "SEARCHING...";
        resultsContainer.innerHTML = "";
        statusMsg.textContent = "Scanning...";
        statusMsg.classList.remove("hidden");

        try {
            const params = new URLSearchParams({
                username: username,
                platforms: selected.join(",")
            });

            const res = await fetch(`${WORKER_URL}?${params.toString()}`);
            if (!res.ok) throw new Error("API Request Failed");

            const data = await res.json();

            statusMsg.classList.add("hidden");
            renderResults(data.results);

        } catch (err) {
            console.error(err);
            statusMsg.textContent = "Error occurred. Is the backend running?";
            statusMsg.style.color = "var(--error)";
        } finally {
            searchBtn.disabled = false;
            searchBtn.textContent = "SEARCH";
        }
    });

    function renderResults(results) {
        if (!results || results.length === 0) {
            resultsContainer.innerHTML = "<div class='status-msg'>No results found.</div>";
            return;
        }

        results.forEach(r => {
            const div = document.createElement("div");
            // Add status class directly to the card for styling
            const statusClass = r.exists ? "status-found" : (r.error ? "status-error" : "status-missing");
            div.className = `result-card ${statusClass}`;

            const badgeText = r.exists ? "FOUND" : (r.error ? "ERROR" : "MISSING");

            div.innerHTML = `
                <div class="card-header">
                    <span class="platform-name">${r.platform}</span>
                    <span class="badge">${badgeText}</span>
                </div>
                <div class="card-body">
                    <a href="${r.url}" target="_blank" class="result-link">${r.url}</a>
                </div>
            `;
            resultsContainer.appendChild(div);
        });
    }
});
