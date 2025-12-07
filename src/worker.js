// src/worker.js

const SESSION_COOKIE_NAME = "sid";

// Rate limit configuration
const RATE_LIMITS = {
  login: { max: 5, windowSeconds: 60 },      // 5 login attempts / minute
  shorten: { max: 30, windowSeconds: 60 },   // 30 shortens / minute / IP
};

// ---------- Main handler ----------

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const path = url.pathname;

    try {
      // Dashboard / login
      if (path === "/" && request.method === "GET") {
        const session = await getSession(request, env);
        if (!session) return withSecurityHeaders(renderLoginPage());
        return withSecurityHeaders(renderDashboardPage(url));
      }

      // Per-link details page: /link/:code
      if (path.startsWith("/link/") && request.method === "GET") {
        const session = await getSession(request, env);
        if (!session) return withSecurityHeaders(renderLoginPage());
        const code = path.replace("/link/", "");
        return withSecurityHeaders(renderLinkDetailPage(url, code));
      }

      // Auth
      if (path === "/login" && request.method === "POST") {
        const res = await handleLogin(request, env);
        return withSecurityHeaders(res);
      }

      if (path === "/logout" && request.method === "POST") {
        const res = handleLogout();
        return withSecurityHeaders(res);
      }

      // API: shorten
      if (path === "/api/shorten" && request.method === "POST") {
        const session = await getSession(request, env);
        if (!session) return withSecurityHeaders(json({ error: "Unauthorized" }, 401));

        const clientId = getClientId(request);
        const allowed = await checkRateLimit(env, "shorten", clientId);
        if (!allowed) {
          return withSecurityHeaders(json({ error: "Rate limit exceeded. Try again later." }, 429));
        }

        const res = await handleShorten(request, env, url);
        return withSecurityHeaders(res);
      }

      // API: stats for one link
      if (path.startsWith("/api/stats/") && request.method === "GET") {
        const session = await getSession(request, env);
        if (!session) return withSecurityHeaders(json({ error: "Unauthorized" }, 401));
        const code = path.replace("/api/stats/", "");
        const res = await handleStats(code, env);
        return withSecurityHeaders(res);
      }

      // API: list of links
      if (path === "/api/list" && request.method === "GET") {
        const session = await getSession(request, env);
        if (!session) return withSecurityHeaders(json({ error: "Unauthorized" }, 401));
        const res = await handleList(env);
        return withSecurityHeaders(res);
      }

      // API: delete link
      if (path === "/api/delete" && request.method === "POST") {
        const session = await getSession(request, env);
        if (!session) return withSecurityHeaders(json({ error: "Unauthorized" }, 401));
        const res = await handleDelete(request, env);
        return withSecurityHeaders(res);
      }

      // Redirect handler: /:code
      if (path.length > 1 && request.method === "GET") {
        const code = path.slice(1);
        const res = await handleRedirect(code, env, ctx);
        return withSecurityHeaders(res);
      }

      return withSecurityHeaders(new Response("Not found", { status: 404 }));
    } catch (err) {
      console.error("Worker error:", err);
      return withSecurityHeaders(new Response("Internal Server Error", { status: 500 }));
    }
  },
};

// ---------- Common helpers ----------

function json(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8" },
  });
}

function getClientId(request) {
  return (
    request.headers.get("CF-Connecting-IP") ||
    (request.headers.get("X-Forwarded-For") || "").split(",")[0].trim() ||
    "unknown"
  );
}

async function checkRateLimit(env, type, clientId) {
  const cfg = RATE_LIMITS[type];
  if (!cfg) return true;

  const { max, windowSeconds } = cfg;
  const bucket = Math.floor(Date.now() / (windowSeconds * 1000));
  const key = `rl:${type}:${clientId}:${bucket}`;

  const currentRaw = await env.LINKS_KV.get(key);
  const current = parseInt(currentRaw || "0", 10);

  if (current >= max) return false;

  await env.LINKS_KV.put(key, String(current + 1), {
    expirationTtl: windowSeconds,
  });

  return true;
}

// Add some basic security headers to all responses
function withSecurityHeaders(response) {
  const headers = new Headers(response.headers);

  headers.set("X-Frame-Options", "DENY");
  headers.set("X-Content-Type-Options", "nosniff");
  headers.set("Referrer-Policy", "strict-origin-when-cross-origin");
  headers.set(
    "Content-Security-Policy",
    // NOTE: 'unsafe-inline' added to script-src so our inline dashboard JS works
    "default-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.tailwindcss.com https://cdn.jsdelivr.net; style-src 'self' 'unsafe-inline' https://cdn.tailwindcss.com; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none';"
  );

  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

// ---------- Auth / sessions ----------

async function handleLogin(request, env) {
  const clientId = getClientId(request);
  const allowed = await checkRateLimit(env, "login", clientId);
  if (!allowed) {
    return renderLoginPage("Too many attempts. Try again in a minute.");
  }

  const formData = await request.formData();
  const username = formData.get("username");
  const password = formData.get("password");

  const passHash = await sha256Hex(password || "");

  if (username === env.ADMIN_USER && passHash === env.ADMIN_PASS_HASH) {
    const sessionId = crypto.randomUUID();
    const expiresAt = Date.now() + 1000 * 60 * 60 * 24; // 24h

    await env.SESSIONS_KV.put(
      `session:${sessionId}`,
      JSON.stringify({ user: username, expiresAt }),
      { expirationTtl: 60 * 60 * 24 }
    );

    const headers = new Headers({
      Location: "/",
      "Set-Cookie": `${SESSION_COOKIE_NAME}=${sessionId}; HttpOnly; Secure; Path=/; SameSite=Lax`,
    });

    return new Response(null, { status: 302, headers });
  }

  return renderLoginPage("Invalid credentials");
}

function handleLogout() {
  const headers = new Headers({
    Location: "/",
    "Set-Cookie": `${SESSION_COOKIE_NAME}=; HttpOnly; Secure; Path=/; Max-Age=0; SameSite=Lax`,
  });
  return new Response(null, { status: 302, headers });
}

async function getSession(request, env) {
  const cookie = request.headers.get("Cookie") || "";
  const cookies = Object.fromEntries(
    cookie
      .split(";")
      .filter(Boolean)
      .map((c) => {
        const [k, ...v] = c.trim().split("=");
        return [k, v.join("=")];
      })
  );
  const sid = cookies[SESSION_COOKIE_NAME];
  if (!sid) return null;

  const data = await env.SESSIONS_KV.get(`session:${sid}`);
  if (!data) return null;
  try {
    const session = JSON.parse(data);
    if (session.expiresAt && session.expiresAt < Date.now()) return null;
    return session;
  } catch {
    return null;
  }
}

async function sha256Hex(str) {
  const data = new TextEncoder().encode(str);
  const digest = await crypto.subtle.digest("SHA-256", data);
  return [...new Uint8Array(digest)]
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

// ---------- URL create / list / stats / delete ----------

async function handleShorten(request, env, baseUrl) {
  const body = await request.json();
  const longUrlRaw = (body.longUrl || "").trim();
  const customCode = (body.customCode || "").trim();

  if (!longUrlRaw) return json({ error: "Missing longUrl" }, 400);

  // Basic URL validation
  let longUrl;
  try {
    const parsed = new URL(longUrlRaw);
    if (!["http:", "https:"].includes(parsed.protocol)) {
      return json({ error: "Only http/https URLs are allowed" }, 400);
    }
    longUrl = parsed.toString();
  } catch {
    return json({ error: "Invalid URL" }, 400);
  }

  // Generate or validate code
  let code = customCode || generateCode();
  if (customCode) {
    const existing = await env.LINKS_KV.get(`link:${customCode}`);
    if (existing) {
      return json({ error: "Custom code already exists" }, 400);
    }
  } else {
    // collision handling
    for (let i = 0; i < 8; i++) {
      const existing = await env.LINKS_KV.get(`link:${code}`);
      if (!existing) break;
      code = generateCode();
    }
    const exists = await env.LINKS_KV.get(`link:${code}`);
    if (exists) {
      // extremely unlikely after 8 retries
      return json({ error: "Could not allocate unique code, try again" }, 500);
    }
  }

  const now = new Date().toISOString();
  const data = {
    url: longUrl,
    createdAt: now,
    clicks: 0,
  };

  await env.LINKS_KV.put(`link:${code}`, JSON.stringify(data));

  return json({
    code,
    shortUrl: `${baseUrl.origin}/${code}`,
  });
}

async function handleStats(code, env) {
  const linkDataRaw = await env.LINKS_KV.get(`link:${code}`);
  if (!linkDataRaw) return json({ error: "Not found" }, 404);

  const link = JSON.parse(linkDataRaw);

  // Per-day stats: stats:code:YYYY-MM-DD
  const prefix = `stats:${code}:`;
  const list = await env.LINKS_KV.list({ prefix });
  const perDay = [];
  for (const key of list.keys) {
    const date = key.name.substring(prefix.length);
    const countRaw = await env.LINKS_KV.get(key.name);
    const count = parseInt(countRaw || "0", 10);
    perDay.push({ date, clicks: count });
  }

  perDay.sort((a, b) => (a.date < b.date ? -1 : a.date > b.date ? 1 : 0));

  return json({
    code,
    url: link.url,
    createdAt: link.createdAt,
    totalClicks: link.clicks || 0,
    perDay,
  });
}

async function handleList(env) {
  const list = await env.LINKS_KV.list({ prefix: "link:" });
  const result = [];
  for (const key of list.keys) {
    const code = key.name.replace("link:", "");
    const data = await env.LINKS_KV.get(key.name);
    if (data) {
      const parsed = JSON.parse(data);
      result.push({
        code,
        url: parsed.url,
        createdAt: parsed.createdAt,
        clicks: parsed.clicks || 0,
      });
    }
  }
  // most recent first
  result.sort((a, b) => (a.createdAt < b.createdAt ? 1 : -1));
  return json(result);
}

async function handleDelete(request, env) {
  const body = await request.json().catch(() => null);
  const code = (body && body.code ? String(body.code) : "").trim();
  if (!code) {
    return json({ error: "Missing code" }, 400);
  }

  const key = `link:${code}`;
  const existing = await env.LINKS_KV.get(key);
  if (!existing) {
    return json({ error: "Link not found" }, 404);
  }

  // Delete link
  await env.LINKS_KV.delete(key);

  // Delete stats for this code
  const prefix = `stats:${code}:`;
  const list = await env.LINKS_KV.list({ prefix });
  for (const item of list.keys) {
    await env.LINKS_KV.delete(item.name);
  }

  return json({ ok: true });
}

// ---------- Redirect with per-day stats ----------

async function handleRedirect(code, env, ctx) {
  const data = await env.LINKS_KV.get(`link:${code}`);
  if (!data) {
    return new Response("Link not found", { status: 404 });
  }

  const parsed = JSON.parse(data);
  parsed.clicks = (parsed.clicks || 0) + 1;

  const today = formatDateYMD(new Date()); // YYYY-MM-DD
  const statsKey = `stats:${code}:${today}`;
  const dailyRaw = await env.LINKS_KV.get(statsKey);
  const daily = parseInt(dailyRaw || "0", 10) + 1;

  ctx.waitUntil(env.LINKS_KV.put(`link:${code}`, JSON.stringify(parsed)));
  ctx.waitUntil(
    env.LINKS_KV.put(statsKey, String(daily), {
      expirationTtl: 60 * 60 * 24 * 365, // keep daily stats for 1 year
    })
  );

  return Response.redirect(parsed.url, 302);
}

// ---------- Small utilities ----------

function generateCode(length = 7) {
  return Math.random().toString(36).substring(2, 2 + length);
}

function formatDateYMD(d) {
  const y = d.getFullYear();
  const m = String(d.getMonth() + 1).padStart(2, "0");
  const day = String(d.getDate()).padStart(2, "0");
  return `${y}-${m}-${day}`;
}

// ---------- UI rendering ----------

function renderLoginPage(errorMsg = "") {
  const html = `<!doctype html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <title>Login - URL Shortener</title>
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <script src="https://cdn.tailwindcss.com"></script>
</head>
<body class="min-h-screen bg-slate-950 flex items-center justify-center">
  <div class="w-full max-w-md bg-slate-900 rounded-2xl shadow-xl p-8 border border-slate-800">
    <h1 class="text-2xl font-semibold text-white mb-6 text-center">Admin Login</h1>
    ${errorMsg ? `<p class="mb-4 text-sm text-red-400 text-center">${errorMsg}</p>` : ""}
    <form method="POST" action="/login" class="space-y-4">
      <div>
        <label class="block text-sm text-slate-300 mb-1">Username</label>
        <input name="username" autocomplete="username" class="w-full rounded-lg bg-slate-800 border border-slate-700 px-3 py-2 text-white text-sm focus:outline-none focus:ring-2 focus:ring-indigo-500" required />
      </div>
      <div>
        <label class="block text-sm text-slate-300 mb-1">Password</label>
        <input type="password" name="password" autocomplete="current-password" class="w-full rounded-lg bg-slate-800 border border-slate-700 px-3 py-2 text-white text-sm focus:outline-none focus:ring-2 focus:ring-indigo-500" required />
      </div>
      <button type="submit" class="w-full rounded-lg bg-indigo-600 hover:bg-indigo-500 text-white py-2 text-sm font-medium">
        Login
      </button>
    </form>
  </div>
</body>
</html>`;
  return new Response(html, {
    status: 200,
    headers: { "Content-Type": "text/html; charset=utf-8" },
  });
}

function renderDashboardPage(url) {
  const html = `<!doctype html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <title>URL Shortener Dashboard</title>
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <script src="https://cdn.tailwindcss.com"></script>
</head>
<body class="min-h-screen bg-slate-950 text-slate-100">
  <div class="max-w-5xl mx-auto px-4 py-6 space-y-6">
    <header class="flex items-center justify-between gap-3">
      <div>
        <h1 class="text-2xl font-semibold">URL Shortener</h1>
        <p class="text-sm text-slate-400">${url.origin}</p>
      </div>
      <form method="POST" action="/logout">
        <button class="text-xs px-3 py-1 rounded-lg border border-slate-700 hover:bg-slate-800">
          Logout
        </button>
      </form>
    </header>

    <section class="bg-slate-900 border border-slate-800 rounded-2xl p-4 space-y-4">
      <h2 class="text-lg font-medium mb-1">Create Short URL</h2>
      <form id="shorten-form" class="space-y-3">
        <div>
          <label class="block text-xs mb-1 text-slate-300">Long URL</label>
          <input id="longUrl" class="w-full rounded-lg bg-slate-800 border border-slate-700 px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-indigo-500" placeholder="https://example.com/very/long/url" required />
        </div>
        <div class="flex flex-col md:flex-row gap-3">
          <div class="flex-1">
            <label class="block text-xs mb-1 text-slate-300">Custom code (optional)</label>
            <input id="customCode" class="w-full rounded-lg bg-slate-800 border border-slate-700 px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-indigo-500" placeholder="e.g. my-link" />
          </div>
          <div class="flex items-end">
            <button type="submit" class="w-full md:w-auto rounded-lg bg-indigo-600 hover:bg-indigo-500 text-white text-sm font-medium px-4 py-2">
              Shorten
            </button>
          </div>
        </div>
        <p id="shorten-message" class="text-xs text-slate-300"></p>
      </form>
    </section>

    <section class="bg-slate-900 border border-slate-800 rounded-2xl p-4">
      <div class="flex items-center justify-between mb-3">
        <h2 class="text-lg font-medium">Links</h2>
        <button id="refreshBtn" class="text-xs px-3 py-1 rounded-lg border border-slate-700 hover:bg-slate-800">
          Refresh
        </button>
      </div>
      <div class="overflow-x-auto">
        <table class="min-w-full text-xs">
          <thead class="bg-slate-800 text-slate-300">
            <tr>
              <th class="px-3 py-2 text-left">Short</th>
              <th class="px-3 py-2 text-left">Destination</th>
              <th class="px-3 py-2 text-left">Clicks</th>
              <th class="px-3 py-2 text-left">Created</th>
              <th class="px-3 py-2 text-left">Actions</th>
            </tr>
          </thead>
          <tbody id="linksTableBody" class="divide-y divide-slate-800">
          </tbody>
        </table>
      </div>
    </section>
  </div>

  <script>
    const origin = ${JSON.stringify(url.origin)};

    async function fetchLinks() {
      const tbody = document.getElementById("linksTableBody");
      tbody.innerHTML = "<tr><td colspan='5' class='px-3 py-3 text-center text-slate-400'>Loading...</td></tr>";
      try {
        const res = await fetch("/api/list");
        if (!res.ok) throw new Error("Failed to load");
        const data = await res.json();
        if (!Array.isArray(data) || data.length === 0) {
          tbody.innerHTML = "<tr><td colspan='5' class='px-3 py-3 text-center text-slate-500'>No links yet</td></tr>";
          return;
        }
        tbody.innerHTML = "";
        for (const link of data) {
          const tr = document.createElement("tr");
          tr.className = "hover:bg-slate-800/40";
          tr.innerHTML = \`
            <td class="px-3 py-2">
              <a href="\${origin}/\${link.code}" target="_blank" class="text-indigo-400 hover:underline">\${origin}/\${link.code}</a>
            </td>
            <td class="px-3 py-2 max-w-xs truncate">
              <span title="\${link.url}">\${link.url}</span>
            </td>
            <td class="px-3 py-2">\${link.clicks}</td>
            <td class="px-3 py-2 text-slate-400 text-[11px]">\${link.createdAt || ""}</td>
            <td class="px-3 py-2 space-x-2">
              <a href="/link/\${link.code}" class="inline-flex items-center text-[11px] px-2 py-1 rounded-md border border-slate-700 hover:bg-slate-800 text-slate-200">View stats</a>
              <button data-action="delete" data-code="\${link.code}" class="inline-flex items-center text-[11px] px-2 py-1 rounded-md border border-red-500/70 text-red-300 hover:bg-red-500/10">Delete</button>
            </td>
          \`;
          tbody.appendChild(tr);
        }
      } catch (e) {
        tbody.innerHTML = "<tr><td colspan='5' class='px-3 py-3 text-center text-red-400'>Failed to load links</td></tr>";
      }
    }

    document.getElementById("shorten-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const longUrl = document.getElementById("longUrl").value.trim();
      const customCode = document.getElementById("customCode").value.trim();
      const msg = document.getElementById("shorten-message");
      msg.textContent = "Creating...";
      msg.className = "text-xs text-slate-300";

      try {
        const res = await fetch("/api/shorten", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ longUrl, customCode }),
        });
        const data = await res.json();
        if (!res.ok) {
          msg.textContent = data.error || "Failed to create link";
          msg.className = "text-xs text-red-400";
        } else {
          msg.innerHTML = "Created: <a class='text-indigo-400 underline' href='" + data.shortUrl + "' target='_blank'>" + data.shortUrl + "</a>";
          msg.className = "text-xs text-green-400";
          document.getElementById("longUrl").value = "";
          document.getElementById("customCode").value = "";
          fetchLinks();
        }
      } catch (e) {
        msg.textContent = "Error creating link";
        msg.className = "text-xs text-red-400";
      }
    });

    document.getElementById("refreshBtn").addEventListener("click", fetchLinks);

    // Delegated click handler for delete buttons
    document.getElementById("linksTableBody").addEventListener("click", async (e) => {
      const btn = e.target.closest("button[data-action='delete']");
      if (!btn) return;
      const code = btn.getAttribute("data-code");
      if (!code) return;
      const ok = confirm("Delete this short link? This cannot be undone.");
      if (!ok) return;
      btn.disabled = true;
      btn.textContent = "Deleting...";
      try {
        const res = await fetch("/api/delete", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ code }),
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) {
          alert(data.error || "Failed to delete link");
        } else {
          fetchLinks();
        }
      } catch (err) {
        alert("Error deleting link");
      } finally {
        btn.disabled = false;
        btn.textContent = "Delete";
      }
    });

    fetchLinks();
  </script>
</body>
</html>`;
  return new Response(html, {
    status: 200,
    headers: { "Content-Type": "text/html; charset=utf-8" },
  });
}

// Per-link details page with chart
function renderLinkDetailPage(url, code) {
  const html = `<!doctype html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <title>Stats for ${code} - URL Shortener</title>
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <script src="https://cdn.tailwindcss.com"></script>
  <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
</head>
<body class="min-h-screen bg-slate-950 text-slate-100">
  <div class="max-w-4xl mx-auto px-4 py-6 space-y-6">
    <header class="flex items-center justify-between gap-3">
      <div>
        <a href="/" class="text-xs text-slate-400 hover:text-slate-200">&larr; Back to dashboard</a>
        <h1 class="text-2xl font-semibold mt-2">Link stats</h1>
        <p class="text-sm text-slate-400">${url.origin}/${code}</p>
      </div>
    </header>

    <section class="bg-slate-900 border border-slate-800 rounded-2xl p-4 space-y-4">
      <div class="flex flex-col gap-2">
        <div>
          <div class="text-xs text-slate-400 mb-1">Destination URL</div>
          <div id="destUrl" class="text-sm break-all text-slate-100">Loading...</div>
        </div>
        <div class="flex flex-wrap gap-4 text-xs text-slate-300">
          <div><span class="text-slate-400">Short code:</span> <code class="bg-slate-800 px-2 py-0.5 rounded-md">${code}</code></div>
          <div><span class="text-slate-400">Created:</span> <span id="createdAt">–</span></div>
          <div><span class="text-slate-400">Total clicks:</span> <span id="totalClicks">0</span></div>
        </div>
      </div>
    </section>

    <section class="bg-slate-900 border border-slate-800 rounded-2xl p-4 space-y-4">
      <div class="flex items-center justify-between">
        <h2 class="text-lg font-medium">Clicks over time</h2>
        <button id="refreshBtn" class="text-xs px-3 py-1 rounded-lg border border-slate-700 hover:bg-slate-800">
          Refresh
        </button>
      </div>
      <div class="h-64">
        <canvas id="statsChart"></canvas>
      </div>
      <div class="overflow-x-auto">
        <table class="min-w-full text-xs">
          <thead class="bg-slate-800 text-slate-300">
            <tr>
              <th class="px-3 py-2 text-left">Date</th>
              <th class="px-3 py-2 text-left">Clicks</th>
            </tr>
          </thead>
          <tbody id="statsTableBody" class="divide-y divide-slate-800">
          </tbody>
        </table>
      </div>
    </section>
  </div>

  <script>
    const code = ${JSON.stringify(code)};

    let chart;

    async function fetchStats() {
      const destEl = document.getElementById("destUrl");
      const createdEl = document.getElementById("createdAt");
      const totalEl = document.getElementById("totalClicks");
      const tbody = document.getElementById("statsTableBody");

      destEl.textContent = "Loading...";
      tbody.innerHTML = "<tr><td colspan='2' class='px-3 py-3 text-center text-slate-400'>Loading...</td></tr>";

      try {
        const res = await fetch("/api/stats/" + encodeURIComponent(code));
        const data = await res.json();
        if (!res.ok) {
          destEl.textContent = data.error || "Failed to load stats";
          tbody.innerHTML = "<tr><td colspan='2' class='px-3 py-3 text-center text-red-400'>Failed to load stats</td></tr>";
          return;
        }

        destEl.textContent = data.url;
        createdEl.textContent = data.createdAt || "–";
        totalEl.textContent = data.totalClicks ?? 0;

        const perDay = Array.isArray(data.perDay) ? data.perDay : [];
        if (perDay.length === 0) {
          tbody.innerHTML = "<tr><td colspan='2' class='px-3 py-3 text-center text-slate-500'>No clicks yet</td></tr>";
        } else {
          tbody.innerHTML = "";
          for (const row of perDay) {
            const tr = document.createElement("tr");
            tr.className = "hover:bg-slate-800/40";
            tr.innerHTML = \`
              <td class="px-3 py-2">\${row.date}</td>
              <td class="px-3 py-2">\${row.clicks}</td>
            \`;
            tbody.appendChild(tr);
          }
        }

        const labels = perDay.map(r => r.date);
        const values = perDay.map(r => r.clicks);

        const ctx = document.getElementById("statsChart").getContext("2d");
        if (chart) {
          chart.data.labels = labels;
          chart.data.datasets[0].data = values;
          chart.update();
        } else {
          chart = new Chart(ctx, {
            type: "line",
            data: {
              labels,
              datasets: [{
                label: "Clicks",
                data: values,
                borderWidth: 2,
                tension: 0.2,
                fill: false,
              }],
            },
            options: {
              responsive: true,
              maintainAspectRatio: false,
              scales: {
                y: {
                  beginAtZero: true,
                  ticks: { precision: 0 },
                },
              },
              plugins: {
                legend: { display: false },
              },
            },
          });
        }
      } catch (e) {
        destEl.textContent = "Error loading stats";
        tbody.innerHTML = "<tr><td colspan='2' class='px-3 py-3 text-center text-red-400'>Error loading stats</td></tr>";
      }
    }

    document.getElementById("refreshBtn").addEventListener("click", fetchStats);

    fetchStats();
  </script>
</body>
</html>`;
  return new Response(html, {
    status: 200,
    headers: { "Content-Type": "text/html; charset=utf-8" },
  });
}
