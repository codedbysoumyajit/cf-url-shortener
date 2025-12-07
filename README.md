# Cloudflare Workers URL Shortener

A fast, secure URL shortener built on Cloudflare Workers with analytics and authentication.

![Cloudflare Workers](https://img.shields.io/badge/Cloudflare-Workers-orange)
![KV Storage](https://img.shields.io/badge/Storage-KV-blue)

## ✨ Features

- 🔐 Secure admin authentication
- ✂️ Custom & auto-generated short codes
- 📊 Click analytics with daily stats
- 🛡️ Rate limiting & security headers
- 📱 Mobile-friendly dashboard

## 🚀 Quick Start

### 1. Clone & Setup

```bash
git clone https://github.com/codedbysoumyajit/cf-url-shortener.git
cd cf-url-shortener
npm install -g wrangler
wrangler login
```

### 2. Create KV Namespaces

```bash
wrangler kv:namespace create LINKS_KV
wrangler kv:namespace create SESSIONS_KV
```

### 3. Generate Password Hash

```bash
# Linux/macOS
echo -n "yourpassword" | sha256sum | cut -d' ' -f1

# Windows PowerShell
[System.BitConverter]::ToString([System.Security.Cryptography.SHA256]::Create().ComputeHash([System.Text.Encoding]::UTF8.GetBytes("yourpassword"))).Replace("-","").ToLower()
```

### 4. Configure

Create your local config from the example file:
```bash
cp wrangler.example.jsonc wrangler.jsonc
```
Now update wrangler.jsonc with your real values:

```jsonc
{
  "$schema": "node_modules/wrangler/config-schema.json",
  "name": "cf-url-shortener",
  "main": "src/worker.js",
  "compatibility_date": "2025-11-21",

  "vars": {
    "ADMIN_USER": "admin",
    "ADMIN_PASS_HASH": "your_sha256_hash_here"
  },

  "kv_namespaces": [
    {
      "binding": "LINKS_KV",
      "id": "your_links_kv_id",
      "remote": true
    },
    {
      "binding": "SESSIONS_KV",
      "id": "your_sessions_kv_id",
      "remote": true
    }
  ]
}
```

### 5. Deploy

```bash
wrangler deploy
```

## 📁 Project Structure

```
├── wrangler.jsonc
├── vitest.config.js
├── package.json
├── test/
├── src/worker.js
└── README.md
```

## 🔧 Configuration

### Environment Variables

- `ADMIN_USER`: Admin username
- `ADMIN_PASS_HASH`: SHA-256 password hash

### Rate Limits

Configure in `worker.js`:

```javascript
const RATE_LIMITS = {
  login: { max: 5, windowSeconds: 60 },
  shorten: { max: 30, windowSeconds: 60 }
};
```

## 📊 Usage

- **Dashboard**: `https://your-domain.com/`
- **Short URLs**: `https://your-domain.com/{code}`
- **Analytics**: `https://your-domain.com/link/{code}`

## 🗄️ Data Storage

### KV Structure

- `link:{code}`: URL metadata & total clicks
- `stats:{code}:YYYY-MM-DD`: Daily click counts
- `session:{uuid}`: Admin sessions

## 🔒 Security

- HTTPS enforcement
- HttpOnly secure cookies
- CSP headers
- Input validation
- Rate limiting

## 📄 License

MIT License

---

**Deploy in minutes → Enjoy edge performance!** 🚀
