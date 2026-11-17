# 🛡️ AI-Powered Web Application Firewall with Security Monitoring Dashboard

> **Final-Year College Project** · Full-Stack Cybersecurity Application

A complete, production-inspired Web Application Firewall (WAF) with an interactive security monitoring dashboard. Built with **FastAPI** (Python) for the backend and **React + Vite** for the frontend.

---

## 🌟 Features

### Security & Detection
- **SQL Injection Detection** — UNION SELECT, Boolean-based, Stacked queries, EXEC/xp_cmdshell
- **XSS Detection** — `<script>` tags, event handlers (`onerror=`), `javascript:` URIs, `eval()`
- **Path Traversal Detection** — `../`, URL-encoded variants, `/etc/passwd`, Windows system paths
- **Command Injection Detection** — Shell chaining operators, backtick substitution, `$(command)`
- **Oversized Request Detection** — Configurable body size limit
- **IP Address Blocking** — Manual admin-managed IP block list with reasons
- **Rate Limiting** — Configurable per-client request limits (HTTP 429 on excess)
- **WAF Modes** — `monitor` (log only) or `blocking` (actively block threats)

### Dashboard & Analytics
- **Real-time Security Dashboard** — Total requests, blocked, flagged, threat counts
- **Traffic Charts** — Requests over time (hourly, 6h / 12h / 24h / 48h views)
- **Decision Breakdown** — Allowed vs. Blocked vs. Flagged (Pie chart)
- **Severity Distribution** — High / Medium / Low event breakdown
- **Attack Category Distribution** — Visual breakdown by threat type
- **Security Events Log** — Paginated, filterable event table with search
- **Alert Management** — Per-alert and bulk acknowledgement, severity badges
- **CSV Export** — Download full event log as a CSV file
- **Auto-refresh** — Dashboard refreshes every 30 seconds automatically

### Authentication & Security
- **JWT Authentication** — Secure, stateless Bearer tokens
- **bcrypt Password Hashing** — Industry-standard password storage
- **Protected Routes** — All dashboard pages require a valid login session
- **Audit Log** — All admin actions recorded in the database

### WAF Demo Testing
- 6 built-in safe test scenarios (Normal, SQL Injection, XSS, Path Traversal, Command Injection, Normal POST)
- Run from the Dashboard or Events page — no external traffic sent
- Results immediately visible in all dashboard charts and tables

---

## 🏗️ Technology Stack

| Layer      | Technology                                              |
|------------|---------------------------------------------------------|
| Backend    | Python 3.12+, FastAPI, Uvicorn, aiosqlite, Pydantic v2  |
| Auth       | python-jose (JWT), passlib + bcrypt                     |
| Database   | SQLite (via aiosqlite — async, no extra setup needed)   |
| Frontend   | React 18, Vite, React Router v6                        |
| Charts     | Recharts                                               |
| Icons      | Lucide React                                           |
| HTTP       | Axios (with JWT interceptor)                           |

---

## 📁 Project Structure

```
AI-WAF-Dashboard/
├── backend/
│   ├── app/
│   │   ├── firewall/
│   │   │   ├── engine.py          # WAF inspection pipeline
│   │   │   ├── rules.py           # Detection rules (SQLi, XSS, etc.)
│   │   │   ├── scorer.py          # Risk score calculation
│   │   │   └── rate_limiter.py    # Per-client rate limiting
│   │   ├── middleware/
│   │   │   └── waf_middleware.py  # FastAPI middleware for /demo/* routes
│   │   ├── routers/
│   │   │   ├── auth.py            # POST /api/auth/login, GET /api/auth/me
│   │   │   ├── dashboard.py       # GET /api/dashboard/stats, /charts
│   │   │   ├── events.py          # GET /api/events (paginated + filtered)
│   │   │   ├── alerts.py          # GET/PATCH /api/alerts
│   │   │   ├── firewall.py        # GET/PATCH /api/firewall/config, IP blocking
│   │   │   ├── waf_demo.py        # GET/POST /api/waf-demo/* (demo tests)
│   │   │   └── demo_app.py        # GET /demo/* (WAF-protected demo routes)
│   │   ├── auth.py                # JWT + bcrypt utilities
│   │   ├── config.py              # Pydantic settings from .env
│   │   ├── database.py            # DB init, table creation, admin seeding
│   │   ├── models.py              # Pydantic request/response models
│   │   └── main.py                # FastAPI app, CORS, middleware, routers
│   ├── tests/                     # pytest test suite
│   ├── .env.example               # Safe configuration template
│   ├── requirements.txt           # Python dependencies
│   └── init_db.py                 # Standalone DB initialisation script
│
└── frontend/
    ├── src/
    │   ├── api/
    │   │   └── client.js          # Axios instance with JWT interceptor
    │   ├── components/
    │   │   ├── Sidebar.jsx        # Navigation sidebar
    │   │   └── Common.jsx         # Reusable: Spinner, Badges, Pagination
    │   ├── context/
    │   │   └── AuthContext.jsx    # Login/logout/session state
    │   ├── hooks/
    │   │   └── useFetch.js        # Generic data-fetching hook
    │   ├── pages/
    │   │   ├── LoginPage.jsx      # Authentication form
    │   │   ├── DashboardPage.jsx  # Main monitoring dashboard
    │   │   ├── EventsPage.jsx     # Security event log
    │   │   ├── AlertsPage.jsx     # Alert management
    │   │   ├── FirewallPage.jsx   # WAF configuration
    │   │   ├── AnalyticsPage.jsx  # Traffic analytics & CSV export
    │   │   ├── IPBlockingPage.jsx # IP block list management
    │   │   └── SettingsPage.jsx   # System info & health
    │   ├── App.jsx                # Routes + protected layout
    │   ├── index.css              # Dark cybersecurity theme
    │   └── main.jsx               # React entry point
    ├── package.json
    └── vite.config.js             # Dev proxy: /api → http://localhost:8000
```

---

## ⚡ Installation & Setup

### Prerequisites
- Python 3.12 or later
- Node.js 20 or later
- npm or yarn

---

### Backend Setup

```bash
# 1. Navigate to the backend directory
cd AI-WAF-Dashboard/backend

# 2. Create and activate a virtual environment
python -m venv .venv

# Windows
.venv\Scripts\activate

# macOS / Linux
source .venv/bin/activate

# 3. Install Python dependencies
pip install -r requirements.txt

# 4. Configure environment variables
#    Copy the example file — do NOT commit the real .env
cp .env.example .env

# 5. (Optional) Customise .env
#    Edit ADMIN_USERNAME, ADMIN_PASSWORD, SECRET_KEY, WAF_MODE etc.

# 6. Start the backend server
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

The database (`waf.db`) and the default **admin** user are created automatically on first start.

---

### Frontend Setup

```bash
# In a separate terminal

# 1. Navigate to the frontend directory
cd AI-WAF-Dashboard/frontend

# 2. Install Node dependencies
npm install

# 3. Start the development server
npm run dev
```

The frontend runs on **http://localhost:5173** and proxies all `/api` requests to the backend at port 8000.

---

## 🚀 Running the Application

1. Start the **backend** server (port 8000)
2. Start the **frontend** dev server (port 5173)
3. Open **http://localhost:5173** in your browser
4. Log in with the default credentials (see below)

> **Default credentials** — change these for any shared or production use:
> - Username: `admin`
> - Password: `changeme`

---

## 🧪 WAF Demo Instructions

The WAF is configured to protect `/demo/*` routes. To generate test events:

### Method 1 — Dashboard button
1. Log in to the dashboard
2. Click **"⚡ Generate Test Events"** on the Dashboard page
3. Charts and tables update automatically

### Method 2 — Events page
1. Navigate to **Security Events**
2. Click **"▶ Run WAF Tests"**
3. The 6 test scenarios run and appear in the event table

### Method 3 — API (curl)
```bash
# Get a login token
TOKEN=$(curl -s -X POST http://localhost:8000/api/auth/login \
  -H "Content-Type: application/json" \
  -d '{"username":"admin","password":"changeme"}' | python -c "import sys,json; print(json.load(sys.stdin)['access_token'])")

# Generate test events
curl -X POST http://localhost:8000/api/firewall/generate-test-events \
  -H "Authorization: Bearer $TOKEN"
```

### Test Scenarios

| Test Case          | Method | Expected Decision |
|--------------------|--------|-------------------|
| Normal GET request | GET    | ALLOW             |
| SQL Injection      | GET    | BLOCK / FLAG      |
| XSS (script tag)  | POST   | BLOCK / FLAG      |
| Path Traversal     | GET    | BLOCK / FLAG      |
| Command Injection  | POST   | FLAG              |
| Normal POST        | POST   | ALLOW             |

---

## 📡 API Documentation

Once the backend is running, visit:

- **Swagger UI** (interactive): http://localhost:8000/api/docs
- **ReDoc**: http://localhost:8000/api/redoc
- **Health check**: http://localhost:8000/api/health

### Key API Endpoints

| Method | Endpoint                            | Description                        |
|--------|-------------------------------------|------------------------------------|
| POST   | `/api/auth/login`                   | Login and receive a JWT token      |
| GET    | `/api/auth/me`                      | Current user profile               |
| GET    | `/api/dashboard/stats`              | Dashboard summary statistics       |
| GET    | `/api/dashboard/charts?hours=24`    | Traffic and category chart data    |
| GET    | `/api/events?page=1&severity=high`  | Paginated security event log       |
| GET    | `/api/alerts`                       | List security alerts               |
| PATCH  | `/api/alerts/{id}/acknowledge`      | Acknowledge a single alert         |
| PATCH  | `/api/alerts/acknowledge-all`       | Acknowledge all pending alerts     |
| GET    | `/api/firewall/config`              | Current WAF configuration          |
| PATCH  | `/api/firewall/config`              | Update WAF settings                |
| GET    | `/api/firewall/blocked-ips`         | List blocked IP addresses          |
| POST   | `/api/firewall/blocked-ips`         | Block an IP address                |
| DELETE | `/api/firewall/blocked-ips/{ip}`    | Unblock an IP address              |
| POST   | `/api/firewall/generate-test-events`| Generate WAF demo events           |

---

## 🗄️ Database Schema

SQLite database (`backend/waf.db`) — created automatically on startup.

| Table             | Purpose                              |
|-------------------|--------------------------------------|
| `users`           | Admin accounts (hashed passwords)    |
| `security_events` | Full WAF inspection log              |
| `alerts`          | High-severity security alerts        |
| `firewall_config` | Live WAF configuration (key-value)   |
| `blocked_ips`     | Manually blocked IP addresses        |
| `audit_log`       | Admin action history                 |

---

## 🔐 Security Notes

- **Passwords** are hashed with bcrypt — plain-text passwords are never stored
- **JWT tokens** use HS256 — the secret key must be changed for production
- **CORS** is restricted to `localhost:5173` by default
- The WAF inspects patterns only — it **never executes** submitted input
- IP blocking is enforced server-side in WAF middleware before route handlers run
- All database queries use parameterized statements to prevent SQL injection in the WAF itself

---

## 📸 Screenshots

> _Add screenshots here after running the application._

| Page             | Screenshot |
|------------------|------------|
| Login            | _(add screenshot)_ |
| Dashboard        | _(add screenshot)_ |
| Security Events  | _(add screenshot)_ |
| Firewall Config  | _(add screenshot)_ |
| Analytics        | _(add screenshot)_ |
| IP Blocking      | _(add screenshot)_ |

---

## 🔭 Future Scope

- [ ] Machine Learning-based anomaly detection (ML classifier is scaffolded, not trained)
- [ ] Email / webhook notifications for critical alerts
- [ ] Multi-user support with role-based access control (RBAC)
- [ ] Real-time event streaming via WebSockets
- [ ] Integration with existing web servers (Nginx, Apache) as a reverse proxy
- [ ] GeoIP-based blocking and analytics
- [ ] Scheduled security summary email reports
- [ ] Token blocklist for proper logout (stateful JWT invalidation)

---

## 👩‍💻 Author

**salonimadhekar9-byte**  
Final Year Project — AI-Powered Web Application Firewall with Security Monitoring Dashboard

---

## 📄 License

This project is for educational and demonstration purposes.

---

> ⚠️ **Disclaimer**: The WAF uses pattern-based detection for demonstration. It is not a replacement for a production-grade WAF (such as ModSecurity or cloud-based WAF services). The detection patterns illustrate common attack signatures but do not guarantee complete protection against all attack variants.
