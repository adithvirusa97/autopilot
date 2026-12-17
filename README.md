# ⚡ AutoPilot — Automation Testing Platform

A full-stack automation testing tool with a **Go backend** and **Node.js frontend**, fully Dockerised.

## Architecture

```
┌─────────────────────────────────────┐
│         Browser (port 3000)         │
└──────────────┬──────────────────────┘
               │
┌──────────────▼──────────────────────┐
│  Node.js / Express (frontend:3000)  │
│  • Serves the HTML UI               │
│  • Proxies /api/* → Go backend      │
└──────────────┬──────────────────────┘
               │ internal Docker network
┌──────────────▼──────────────────────┐
│  Go / Gorilla Mux (backend:8070)    │
│  • REST API for test cases          │
│  • Test runner engine               │
│  • In-memory result store           │
└─────────────────────────────────────┘
```

## Quick Start (Docker)

```bash
# Clone / navigate to the project root
cd automation-tester

# Build & start both services
docker compose up --build

# Open the UI
open http://localhost:3000
```

Stop everything:
```bash
docker compose down
```

## Local Development

### Backend (Go)
```bash
cd backend
go mod download
go run main.go
# Runs on :8070
```

### Frontend (Node.js)
```bash
cd frontend
npm install
BACKEND_URL=http://localhost:8070 npm start
# Runs on :3000
```

## API Reference

| Method | Path | Description |
|--------|------|-------------|
| GET | /api/tests | List all test cases |
| POST | /api/tests | Create a test case |
| GET | /api/tests/:id | Get test case |
| PUT | /api/tests/:id | Update test case |
| DELETE | /api/tests/:id | Delete test case |
| POST | /api/tests/:id/run | **Run a test** |
| GET | /api/results | List all results |
| GET | /api/results/:id | Get result details |
| DELETE | /api/results/:id | Delete result |
| GET | /health | Health check |

## Action Types

| Type | Fields | Description |
|------|--------|-------------|
| `navigate` | `value` (URL) | Navigate to a URL |
| `fill_text` | `selector`, `value` | Type text into an input |
| `select` | `selector`, `value` | Select an option in a dropdown |
| `scroll` | `duration` (px) | Scroll the page by N pixels |
| `click` | `selector` | Click an element |
| `sleep` | `duration` (ms) | Wait for N milliseconds |

## Environment Variables

### Backend
| Variable | Default | Description |
|----------|---------|-------------|
| `PORT` | `8070` | HTTP port |

### Frontend
| Variable | Default | Description |
|----------|---------|-------------|
| `PORT` | `3000` | HTTP port |
| `BACKEND_URL` | `http://localhost:8070` | Go backend URL |

## Project Structure

```
automation-tester/
├── backend/
│   ├── main.go          # Go REST API + test runner engine
│   ├── go.mod
│   ├── go.sum
│   └── Dockerfile
├── frontend/
│   ├── src/
│   │   └── server.js    # Express server + proxy
│   ├── public/
│   │   └── index.html   # Full SPA UI
│   ├── package.json
│   └── Dockerfile
├── docker-compose.yml
└── README.md
```
