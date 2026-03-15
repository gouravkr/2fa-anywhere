# 2FA Anywhere

2FA Anywhere is a self-hosted, zero-knowledge TOTP authenticator. The frontend is built with Vue 3 and Vite, and the backend is a Go API backed by SQLite.

The app is designed so the server stores only encrypted vault data. The client derives keys from the user's password, decrypts the vault locally, and generates TOTP codes in the browser. The current feature set includes:

- first-run admin setup protected by an initial setup key
- user signup and login
- encrypted vault sync
- single-token add/edit/delete
- bulk import and URI export
- admin user management
- optional session persistence

## Project Structure

- `frontend/`: Vue 3 + Vite application
- `backend/`: Go API, JWT auth, SQLite persistence
- `Dockerfile`: single-container build for frontend + backend
- `compose.yml`: local Docker deployment

## Hosting With Docker

This repo includes a single-container Docker setup. The image builds the Vue frontend, compiles the Go backend, and serves both from the same container on port `8081`.

### Prerequisites

- Docker
- Docker Compose plugin (`docker compose`)

### Environment Values

You must provide a strong JWT secret before building or starting the container.

Required values:

- `JWT_SECRET`: used to sign JWTs
- `INITIAL_SETUP_KEY`: required for the first admin signup

Optional frontend build values:

- `VITE_API_BASE_URL`: defaults to `/api/v1`
- `VITE_SESSION_TIMEOUT_MINUTES`: defaults to `0`
- `VITE_MAX_ICON_KB`: defaults to `25`

### Build and Run With Compose

From the repo root:

```bash
export JWT_SECRET='replace-this-with-a-strong-random-secret'
export INITIAL_SETUP_KEY='replace-this-with-a-strong-setup-key'
docker compose up --build
```

The app will be available at:

```text
http://localhost:8081
```

The SQLite database is stored in the Docker volume mounted at `/app/data` inside the container.

### Compose Configuration

The included [compose.yml](/home/gourav/shared/projects/go_2fa/compose.yml) already:

- builds from the root [Dockerfile](/home/gourav/shared/projects/go_2fa/Dockerfile)
- exposes port `8081`
- mounts persistent app data at `/app/data`
- injects `JWT_SECRET`
- injects `INITIAL_SETUP_KEY`
- passes frontend `VITE_*` values as Docker build args

You can override the frontend build-time values by exporting them before `docker compose up --build`, for example:

```bash
export VITE_API_BASE_URL=/api/v1
export VITE_SESSION_TIMEOUT_MINUTES=15
export VITE_MAX_ICON_KB=25
```

### Build and Run Without Compose

Build the image:

```bash
docker build \
  --build-arg JWT_SECRET='replace-this-with-a-strong-random-secret' \
  --build-arg VITE_API_BASE_URL='/api/v1' \
  --build-arg VITE_SESSION_TIMEOUT_MINUTES='0' \
  --build-arg VITE_MAX_ICON_KB='25' \
  -t go-2fa-app .
```

Run it:

```bash
docker run --rm \
  -p 8081:8081 \
  -e JWT_SECRET='replace-this-with-a-strong-random-secret' \
  -e INITIAL_SETUP_KEY='replace-this-with-a-strong-setup-key' \
  -v go_2fa_data:/app/data \
  go-2fa-app
```

### Notes For Production

- use a strong, unique `JWT_SECRET`
- use a strong `INITIAL_SETUP_KEY`
- persist `/app/data`
- terminate TLS with a reverse proxy in front of the container
- set `CORS_ALLOWED_ORIGINS` appropriately if you are hosting the frontend and backend on different origins

## Local Development Setup

### Prerequisites

- Go `1.25`
- Node `24`
- npm

### Backend Setup

The backend expects environment variables to be sourced from [backend/dev.env](/home/gourav/shared/projects/go_2fa/backend/dev.env).

Current dev env values include:

- `INITIAL_SETUP_KEY`
- `JWT_SECRET`
- `CORS_ALLOWED_ORIGINS`

Start the backend:

```bash
cd backend
source ./dev.env
go run .
```

The backend runs on:

```text
http://localhost:8081
```

### Frontend Setup

The frontend config lives in [frontend/.env](/home/gourav/shared/projects/go_2fa/frontend/.env).

Current values include:

- `VITE_API_BASE_URL=http://localhost:8081/api/v1`
- `VITE_SESSION_TIMEOUT_MINUTES=0`
- `VITE_MAX_ICON_KB=25`

Install dependencies and start the Vite dev server:

```bash
cd frontend
npm install
npm run dev
```

The frontend runs on:

```text
http://localhost:5173
```

### Local Network Testing

To test from another device on your LAN:

1. Start the frontend on all interfaces:

```bash
cd frontend
npm run dev -- --host 0.0.0.0
```

2. Find your machine's local IP:

```bash
hostname -I
```

3. If needed, update `frontend/.env` so `VITE_API_BASE_URL` points to your machine's LAN IP instead of `localhost`
4. Make sure the backend is started with `backend/dev.env` sourced so `CORS_ALLOWED_ORIGINS` allows your local-network origin

Then open the app on your phone using:

```text
http://<your-lan-ip>:5173
```

## Running Tests

### Frontend

```bash
cd frontend
npm test -- --run
```

### Backend

```bash
cd backend
env GOCACHE=/tmp/go-build-cache go test ./...
```
