FROM node:24 AS frontend-build
WORKDIR /app/frontend

COPY frontend/package*.json ./
RUN npm ci

COPY frontend/ ./

ARG VITE_API_BASE_URL=/api/v1
ARG VITE_SESSION_TIMEOUT_MINUTES=0
ARG VITE_MAX_ICON_KB=25
ENV VITE_API_BASE_URL=${VITE_API_BASE_URL}
ENV VITE_SESSION_TIMEOUT_MINUTES=${VITE_SESSION_TIMEOUT_MINUTES}
ENV VITE_MAX_ICON_KB=${VITE_MAX_ICON_KB}

RUN npm run build


FROM golang:1.25-bookworm AS backend-build
WORKDIR /app/backend

COPY backend/go.mod backend/go.sum ./
RUN go mod download

COPY backend/ ./

# sqlite requires CGO
RUN CGO_ENABLED=1 GOOS=linux go build -o /app/server .


FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates libc6 libsqlite3-0 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY --from=backend-build /app/server /app/server
COPY --from=frontend-build /app/frontend/dist /app/frontend-dist

ARG JWT_SECRET
RUN test -n "$JWT_SECRET" \
    && [ "$JWT_SECRET" != "change-me-in-production" ] \
    && [ "$JWT_SECRET" != "replace-this-with-a-real-secret" ] \
    || (echo "JWT_SECRET build arg must be set to a non-placeholder value" >&2; exit 1)

ENV FRONTEND_DIST_DIR=/app/frontend-dist
ENV JWT_SECRET=${JWT_SECRET}

RUN mkdir -p /app/data

EXPOSE 8081

CMD ["/app/server"]
