# STAGE 1: Build
FROM node:20-slim AS builder
WORKDIR /app

# Copy dependency manifests
COPY package*.json tsconfig.json ./
RUN npm ci

# Copy source and schemas
COPY src/ ./src/
COPY scripts/ ./scripts/

# Build and generate schema integrity manifest
RUN npm run build

# Remove devDependencies
RUN npm prune --production


# STAGE 2: Runtime (Hardened Distroless)
# Using 'nonroot' tag to ensure no root access by default
FROM gcr.io/distroless/nodejs20-debian12:nonroot
WORKDIR /app

# Copy production artifacts only
COPY --from=builder /app/dist ./dist
COPY --from=builder /app/node_modules ./node_modules
COPY --from=builder /app/package.json ./package.json

# Copy critical schemas into the expected relative path for the binary
COPY --from=builder /app/src/schemas ./dist/schemas

# Set immutable environment invariants
ENV NODE_ENV=production
ENV PORT=8080

# RAM0NA requires POLICY_PATH to be mounted externally
# The container will FAIL-CLOSED if this is missing at boot
ENV POLICY_PATH=/etc/ram0na/policy.json

# Expose the refusal port
EXPOSE 8080

# Run the compiled entry point
# Distroless has no shell (/bin/sh), preventing shell-injection attacks
CMD ["dist/index.js"]
