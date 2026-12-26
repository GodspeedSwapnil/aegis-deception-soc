# Build context: repo root
FROM node:24-alpine
WORKDIR /repo/frontend
ENV NEXT_TELEMETRY_DISABLED=1
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci
COPY shared/schemas/ts /repo/shared/schemas/ts
COPY frontend ./
ARG NEXT_PUBLIC_BACKEND_WS_URL
ENV NEXT_PUBLIC_BACKEND_WS_URL=$NEXT_PUBLIC_BACKEND_WS_URL
RUN npm run build
USER node
CMD ["npm", "run", "start"]
