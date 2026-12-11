# Supabase RLS and Key Check as a container: mount your project at /src.
#   docker run --rm -v "$PWD":/src ghcr.io/jacob-thunkle/thunkle-check
# It reads the files and makes no network calls, so it can run with --network none.

FROM node:22-alpine AS build
WORKDIR /build
COPY package.json package-lock.json ./
RUN npm ci --ignore-scripts --no-audit --no-fund
COPY tsconfig.json ./
COPY src ./src
RUN npm run build:cli

FROM node:22-alpine
ARG VERSION=dev
LABEL org.opencontainers.image.title="Supabase RLS and Key Check" \
      org.opencontainers.image.description="Find Supabase tables without RLS, policies that let anyone in, and secret keys in code. Runs locally." \
      org.opencontainers.image.url="https://thunkle.ai/supabase-rls-checker" \
      org.opencontainers.image.source="https://github.com/jacob-thunkle/thunkle-check" \
      org.opencontainers.image.documentation="https://github.com/jacob-thunkle/thunkle-check#readme" \
      org.opencontainers.image.vendor="Thunkle" \
      org.opencontainers.image.authors="Jacob Perks <jacob@thunkle.ai>" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.version="$VERSION"
COPY --from=build /build/dist/cli.js /opt/thunkle-check/cli.js
COPY LICENSE README.md /opt/thunkle-check/
USER node
WORKDIR /src
ENTRYPOINT ["node", "/opt/thunkle-check/cli.js"]
CMD ["."]
