FROM node:24-bookworm-slim@sha256:3638d9a6fe4030bd716be989438248074489337ba3275657f93595428be4fc03 AS build
WORKDIR /workspace/LicoLand/BadTower.js
COPY --from=pactium . /workspace/Meshrix-Platform/Pactium
COPY package.json package-lock.json* ./
COPY packages/station-core/package.json packages/station-core/package.json
COPY packages/plugin-cordinary/package.json packages/plugin-cordinary/package.json
COPY apps/station/package.json apps/station/package.json
RUN npm ci --ignore-scripts
COPY . .
RUN if [ -L node_modules/pactium ]; then \
      npm ci --prefix /workspace/Meshrix-Platform/Pactium --omit=dev --ignore-scripts && \
      rm node_modules/pactium && \
      mkdir -p node_modules/pactium && \
      cp -r /workspace/Meshrix-Platform/Pactium/package.json \
            /workspace/Meshrix-Platform/Pactium/dist \
            /workspace/Meshrix-Platform/Pactium/node_modules \
            node_modules/pactium/; \
    fi

FROM node:24-bookworm-slim@sha256:3638d9a6fe4030bd716be989438248074489337ba3275657f93595428be4fc03
WORKDIR /app
RUN groupadd -r station && useradd -r -g station station
COPY --from=build /workspace/LicoLand/BadTower.js /app
RUN rm -rf /app/.wrangler /app/apps/station/.wrangler && \
    mkdir -p /app/data/state /tmp/.wrangler/tmp && \
    chown -R station:station /app/data /tmp/.wrangler && \
    ln -s /tmp/.wrangler /app/.wrangler && \
    ln -s /tmp/.wrangler /app/apps/station/.wrangler
USER station
EXPOSE 8787
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
  CMD node scripts/container-healthcheck.mjs
ENTRYPOINT ["sh", "scripts/container-entrypoint.sh"]
