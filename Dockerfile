FROM node:22-slim
WORKDIR /app
COPY mcp/package*.json mcp/
RUN cd mcp && npm ci --omit=dev
COPY mcp/*.mjs mcp/
COPY detector.js surfaces.js exposure.js zip.js filescan.js office.js pdfscan.js imagescan.js ./
USER node
ENV PORT=8787
EXPOSE 8787
CMD ["node", "mcp/server.mjs"]
