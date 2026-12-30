FROM apify/actor-node-playwright-chrome:20
COPY --chown=myuser:myuser package*.json ./
RUN npm --quiet set progress=false && npm install --omit=dev --no-audit --no-fund
COPY --chown=myuser:myuser . ./
CMD ["node", "src/main.js"]
