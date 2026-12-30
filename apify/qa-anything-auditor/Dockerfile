FROM apify/actor-node-playwright-chrome:20
COPY --chown=myuser:myuser package*.json ./
RUN npm install --omit=dev --no-audit --no-fund && npx playwright install chromium
COPY --chown=myuser:myuser . ./
CMD ["node", "src/main.js"]
