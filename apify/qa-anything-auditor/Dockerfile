FROM apify/actor-node:20
USER root
COPY package*.json ./
RUN npm install --omit=dev --no-audit --no-fund && npx playwright install --with-deps chromium
COPY . ./
CMD ["node", "src/main.js"]
