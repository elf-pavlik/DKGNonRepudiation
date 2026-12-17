FROM node:22-bookworm

WORKDIR /app

RUN apt-get update \
    && apt-get install -y --no-install-recommends python3 make g++ \
    && rm -rf /var/lib/apt/lists/*

RUN corepack enable

# Credo 0.7 (VERA fork of core and didcomm) and the shared agent helper.
COPY lib/credo-ts-core-0.7.5.tgz lib/
COPY lib/credo-ts-didcomm-0.7.5.tgz lib/

WORKDIR /app/demo-issuer

COPY demo-issuer/package.json ./
RUN yarn install

COPY demo-issuer/ ./
COPY lib/vera-agent.js src/vera-agent.js
COPY lib/vera-contexts src/vera-contexts
RUN if [ ! -f config/default.json ] && [ -f config/custom.json ]; then cp config/custom.json config/default.json; fi \
    && yarn build \
    && cp dist/main.js public/main.js

EXPOSE 8080 3011

CMD ["sh", "-c", "if [ ! -f config/default.json ] && [ -f config/custom.json ]; then cp config/custom.json config/default.json; fi; yarn run start-express"]
