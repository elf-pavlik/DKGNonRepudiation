FROM node:22-bookworm

WORKDIR /app

RUN apt-get update \
    && apt-get install -y --no-install-recommends python3 make g++ \
    && rm -rf /var/lib/apt/lists/*

RUN corepack enable

# Credo 0.7 (VERA fork of core and didcomm).
COPY lib/credo-ts-core-0.7.5.tgz lib/
COPY lib/credo-ts-didcomm-0.7.5.tgz lib/

WORKDIR /app/demo-user

COPY demo-user/package.json ./
RUN yarn install

COPY demo-user/app.js ./
COPY demo-user/public ./public
COPY demo-user/config ./config

# Shared agent helper and JSON-LD contexts (single source in lib/).
COPY lib/vera-agent.js ./vera-agent.js
COPY lib/vera-contexts ./vera-contexts

EXPOSE 3006 3007

CMD ["sh", "-c", "if [ ! -f config/default.json ] && [ -f config/custom.json ]; then cp config/custom.json config/default.json; fi; node app.js"]
