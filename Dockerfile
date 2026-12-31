FROM node:22-alpine

RUN apk add --no-cache git

ARG ENTRY_BIN=guards-md
ENV GUARDS_ENTRY_BIN=${ENTRY_BIN}

LABEL org.opencontainers.image.title="guards-md" \
      org.opencontainers.image.source="https://github.com/framerslab/guards.md" \
      org.opencontainers.image.url="https://www.guards.md/" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.description="Deterministic GUARDS.md 1.0 CLI and stdio MCP firewall"

COPY packages/guards-cli/guards-md.mjs \
     packages/guards-cli/guards-core.mjs \
     packages/guards-cli/catalog.json \
     packages/guards-cli/fixtures.json \
     packages/guards-cli/package.json \
     packages/guards-cli/README.md \
     THIRD-PARTY.md \
     LICENSE \
     GUARDS.md \
     /opt/guards-md/

RUN printf '%s\n' \
      "import { runGuardsCli } from './guards-md.mjs';" \
      'const args = process.argv.slice(2);' \
      "if (args[0] === '--version' || args[0] === '-v' || args[0] === 'version') {" \
      "  runGuardsCli(['--version'], 'guards-md');" \
      "} else if (args[0] === '--dir' && !args.includes('--') && args.length === 2 && !process.stdin.isTTY) {" \
      "  runGuardsCli(['mcp-server', ...args], 'guards-md');" \
      '} else {' \
      "  runGuardsCli(args, 'mcp-guards');" \
      '}' \
      > /opt/guards-md/mcp-entry.mjs \
    && printf '%s\n' \
      '#!/bin/sh' \
      'if [ "$1" = "version" ]; then' \
      '  set -- "--version"' \
      'fi' \
      'exec node /opt/guards-md/guards-md.mjs "$@"' \
      > /usr/local/bin/guards-md \
    && cp /usr/local/bin/guards-md /usr/local/bin/guardrails-md \
    && printf '%s\n' \
      '#!/bin/sh' \
      'exec node /opt/guards-md/mcp-entry.mjs "$@"' \
      > /usr/local/bin/mcp-guards \
    && cp /usr/local/bin/mcp-guards /usr/local/bin/mcp-guardrails \
    && printf '%s\n' \
      '#!/bin/sh' \
      'exec "/usr/local/bin/${GUARDS_ENTRY_BIN:-guards-md}" "$@"' \
      > /usr/local/bin/docker-entrypoint.sh \
    && chmod 0755 \
      /opt/guards-md/guards-md.mjs \
      /opt/guards-md/mcp-entry.mjs \
      /usr/local/bin/guards-md \
      /usr/local/bin/guardrails-md \
      /usr/local/bin/mcp-guards \
      /usr/local/bin/mcp-guardrails \
      /usr/local/bin/docker-entrypoint.sh \
    && mkdir -p /workspace \
    && chown -R node:node /workspace /opt/guards-md

WORKDIR /workspace
USER node

ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
