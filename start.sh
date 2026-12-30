#!/bin/sh
cd "$(dirname "$0")" || exit 1
command -v node >/dev/null || { echo "Install Node.js 18+ from https://nodejs.org"; exit 1; }
[ -d node_modules/express ] || npm install || exit 1
node server.js
