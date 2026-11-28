#!/bin/sh
npm install -r package.json
exec node --v8-pool-size=${WORKERS} app.js
