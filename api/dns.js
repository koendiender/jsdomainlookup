// Vercel function: GET /api/dns?domain=...
const handlers = require('../lib/handlers');

module.exports = { GET: handlers.dns };
