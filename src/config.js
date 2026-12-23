'use strict';

const dummyApiKey = 'AIzaSyDummyKeyForBreakAndCatch123456789';

module.exports = {
  port: Number(process.env.PORT) || 3000,
  adminToken: (process.env.ADMIN_TOKEN || '').trim(),
};
