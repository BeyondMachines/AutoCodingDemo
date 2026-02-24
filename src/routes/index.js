const express = require('express');

const router = express.Router();

/**
 * @route   GET /health
 * @desc    Public health check endpoint to monitor service availability
 * @access  Public
 */
router.get('/health', (req, res) => {
  res.status(200).json({
    status: 'UP',
    timestamp: new Date().toISOString(),
    uptime: process.uptime()
  });
});

module.exports = router;