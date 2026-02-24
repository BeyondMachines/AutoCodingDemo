/**
 * Health check controller to verify service availability.
 * Provides basic system status, current timestamp, and application version.
 * Verifies connectivity with the primary database.
 */

const db = require('../config/db');

const getHealth = async (req, res) => {
  const healthStatus = {
    status: 'ok',
    timestamp: new Date().toISOString(),
    version: process.env.APP_VERSION || '1.0.0',
  };

  try {
    // Perform a simple heartbeat check to verify database connectivity
    await db.query('SELECT 1');

    return res.status(200).json(healthStatus);
  } catch (error) {
    // Return 503 Service Unavailable if the database is unreachable
    // In a production environment, this error should also be logged to a monitoring service
    return res.status(503).json({
      status: 'error',
      message: 'Service Unavailable',
    });
  }
};

module.exports = {
  getHealth,
};