/**
 * Health check controller to verify service availability.
 * Provides basic system status, current timestamp, and application version.
 */

const getHealth = (req, res) => {
  const healthStatus = {
    status: 'ok',
    timestamp: new Date().toISOString(),
    version: process.env.APP_VERSION || '1.0.0',
  };

  try {
    return res.status(200).json(healthStatus);
  } catch (error) {
    // In a production environment, errors would be logged to a secure logging service
    return res.status(503).json({
      status: 'error',
      message: 'Service Unavailable',
    });
  }
};

module.exports = {
  getHealth,
};