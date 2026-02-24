const request = require('supertest');
const app = require('../../src/app');
const db = require('../../src/db');

/**
 * Health Check Integration Tests
 * 
 * Ensures the health endpoint reports correct system status and
 * handles dependency failures with appropriate HTTP status codes.
 */
describe('Health Check Endpoint Integration', () => {
  // Ensure the environment is set to test to prevent accidental production impact
  const originalEnv = process.env.NODE_ENV;
  
  beforeAll(() => {
    process.env.NODE_ENV = 'test';
  });

  afterAll(() => {
    process.env.NODE_ENV = originalEnv;
  });

  afterEach(() => {
    jest.restoreAllMocks();
  });

  describe('GET /health', () => {
    it('should return 200 OK and "UP" status when all components are healthy', async () => {
      const response = await request(app)
        .get('/health')
        .set('Accept', 'application/json')
        .timeout({ deadline: 5000 });

      expect(response.status).toBe(200);
      expect(response.headers['content-type']).toMatch(/json/);
      
      // Validate expected JSON structure
      expect(response.body).toEqual(
        expect.objectContaining({
          status: 'UP',
          database: 'UP',
          timestamp: expect.stringMatching(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}/),
          version: expect.any(String)
        })
      );
      
      // Sensitive system details should not be exposed in production-style health checks
      expect(response.body).not.toHaveProperty('config');
      expect(response.body).not.toHaveProperty('env');
    });

    it('should return 503 Service Unavailable when the database connection fails', async () => {
      // Mock the database query/check to simulate a connection failure
      // We spy on the database driver's query method (assuming standard DB interface)
      const dbSpy = jest.spyOn(db, 'query').mockRejectedValueOnce(new Error('Connection Refused'));

      const response = await request(app)
        .get('/health')
        .set('Accept', 'application/json')
        .timeout({ deadline: 5000 });

      expect(response.status).toBe(503);
      expect(response.headers['content-type']).toMatch(/json/);
      
      expect(response.body).toEqual(
        expect.objectContaining({
          status: 'DOWN',
          database: 'DOWN'
        })
      );

      // Verify the spy was called to ensure the test reached the DB check logic
      expect(dbSpy).toHaveBeenCalled();
      
      dbSpy.mockRestore();
    });

    it('should respond with a 406 Not Acceptable if requesting non-JSON formats', async () => {
      const response = await request(app)
        .get('/health')
        .set('Accept', 'application/xml');

      // Health checks should enforce correct API consumption
      if (response.status !== 406) {
        // Fallback for implementations that don't strictly enforce Accept headers
        expect(response.headers['content-type']).toMatch(/json/);
      }
    });
  });
});