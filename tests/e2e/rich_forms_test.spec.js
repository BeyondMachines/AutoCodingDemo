const { test, expect } = require('@playwright/test');

/**
 * End-to-End Test Suite: Rich Content Flow
 * Verifies that Markdown and HTML inputs are correctly sanitized, stored, 
 * and rendered without introducing Cross-Site Scripting (XSS) vulnerabilities.
 */

const BASE_URL = process.env.APP_URL || 'http://localhost:3000';
const TEST_USER = process.env.TEST_USER_EMAIL || 'tester@example.com';
const TEST_PASS = process.env.TEST_USER_PASSWORD;

test.describe('Rich Content Security and Rendering', () => {

  test.beforeEach(async ({ page }) => {
    // Navigate to the base URL and authenticate if credentials are provided
    await page.goto(BASE_URL);

    if (TEST_PASS) {
      await page.goto(`${BASE_URL}/login`);
      await page.locator('input[name="email"]').fill(TEST_USER);
      await page.locator('input[name="password"]').fill(TEST_PASS);
      await page.locator('button[type="submit"]').click();
      await expect(page).not.toHaveURL(/.*\/login/);
    }
  });

  /**
   * Test Case: XSS Prevention and HTML Sanitization
   * Input: A payload containing Markdown, safe HTML, and malicious scripts/attributes.
   * Expected: Safe content is rendered; scripts, event handlers, and dangerous tags are stripped.
   */
  test('should sanitize malicious content and prevent XSS execution', async ({ page }) => {
    await page.goto(`${BASE_URL}/editor`);

    const richInput = page.locator('[data-testid="rich-content-input"]');
    const submitBtn = page.locator('[data-testid="submit-btn"]');

    const maliciousPayload = [
      '# Sanity Check',
      'This is **valid** markdown.',
      '<script>window.vulnerable = true;</script>',
      '<img src="invalid-image" onerror="window.vulnerable = true;">',
      '<iframe src="javascript:alert(1)"></iframe>',
      '<a href="javascript:alert(\'XSS\')">Malicious Link</a>',
      '<div onmouseover="window.vulnerable = true">Hover Test</div>'
    ].join('\n');

    await richInput.fill(maliciousPayload);
    await submitBtn.click();

    // Ensure the system redirects to the display view
    await expect(page).toHaveURL(/.*\/view\/.*/);

    const displayArea = page.locator('[data-testid="rich-content-display"]');

    // 1. Verify markdown and safe tags are rendered correctly
    await expect(displayArea.locator('h1')).toHaveText('Sanity Check');
    await expect(displayArea.locator('strong')).toHaveText('valid');

    // 2. Verify scripts are removed from DOM
    const scripts = await displayArea.locator('script').count();
    expect(scripts).toBe(0);

    // 3. Verify iframes are removed
    const iframes = await displayArea.locator('iframe').count();
    expect(iframes).toBe(0);

    // 4. Verify event handlers (onerror, onmouseover) are stripped
    const hasOnerror = await displayArea.evaluate((el) => {
      const img = el.querySelector('img');
      return img ? img.hasAttribute('onerror') : false;
    });
    expect(hasOnerror).toBe(false);

    const hasOnmouseover = await displayArea.evaluate((el) => {
      const div = el.querySelector('div');
      return div ? div.hasAttribute('onmouseover') : false;
    });
    expect(hasOnmouseover).toBe(false);

    // 5. Verify URI scheme sanitization for links
    const linkHref = await displayArea.locator('a').getAttribute('href');
    expect(linkHref).not.toContain('javascript:');

    // 6. Verify no execution occurred in the browser context
    const isVulnerable = await page.evaluate(() => window.vulnerable);
    expect(isVulnerable).toBeUndefined();
  });

  /**
   * Test Case: Input Validation and Length Constraints
   */
  test('should enforce input validation for empty or excessive content', async ({ page }) => {
    await page.goto(`${BASE_URL}/editor`);

    const richInput = page.locator('[data-testid="rich-content-input"]');
    const submitBtn = page.locator('[data-testid="submit-btn"]');

    // Test empty input
    await richInput.fill('   ');
    await submitBtn.click();
    await expect(page.locator('.error-msg')).toBeVisible();

    // Test excessive length (assuming a 10,000 char limit)
    const longString = 'A'.repeat(10001);
    await richInput.fill(longString);
    await submitBtn.click();
    await expect(page.locator('.error-msg')).toContainText(/too long|limit/i);
  });

  /**
   * Test Case: Persistence and Data Integrity
   */
  test('should accurately persist and retrieve formatted content', async ({ page }) => {
    await page.goto(`${BASE_URL}/editor`);

    const testContent = '## Persisted Content\n- Item A\n- Item B\n\n`code block`';
    
    await page.locator('[data-testid="rich-content-input"]').fill(testContent);
    await page.locator('[data-testid="submit-btn"]').click();

    // Refresh or navigate away and back to ensure persistence
    const currentUrl = page.url();
    await page.reload();
    
    const displayArea = page.locator('[data-testid="rich-content-display"]');
    await expect(displayArea.locator('h2')).toHaveText('Persisted Content');
    await expect(displayArea.locator('li')).toHaveCount(2);
    await expect(displayArea.locator('code')).toHaveText('code block');
  });

});