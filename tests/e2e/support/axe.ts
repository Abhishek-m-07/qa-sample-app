import AxeBuilder from '@axe-core/playwright';
import { Page, TestInfo } from '@playwright/test';

const TAGS = ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'];

/**
 * Run axe-core against the current page state (WCAG 2.0/2.1 A + AA). The full machine-readable result is attached
 * to the test report; the return value is a short human-readable list so assertion failures stay readable.
 */
export async function audit(page: Page, testInfo: TestInfo, name: string): Promise<string[]> {
  const results = await new AxeBuilder({ page }).withTags(TAGS).analyze();
  await testInfo.attach(`axe-${name}.json`, {
    body: JSON.stringify(results.violations, null, 2),
    contentType: 'application/json',
  });
  return results.violations.map(
    (v) => `${v.id} [${v.impact}] x${v.nodes.length}: ${v.help} -> ${v.nodes.map((n) => n.target.join(' ')).slice(0, 3).join(' | ')}`,
  );
}
