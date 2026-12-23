import asyncio
import os

from playwright.async_api import async_playwright


async def main():
    async with async_playwright() as playwright:
        browser = await playwright.chromium.launch()
        page = await browser.new_page()
        await page.goto(os.environ.get('PKGSYNC_TEST_URL', 'http://127.0.0.1:5000'))
        await page.wait_for_load_state('networkidle')
        await page.fill('input[name="username"]', os.environ.get('PKGSYNC_TEST_USER', 'admin'))
        await page.fill('input[name="password"]', os.environ['PKGSYNC_TEST_PASSWORD'])
        await page.click('button[type="submit"]')
        await page.wait_for_load_state('networkidle')
        await page.screenshot(path='captura_acciones.png', full_page=True)
        await page.click('button#tabBtn-logs')
        await page.wait_for_timeout(500)
        await page.screenshot(path='captura_logs.png', full_page=True)
        await page.click('button#tabBtn-editor')
        await page.wait_for_timeout(500)
        await page.screenshot(path='captura_editor.png', full_page=True)
        await browser.close()


if __name__ == '__main__':
    asyncio.run(main())
