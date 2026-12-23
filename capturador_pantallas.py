import asyncio
import os
from playwright.async_api import async_playwright


async def main():
    password = os.environ.get('PKGSYNC_PASSWORD')
    if not password:
        raise RuntimeError('Defina PKGSYNC_PASSWORD antes de ejecutar el capturador')

    async with async_playwright() as p:
        browser = await p.chromium.launch()
        page = await browser.new_page(ignore_https_errors=True)
        await page.goto(os.environ.get('PKGSYNC_URL', 'https://localhost:5000'))
        await page.wait_for_load_state('networkidle')
        await page.fill('input[name="username"]', os.environ.get('PKGSYNC_USER', 'admin'))
        await page.fill('input[name="password"]', password)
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
