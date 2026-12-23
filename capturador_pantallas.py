import asyncio
from playwright.async_api import async_playwright

async def main():
    async with async_playwright() as p:
        # headless=False si quieres ver cómo se abre el navegador (opcional, por defecto es True)
        browser = await p.chromium.launch()
        page = await browser.new_page()
        
        # 1. Navegar a la app (asumiendo que si vas a la raíz te redirige al login)
        await page.goto("http://localhost:5000")
        
        # Esperar a que cargue el formulario de login
        await page.wait_for_load_state('networkidle')

        # 2. Rellenar credenciales
        # IMPORTANTE: Cambia 'tu_usuario' y 'tu_contraseña' por los reales.
        # Si tus campos HTML usan IDs distintos, cambia 'input[name="..."]' por el selector correcto (ej. '#usuario')
        await page.fill('input[name="username"]', 'admin')
        await page.fill('input[name="password"]', 'ValdeCel')
        
        # 3. Hacer clic en el botón de entrar (busca cualquier botón de tipo submit)
        await page.click('button[type="submit"]')
        
        # Esperar a que el login se procese y cargue la vista principal
        await page.wait_for_load_state('networkidle')

        # --- Comienzan las capturas ---

        # Captura de pantalla de la pestaña "Acciones y Ejecución" (pestaña por defecto)
        await page.screenshot(path="captura_acciones.png", full_page=True)
        
        # Captura de pantalla de la pestaña "Visor de Logs"
        await page.click('button#tabBtn-logs')
        await page.wait_for_timeout(500)  # Breve pausa para la transición visual
        await page.screenshot(path="captura_logs.png", full_page=True)
        
        # Captura de pantalla de la pestaña "Editor de Ficheros"
        await page.click('button#tabBtn-editor')
        await page.wait_for_timeout(500)
        await page.screenshot(path="captura_editor.png", full_page=True)
        
        await browser.close()

if __name__ == '__main__':
    asyncio.run(main())
