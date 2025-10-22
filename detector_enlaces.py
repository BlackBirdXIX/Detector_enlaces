# detector_enlaces.py
# Análisis integral de enlaces enmascarados: seguridad, reputación y contenido - Interfaz con tkinter
# Dependencias: requests, beautifulsoup4, python-dotenv, pydnsbl, validators
# Instale: pip install requests beautifulsoup4 python-dotenv pydnsbl validators

import os
import sys
import re
import threading
import queue
import socket
import ssl
import requests
from urllib.parse import urlparse
from bs4 import BeautifulSoup
from dotenv import load_dotenv
import pydnsbl
import validators
import tkinter as tk
from tkinter import ttk, messagebox, scrolledtext

# -------------- Configuración de APIs y Variables de Entorno --------------

# Cargar claves API desde .env o variables del entorno del sistema
load_dotenv()  # .env debe ubicarse en la misma carpeta que el script (ejemplo al final del código)

VT_API_KEY = os.getenv("VIRUSTOTAL_API_KEY")      # API de VirusTotal
IPQS_API_KEY = os.getenv("IPQUALITYSCORE_API_KEY")  # API de IPQualityScore
# Opcional para otros servicios de reputación
REPUTA_API_KEY = os.getenv("REPUTATION_API_KEY")

# URLs base de las APIs
VT_URL = "https://www.virustotal.com/api/v3/urls"
IPQS_URL = "https://ipqualityscore.com/api/json/url/"

# Allowlist de dominios: desde variable de entorno ANALYZER_ALLOWLIST (coma-separada)
# o desde un fichero `.allowlist` en el mismo directorio (una línea por dominio).


def _load_allowlist():
    s = os.getenv('ANALYZER_ALLOWLIST', '')
    items = [i.strip().lower() for i in s.split(',') if i.strip()]
    path = os.path.join(os.path.dirname(__file__), '.allowlist')
    if os.path.exists(path):
        try:
            with open(path, 'r', encoding='utf-8') as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith('#'):
                        items.append(line.lower())
        except Exception:
            pass
    return set(items)


ALLOWLIST = _load_allowlist()

# Chequeo de claves
if not VT_API_KEY or not IPQS_API_KEY:
    print("ADVERTENCIA: Faltan variables de entorno para las APIs. Cree un archivo .env con las claves.")
    # El programa continuará, pero sin análisis de reputación avanzada.

# -------------- Validación de Formato de URL --------------


def es_url_valida(url):
    """
    Valida sintácticamente una URL con múltiples aproximaciones.
    """
    url = url.strip()
    if not url:
        return False
    # Validación básica por expresiones regulares (acepta http(s)://... o ftp...)
    regex = re.compile(
        r'^(?:http|ftp)s?://'  # http:// o https://
        # dominio
        r'(?:(?:[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?\.)+(?:[A-Z]{2,6}\.?|[A-Z0-9-]{2,}\.?)|'
        r'localhost|'  # localhost
        r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})'  # ...o ip
        r'(?::\d+)?'  # puerto opcional
        r'(?:/?|[/?]\S+)$', re.IGNORECASE
    )
    if re.match(regex, url):
        return True
    # Alternativa: con urllib y validadores
    try:
        result = urlparse(url)
        return all([result.scheme in ('http', 'https', 'ftp'), result.netloc])
    except Exception:
        return False
    # Fallback
    return validators.url(url)

# -------------- Resolución de Redirecciones HTTP -------------


def resolver_redireccion(url):
    """
    Sigue las redirecciones y devuelve el destino final y el historial.
    """
    try:
        r = requests.get(url, allow_redirects=True, timeout=10,
                         headers={"User-Agent": "Mozilla/5.0"})
        final_url = r.url
        historial = [resp.url for resp in r.history]
        return final_url, historial
    except requests.exceptions.RequestException:
        return url, []  # Si falla la petición, devolver original

# -------------- Verificación de HTTPS y Certificados ----------


def verificar_https_ssl(url):
    """
    Comprueba soporte de HTTPS y validez de certificado SSL/TLS.
    """
    result = {"https": False, "ssl_ok": False,
              "cert_info": None, "mensaje": ""}
    parsed = urlparse(url)
    host = parsed.hostname
    if parsed.scheme != "https":
        result["mensaje"] = "No se detecta HTTPS."
        return result
    result["https"] = True
    try:
        # Intentar conectar usando ssl y extraer資訊 del certificado
        context = ssl.create_default_context()
        with socket.create_connection((host, 443), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                result["ssl_ok"] = True
                result["cert_info"] = cert
                result["mensaje"] = "Certificado SSL válido para este dominio."
    except Exception as e:
        result["mensaje"] = f"Problema al verificar SSL/TLS: {e}"
    return result

# -------------- Análisis de Reputación de Dominio --------------


def verificar_reputacion_dnsbl(dominio):
    """
    Consulta listas negras DNSBL con pydnsbl. Devuelve True si está listado.
    """
    checker = pydnsbl.DNSBLDomainChecker()
    try:
        resultado = checker.check(dominio)
        return resultado.blacklisted, resultado.detected_by
    except Exception:
        return False, {}


def analizar_api_reputacion(dominio):
    """
    Consulta API de reputación de dominio de ZylaLabs (opcional).
    """
    if not REPUTA_API_KEY:
        return None
    try:
        url = f"https://zylalabs.com/api/4096/reputaci%C3%B3n+de+dominio.+api/4948/obtener+reputaci%C3%B3n.?domain={dominio}"
        headers = {'Authorization': f'Bearer {REPUTA_API_KEY}'}
        r = requests.get(url, headers=headers, timeout=8)
        if r.ok:
            data = r.json()
            puntaje = int(data.get('reputation', 0))
            return puntaje
    except Exception:
        return None
    return None

# -------------- Consulta a VirusTotal API ----------------------


def consultar_virustotal(url):
    """
    Analiza una url en VirusTotal con clave API personal.
    """
    if not VT_API_KEY:
        return "Sin clave", None
    try:
        # Paso 1: Enviar a scan (POST)
        headers = {"x-apikey": VT_API_KEY}
        resp = requests.post(VT_URL, headers=headers,
                             data={"url": url}, timeout=12)
        if resp.status_code not in (200, 201):
            return "Error en la API VT", None
        json_resp = resp.json()
        dato_id = json_resp.get("data", {}).get("id", "")
        if not dato_id:
            return "No se pudo obtener id VT", None
        # Paso 2: Obtener el reporte (GET)
        req_url = f"{VT_URL}/{dato_id}"
        scan = requests.get(req_url, headers=headers, timeout=12)
        if scan.ok:
            resultado = scan.json()
            # Motores de análisis y sumario
            stats = resultado['data']['attributes']['last_analysis_stats']
            malo = stats.get('malicious', 0)
            sospechoso = stats.get('suspicious', 0)
            harmless = stats.get('harmless', 0)
            undetected = stats.get('undetected', 0)
            total = sum(stats.values())
            # Considerar malicioso si >= 2 AV lo marcan
            return f"Maliciosos: {malo}, Sospechosos: {sospechoso}, Inofensivos: {harmless}, No detectados: {undetected}, Total: {total}", stats
    except Exception as e:
        return f"Error: {e}", None
    return "Error desconocido", None

# -------------- Consulta a IPQualityScore API -------------------


def consultar_ipqualityscore(url):
    """
    Analiza la url (o dominio) usando la API IPQualityScore. Requiere key.
    """
    if not IPQS_API_KEY:
        return "Sin clave", None
    # Se asume análisis de URL
    try:
        endpoint = f"https://ipqualityscore.com/api/json/url/{IPQS_API_KEY}/{url}"
        r = requests.get(endpoint, timeout=10)
        if r.ok:
            json_data = r.json()
            sus = json_data.get("suspicious", False)
            malic = json_data.get("malicious", False)
            phish = json_data.get("phishing", False)
            score = json_data.get("risk_score", 0)
            return f"Malicioso: {malic}, Sospechoso: {sus}, Phishing: {phish}, Riesgo: {score}/100", json_data
    except Exception as e:
        return f"Error: {e}", None
    return "Error desconocido", None

# -------------- Análisis de Contenido HTML ----------------------


def analizar_contenido_html(url):
    """
    Descarga y analiza el HTML de la url final para detectar phishing/patrones.
    """
    try:
        html = requests.get(url, timeout=8, headers={
                            "User-Agent": "Mozilla/5.0"}).text
        soup = BeautifulSoup(html, "html.parser")
        # Deteción básica: cuenta de formularios, palabras phishing, enlaces extraños
        forms = soup.find_all("form")
        links = [a.get("href") for a in soup.find_all("a", href=True)]
        inputs = soup.find_all("input")
        patrones = ["login", "contraseña", "password",
                    "iniciar sesión", "actualiza tu cuenta", "banco", "paypal"]
        texto = soup.get_text(separator=" ", strip=True).lower()
        alerta_palabras = [p for p in patrones if p in texto]
        dominios_links = []
        parsed_target = urlparse(url)
        base_host = parsed_target.hostname.lower() if parsed_target.hostname else ''
        # Pequeña lista blanca de dominios benignos muy comunes (CDNs, repositorios, analíticas públicas)
        whitelist = {
            'github.com', 'gitlab.com', 'pypi.org', 'cdnjs.cloudflare.com', 'cdn.jsdelivr.net',
            'google.com', 'fonts.gstatic.com', 'fonts.googleapis.com', 'twitter.com', 'linkedin.com'
        }
        for l in links:
            try:
                u = urlparse(l)
            except Exception:
                continue
            if not u.netloc:
                continue
            host = u.netloc.lower()
            # Ignorar subdominios del propio dominio objetivo
            if base_host and host.endswith(base_host):
                continue
            # Ignorar dominios en la lista blanca
            if any(host == w or host.endswith('.' + w) for w in whitelist):
                continue
            dominios_links.append(host)
        dominios_otros = list(set(dominios_links))
        resultado = {
            "formularios": len(forms),
            "inputs": len(inputs),
            "palabras_alerta": alerta_palabras,
            "dominios_otros": dominios_otros
        }
        # Heurística básica: si muchos formularios, palabras clave y enlaces externos
        # Elevar umbral de dominios externos sospechosos para evitar falsos positivos en sitios legítimos
        if resultado["formularios"] >= 2 or len(alerta_palabras) >= 2 or len(dominios_otros) >= 3:
            resultado["sospechoso"] = True
        else:
            resultado["sospechoso"] = False
        return resultado
    except Exception as e:
        return {"error": str(e)}

# -------------- Integración Final y Cálculo de Severidad ---------


def clasificar_enlace(resultados):
    """
    Clasifica el enlace como 'seguro', 'sospechoso' o 'malicioso' por consenso multi-capa.
    """
    score = 0
    motivos = []
    breakdown = {"ssl": 0, "dnsbl": 0,
                 "virustotal": 0, "ipquality": 0, "html": 0}
    # Peso por cada módulo
    if resultados.get("ssl", {}).get("https") and resultados.get("ssl", {}).get("ssl_ok"):
        score += 1
        breakdown["ssl"] = 1
    else:
        motivos.append("No soporta HTTPS o certificado inválido.")

    if resultados.get("dnsbl", {}).get("en_lista"):
        score += 4
        breakdown["dnsbl"] = 4
        motivos.append("Dominio listado en DNSBL.")

    vt_stats = resultados.get("virustotal", {}).get("stats")
    if vt_stats:
        mal = vt_stats.get("malicious", 0)
        sos = vt_stats.get("suspicious", 0)
        if mal >= 2 or sos >= 2:
            score += 8
            breakdown["virustotal"] = 8
            motivos.append("Marcado como malicioso/sospechoso en VirusTotal.")

    ipq = resultados.get("ipquality", {}).get("data")
    if ipq:
        if ipq.get("malicious", False):
            score += 8
            breakdown["ipquality"] = 8
            motivos.append("Marcado como malicioso en IPQualityScore.")
        elif ipq.get("suspicious", False):
            score += 3
            breakdown["ipquality"] = 3
            motivos.append("Marcado como sospechoso en IPQualityScore.")
        if ipq.get("phishing", False):
            motivos.append("Detectado como phishing en IPQualityScore.")

    # Heurística HTML menos agresiva: menor peso para evitar falsos positivos en sitios legítimos
    if resultados.get("html", {}).get("sospechoso"):
        score += 1
        breakdown["html"] = 1
        motivos.append("Patrones sospechosos en el HTML y enlaces externos.")

    # Criterio final
    if score >= 8:
        estado = "Malicioso"
    elif score >= 4:
        # Requerir umbral ligeramente más alto para 'Sospechoso' para reducir falsos positivos
        estado = "Sospechoso"
    else:
        estado = "Seguro"
    return estado, motivos, score, breakdown

# -------------- INTERFAZ GRÁFICA tkinter ------------------------


class AnalizadorEnlacesApp:
    def __init__(self, root):
        self.root = root
        self.root.title("Analizador de Enlaces Enmascarados - Seguridad URL")
        self.root.geometry("700x600")
        self.root.resizable(False, False)
        self.style = ttk.Style()
        self.style.theme_use("clam")
        self._constructor_widgets()
        self.queue = queue.Queue()

    def _constructor_widgets(self):
        # Etiqueta principal
        ttk.Label(self.root, text="Ingrese el enlace enmascarado o sospechoso a analizar:",
                  font=("Segoe UI", 13, "bold")).pack(pady=10)
        # Cuadro de entrada
        self.url_var = tk.StringVar()
        entrada = ttk.Entry(self.root, textvariable=self.url_var,
                            width=90, font=("Segoe UI", 11))
        entrada.pack(pady=5)
        entrada.focus_set()

        # Botón de análisis
        self.boton = ttk.Button(
            self.root, text="Analizar Enlace", command=self.iniciar_analisis)
        self.boton.pack(pady=10)

        # Resultado general
        self.resultado_var = tk.StringVar()
        self.label_resultado = ttk.Label(self.root, textvariable=self.resultado_var,
                                         font=("Segoe UI", 14, "bold"))
        self.label_resultado.pack(pady=6)

        # Caja de texto con reporte técnico
        self.texto = scrolledtext.ScrolledText(
            self.root, width=88, height=22, font=("Consolas", 9))
        self.texto.pack(padx=8, pady=5, fill='both', expand=False)
        self.texto.config(state="disabled")

        # Pie de página / instrucciones
        ttk.Label(self.root, text="Por favor, nunca ingrese contraseñas aquí. Claves API son gestionadas de forma segura.",
                  foreground="#666", font=("Segoe UI", 8, "italic")).pack(pady=2)

    def iniciar_analisis(self):
        url = self.url_var.get().strip()
        if not es_url_valida(url):
            messagebox.showerror(
                "URL inválida", "Por favor ingrese una URL válida (debe comenzar con http:// o https://)")
            return
        self.resultado_var.set("Analizando, por favor espere...")
        self.boton.config(state=tk.DISABLED)
        self.texto.config(state="normal")
        self.texto.delete(1.0, tk.END)
        self.texto.insert(tk.END, "Iniciando análisis multifactor...\n")
        self.texto.config(state="disabled")
        # Análisis en subproceso para no bloquear interfaz
        threading.Thread(target=self.encolar_analisis,
                         args=(url,), daemon=True).start()
        self.root.after(50, self.chequear_resultado)

    def encolar_analisis(self, url):
        try:
            reporte = self.ejecutar_analisis(url)
            self.queue.put(reporte)
        except Exception as e:
            self.queue.put({"error": str(e)})

    def chequear_resultado(self):
        try:
            reporte = self.queue.get_nowait()
        except queue.Empty:
            self.root.after(100, self.chequear_resultado)
            return
        self.presentar_resultado(reporte)
        self.boton.config(state=tk.NORMAL)

    def ejecutar_analisis(self, url):
        # 1. Resolución de redirecciones
        url_fin, redirs = resolver_redireccion(url)
        dominio = urlparse(url_fin).netloc.split(":")[0].lower()
        # Comprobar allowlist rápida: si el dominio está en ella, lo marcamos como seguro y devolvemos informe básico
        if dominio in ALLOWLIST:
            resultados = {
                "url_inicial": url, "url_final": url_fin, "redirecciones": redirs,
                "ssl": verificar_https_ssl(url_fin),
                "dnsbl": {"en_lista": False, "fuentes": {}},
                "virustotal": {"texto": "Allowlist: no consultado", "stats": None},
                "ipquality": {"texto": "Allowlist: no consultado", "data": None},
                "html": {"formularios": 0, "inputs": 0, "palabras_alerta": [], "dominios_otros": [], "sospechoso": False},
                "allowlisted": True
            }
            return {"estado": "Seguro", "motivos": ["Dominio en allowlist local"], "score": 0, "breakdown": {"ssl": 0, "dnsbl": 0, "virustotal": 0, "ipquality": 0, "html": 0}, "resultados": resultados}
        # 2. SSL/HTTPS
        ssl_info = verificar_https_ssl(url_fin)
        # 3. DNSBL
        enlista, fuentes = verificar_reputacion_dnsbl(dominio)
        # 4. VirusTotal
        vt_res, vt_stats = consultar_virustotal(url_fin)
        # 5. IPQualityScore
        ipq_res, ipq_data = consultar_ipqualityscore(url_fin)
        # 6. HTML
        html_result = analizar_contenido_html(url_fin)

        resultados = {
            "url_inicial": url, "url_final": url_fin, "redirecciones": redirs,
            "ssl": ssl_info,
            "dnsbl": {"en_lista": enlista, "fuentes": fuentes},
            "virustotal": {"texto": vt_res, "stats": vt_stats},
            "ipquality": {"texto": ipq_res, "data": ipq_data},
            "html": html_result
        }
        estado, motivos, score, breakdown = clasificar_enlace(resultados)
        return {"estado": estado, "motivos": motivos, "score": score, "breakdown": breakdown, "resultados": resultados}

    def presentar_resultado(self, reporte):
        self.texto.config(state="normal")
        self.texto.delete(1.0, tk.END)
        if "error" in reporte:
            self.resultado_var.set("¡Error en el análisis!")
            self.texto.insert(tk.END, f"{reporte['error']}\n")
            self.texto.config(state="disabled")
            return
        estado = reporte["estado"]
        motivos = reporte["motivos"]
        res = reporte["resultados"]
        color = {"Seguro": "#128C00", "Sospechoso": "#F1C232",
                 "Malicioso": "#E41F1F"}[estado]
        self.resultado_var.set(f"Resultado: {estado.upper()}")

        self.label_resultado.config(foreground=color)

        self.texto.insert(tk.END, "ENLACE INGRESADO: %s\n" %
                          res['url_inicial'])
        self.texto.insert(
            tk.END, "Enlace final tras redirecciones: %s\n" % res['url_final'])
        if res['redirecciones']:
            self.texto.insert(tk.END, "Historial de redirecciones:\n")
            for i, url_hist in enumerate(res['redirecciones']):
                self.texto.insert(tk.END, f"  {i+1}. {url_hist}\n")
        self.texto.insert(tk.END, "\n")
        # Mostrar score y desglose si están disponibles
        score = reporte.get('score')
        breakdown = reporte.get('breakdown')
        if score is not None:
            self.texto.insert(tk.END, f"Puntaje de riesgo (score): {score}\n")
        if breakdown:
            self.texto.insert(tk.END, f"Desglose: {breakdown}\n")
        self.texto.insert(tk.END, "⬩ Verificación HTTPS/SSL:\n")
        self.texto.insert(
            tk.END, f"    Soporte HTTPS: {res['ssl']['https']}, Certificado válido: {res['ssl']['ssl_ok']}\n")
        if res['ssl'].get("cert_info"):
            expira = res['ssl']["cert_info"].get("notAfter")
            self.texto.insert(tk.END, f"    Certificado expira: {expira}\n")
        self.texto.insert(tk.END, f"    Detalle: {res['ssl']['mensaje']}\n")

        self.texto.insert(tk.END, "\n⬩ Análisis DNSBL:\n")
        self.texto.insert(
            tk.END, f"    En listas negras: {res['dnsbl']['en_lista']}\n")
        if res['dnsbl']['fuentes']:
            self.texto.insert(tk.END, "    DNSBLs detectadas:\n")
            for fuente in res['dnsbl']['fuentes']:
                self.texto.insert(tk.END, f"      - {fuente}\n")
        self.texto.insert(tk.END, "\n⬩ VirusTotal:\n")
        self.texto.insert(tk.END, f"    {res['virustotal']['texto']}\n")
        self.texto.insert(tk.END, "\n⬩ IPQualityScore:\n")
        self.texto.insert(tk.END, f"    {res['ipquality']['texto']}\n")
        self.texto.insert(tk.END, "\n⬩ Análisis del HTML:\n")
        if 'error' in res['html']:
            self.texto.insert(
                tk.END, f"    Error en análisis HTML: {res['html']['error']}\n")
        else:
            self.texto.insert(
                tk.END, f"    Formularios: {res['html']['formularios']}, Inputs: {res['html']['inputs']}\n")
            self.texto.insert(
                tk.END, f"    Palabras clave de alerta: {res['html']['palabras_alerta']}\n")
            self.texto.insert(
                tk.END, f"    Otros dominios detectados en enlaces: {res['html']['dominios_otros']}\n")
            self.texto.insert(
                tk.END, f"    ¿Patrones sospechosos?: {res['html'].get('sospechoso', False)}\n")
        self.texto.insert(
            tk.END, "\n⬩ Motivos/alertas que influyeron en la decisión:\n")
        for motivo in motivos:
            self.texto.insert(tk.END, f"   • {motivo}\n")
        self.texto.insert(tk.END, "\n---\n")
        self.texto.insert(
            tk.END, "Este informe es solo orientativo y no garantiza la autenticidad real de cada sitio. ¡Nunca introduzca sus credenciales en páginas desconocidas!\n")
        self.texto.config(state="disabled")

# -------------- Ejecución Principal ----------------------------


def main():
    root = tk.Tk()
    app = AnalizadorEnlacesApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()

# -------- Ejemplo de archivo .env -------

"""
# Cree un archivo llamado .env en la misma carpeta que este script con el siguiente contenido:
VIRUSTOTAL_API_KEY=tu_clave_api_virustotal
IPQUALITYSCORE_API_KEY=tu_clave_api_ipqs
# (Opcional para otros servicios)
REPUTATION_API_KEY=tu_clave_api_de_reputacion
"""
