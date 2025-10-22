from detector_enlaces import (
    resolver_redireccion,
    verificar_https_ssl,
    verificar_reputacion_dnsbl,
    consultar_virustotal,
    consultar_ipqualityscore,
    analizar_contenido_html,
)
import sys
import json
import traceback
from urllib.parse import urlparse
sys.path.append(r'c:\Users\Hans\Documents\Detector_enlaces')


url = 'https://www.python.org'
print('INICIANDO DEPURACIÓN PARA:', url, flush=True)
try:
    print('\n1) resolver_redireccion...', flush=True)
    u_fin, hist = resolver_redireccion(url)
    print('  final:', u_fin, flush=True)
    print('  historial:', hist, flush=True)

    print('\n2) verificar_https_ssl...', flush=True)
    ssl_info = verificar_https_ssl(u_fin)
    print('  ssl_info:', ssl_info, flush=True)

    dominio = urlparse(u_fin).netloc.split(':')[0].lower()
    print('\n3) verificar_reputacion_dnsbl...', flush=True)
    dns_enlista, dns_fuentes = verificar_reputacion_dnsbl(dominio)
    print('  en_lista:', dns_enlista, flush=True)
    print('  fuentes:', dns_fuentes, flush=True)

    print('\n4) consultar_virustotal...', flush=True)
    vt_res, vt_stats = consultar_virustotal(u_fin)
    print('  vt_res:', vt_res, flush=True)
    print('  vt_stats:', vt_stats, flush=True)

    print('\n5) consultar_ipqualityscore...', flush=True)
    ipq_res, ipq_data = consultar_ipqualityscore(u_fin)
    print('  ipq_res:', ipq_res, flush=True)
    print('  ipq_data:', ipq_data, flush=True)

    print('\n6) analizar_contenido_html...', flush=True)
    html_res = analizar_contenido_html(u_fin)
    print('  html_res:', json.dumps(
        html_res, ensure_ascii=False, indent=2), flush=True)

    print('\nDEPURACIÓN COMPLETADA', flush=True)
except Exception as e:
    traceback.print_exc()
    print('\nERROR EN DEPURACIÓN:', e, flush=True)
