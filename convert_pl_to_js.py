#!/usr/bin/env python3
"""
convert_pl_to_js.py
Lee seguridad.pl y genera kb.js — la base de conocimiento
lista para ser consumida por el navegador sin backend.
"""
import re, json, sys, os

def limpiar(s):
    return s.strip().strip("'\"")

def parse_prolog(path):
    with open(path, encoding='utf-8') as f:
        raw = f.read()

    # Quitar comentarios de línea
    raw = re.sub(r'%[^\n]*', '', raw)
    # Quitar saltos de línea internos en cláusulas (unir hasta el punto final)
    raw = re.sub(r'\n\s+', ' ', raw)

    sintomas       = []
    factores       = []
    certezas       = {}
    severidades    = {}
    mitigaciones   = {}
    reglas         = []   # lista de {id, head, body:[sintomas]}
    kill_chains    = []

    # Etiquetas legibles para síntomas
    labels = {
        'trafico_inusual_saliente':                  'Tráfico inusual saliente',
        'latencia_alta_repentina':                   'Latencia alta repentina',
        'conexiones_multiples_puerto_desconocido':   'Conexiones a puertos desconocidos',
        'paquetes_malformados_detectados':            'Paquetes malformados detectados',
        'escaneo_de_puertos_detectado':              'Escaneo de puertos detectado',
        'solicitudes_icmp_masivas':                  'Solicitudes ICMP masivas',
        'trafico_cifrado_no_autorizado':             'Tráfico cifrado no autorizado',
        'arp_spoofing_detectado':                    'ARP spoofing detectado',
        'dns_queries_anormales':                     'DNS queries anómalas',
        'conexion_activa_ip_blacklist':              'Conexión activa a IP blacklist',
        'cpu_al_100_sin_proceso_visible':            'CPU al 100% sin proceso visible',
        'procesos_ocultos_detectados':               'Procesos ocultos detectados',
        'archivos_sistema_modificados':              'Archivos de sistema modificados',
        'servicios_desconocidos_activos':            'Servicios desconocidos activos',
        'logs_del_sistema_borrados':                 'Logs del sistema borrados',
        'cuentas_de_usuario_nuevas_no_autorizadas':  'Cuentas de usuario no autorizadas',
        'escalacion_de_privilegios_detectada':       'Escalación de privilegios detectada',
        'modificacion_de_sudoers':                   'Modificación de sudoers',
        'cron_jobs_no_autorizados':                  'Cron jobs no autorizados',
        'kernel_modules_sospechosos_cargados':       'Módulos de kernel sospechosos',
        'multiples_intentos_login_fallidos':         'Múltiples intentos de login fallidos',
        'login_exitoso_horario_inusual':             'Login exitoso en horario inusual',
        'login_desde_ip_extranjera':                 'Login desde IP extranjera',
        'cambio_de_contrasena_no_solicitado':        'Cambio de contraseña no solicitado',
        'token_mfa_rechazado_repetidamente':         'Token MFA rechazado repetidamente',
        'sesion_activa_usuario_desconectado':        'Sesión activa de usuario desconectado',
        'errores_sql_en_logs':                       'Errores SQL en logs',
        'parametros_url_con_codigo_sql':             'Parámetros URL con código SQL',
        'respuesta_http_500_masiva':                 'Respuesta HTTP 500 masiva',
        'peticiones_get_excesivas_un_ip':            'Peticiones GET excesivas de una IP',
        'subida_archivos_ejecutables_no_autorizada': 'Subida de archivos ejecutables',
        'payloads_xss_en_formularios':               'Payloads XSS en formularios',
        'path_traversal_en_peticiones':              'Path traversal en peticiones',
        'solicitudes_xmlrpc_excesivas':              'Solicitudes XML-RPC excesivas',
        'archivos_cifrados_extension_desconocida':   'Archivos cifrados con extensión desconocida',
        'nota_rescate_detectada':                    'Nota de rescate detectada',
        'acceso_masivo_a_base_de_datos':             'Acceso masivo a base de datos',
        'exfiltracion_de_datos_detectada':           'Exfiltración de datos detectada',
        'backup_eliminado_sin_autorizacion':         'Backup eliminado sin autorización',
        'compresion_masiva_de_archivos_repentina':   'Compresión masiva de archivos repentina',
        'correo_con_adjunto_ejecutable_recibido':    'Correo con adjunto ejecutable recibido',
        'enlace_phishing_en_correo_interno':         'Enlace de phishing en correo interno',
        'correo_enviado_masivamente_sin_autorizacion':'Correo enviado masivamente sin autorización',
        'dominio_remitente_suplantado':              'Dominio remitente suplantado',
    }

    # Categorías de síntomas
    categorias = {
        'Red / Tráfico': [
            'trafico_inusual_saliente','latencia_alta_repentina',
            'conexiones_multiples_puerto_desconocido','paquetes_malformados_detectados',
            'escaneo_de_puertos_detectado','solicitudes_icmp_masivas',
            'trafico_cifrado_no_autorizado','arp_spoofing_detectado',
            'dns_queries_anormales','conexion_activa_ip_blacklist',
        ],
        'Sistema Operativo': [
            'cpu_al_100_sin_proceso_visible','procesos_ocultos_detectados',
            'archivos_sistema_modificados','servicios_desconocidos_activos',
            'logs_del_sistema_borrados','cuentas_de_usuario_nuevas_no_autorizadas',
            'escalacion_de_privilegios_detectada','modificacion_de_sudoers',
            'cron_jobs_no_autorizados','kernel_modules_sospechosos_cargados',
        ],
        'Autenticación': [
            'multiples_intentos_login_fallidos','login_exitoso_horario_inusual',
            'login_desde_ip_extranjera','cambio_de_contrasena_no_solicitado',
            'token_mfa_rechazado_repetidamente','sesion_activa_usuario_desconectado',
        ],
        'Web / Aplicación': [
            'errores_sql_en_logs','parametros_url_con_codigo_sql',
            'respuesta_http_500_masiva','peticiones_get_excesivas_un_ip',
            'subida_archivos_ejecutables_no_autorizada','payloads_xss_en_formularios',
            'path_traversal_en_peticiones','solicitudes_xmlrpc_excesivas',
        ],
        'Datos / Almacenamiento': [
            'archivos_cifrados_extension_desconocida','nota_rescate_detectada',
            'acceso_masivo_a_base_de_datos','exfiltracion_de_datos_detectada',
            'backup_eliminado_sin_autorizacion','compresion_masiva_de_archivos_repentina',
        ],
        'Correo Electrónico': [
            'correo_con_adjunto_ejecutable_recibido','enlace_phishing_en_correo_interno',
            'correo_enviado_masivamente_sin_autorizacion','dominio_remitente_suplantado',
        ],
    }

    amenaza_labels = {
        'ataque_ddos':            'Ataque DDoS',
        'escaneo_reconocimiento': 'Escaneo de reconocimiento',
        'ataque_mitm':            'Ataque MITM',
        'intrusion_activa':       'Intrusión activa',
        'rootkit_presente':       'Rootkit presente',
        'escalacion_privilegios': 'Escalación de privilegios',
        'fuerza_bruta':           'Fuerza bruta',
        'acceso_no_autorizado':   'Acceso no autorizado',
        'inyeccion_sql':          'Inyección SQL',
        'ataque_xss':             'Ataque XSS',
        'ataque_lfi_rfi':         'Ataque LFI/RFI',
        'web_scraping_agresivo':  'Web scraping agresivo',
        'ransomware_activo':      'Ransomware activo',
        'exfiltracion_datos':     'Exfiltración de datos',
        'ataque_phishing':        'Phishing',
        'c2_activo':              'C2 activo (Command & Control)',
        'apt_persistencia':       'APT — Persistencia',
        'movimiento_lateral':     'Movimiento lateral',
    }

    kill_chain_labels = {
        'apt_kill_chain':          'APT Kill Chain completa',
        'ransomware_c2':           'Ransomware + C2',
        'intrusion_web_pivoting':  'Intrusión Web + Pivoting',
    }

    # ── Parsear certezas ──────────────────────────────────
    for m in re.finditer(r'certeza\((\w+),\s*([\d.]+)\)', raw):
        certezas[m.group(1)] = float(m.group(2))

    # ── Parsear severidades ───────────────────────────────
    for m in re.finditer(r'nivel_severidad\((\w+),\s*(\w+)\)', raw):
        severidades[m.group(1)] = m.group(2)

    # ── Parsear mitigaciones ──────────────────────────────
    for m in re.finditer(r"mitigacion\((\w+),\s*'([^']+)'\)", raw, re.DOTALL):
        mitigaciones[m.group(1)] = m.group(2).strip()

    # ── Parsear reglas diagnostico/1 ──────────────────────
    rule_id = 1
    for m in re.finditer(
        r'diagnostico\((\w+)\)\s*:-\s*((?:sintoma\(\w+\)[,\s]*)+)\.', raw):
        head  = m.group(1)
        body_raw = m.group(2)
        body  = re.findall(r'sintoma\((\w+)\)', body_raw)
        reglas.append({
            'id':   f'R{rule_id:02d}',
            'head': head,
            'body': body,
        })
        rule_id += 1

    # ── Parsear kill chains ───────────────────────────────
    for m in re.finditer(
        r'ataque_complejo\((\w+)\)\s*:-\s*((?:diagnostico\(\w+\)[,\s]*)+)\.', raw):
        kc_id   = m.group(1)
        reqs_raw = m.group(2)
        reqs    = re.findall(r'diagnostico\((\w+)\)', reqs_raw)
        kill_chains.append({
            'id':    kc_id,
            'label': kill_chain_labels.get(kc_id, kc_id),
            'reqs':  reqs,
        })

    # ── Parsear factores de riesgo ────────────────────────
    for m in re.finditer(r'factor_riesgo\((\w+)\)', raw):
        factores.append(m.group(1))

    # ── Construir lista de síntomas con categoría ─────────
    cat_map = {}
    for cat, syms in categorias.items():
        for s in syms:
            cat_map[s] = cat

    for sym_id, label in labels.items():
        sintomas.append({
            'id':       sym_id,
            'label':    label,
            'categoria': cat_map.get(sym_id, 'Otros'),
        })

    # ── Construir amenazas (head únicos de reglas) ─────────
    amenazas_vistas = {}
    for r in reglas:
        h = r['head']
        if h not in amenazas_vistas:
            amenazas_vistas[h] = {
                'id':         h,
                'label':      amenaza_labels.get(h, h.replace('_',' ').title()),
                'certeza':    certezas.get(h, 0),
                'severidad':  severidades.get(h, 'bajo'),
                'mitigacion': mitigaciones.get(h, ''),
                'reglas':     [],
            }
        amenazas_vistas[h]['reglas'].append(r['id'])

    amenazas = list(amenazas_vistas.values())

    kb = {
        'meta': {
            'version':    '2.0',
            'lenguaje':   'SWI-Prolog',
            'dominio':    'Seguridad Informática',
            'total_sintomas':  len(sintomas),
            'total_amenazas':  len(amenazas),
            'total_reglas':    len(reglas),
            'total_factores':  len(factores),
            'total_killchains': len(kill_chains),
        },
        'categorias':   list(categorias.keys()),
        'sintomas':     sintomas,
        'factores':     factores,
        'amenazas':     amenazas,
        'reglas':       reglas,
        'kill_chains':  kill_chains,
    }
    return kb

def main():
    pl_path = sys.argv[1] if len(sys.argv) > 1 else 'seguridad.pl'
    out_path = sys.argv[2] if len(sys.argv) > 2 else 'kb.js'

    if not os.path.exists(pl_path):
        print(f'ERROR: No se encontró {pl_path}')
        sys.exit(1)

    kb = parse_prolog(pl_path)
    js = 'const KB = ' + json.dumps(kb, ensure_ascii=False, indent=2) + ';\n'

    with open(out_path, 'w', encoding='utf-8') as f:
        f.write(js)

    print(f'✓ Convertido: {pl_path} → {out_path}')
    print(f'  {kb["meta"]["total_sintomas"]} síntomas · '
          f'{kb["meta"]["total_reglas"]} reglas · '
          f'{kb["meta"]["total_amenazas"]} amenazas · '
          f'{kb["meta"]["total_killchains"]} kill chains')

if __name__ == '__main__':
    main()
