const KB = {
  "meta": {
    "version": "2.0",
    "lenguaje": "SWI-Prolog",
    "dominio": "Seguridad Informática",
    "total_sintomas": 44,
    "total_amenazas": 18,
    "total_reglas": 21,
    "total_factores": 13,
    "total_killchains": 3
  },
  "categorias": [
    "Red / Tráfico",
    "Sistema Operativo",
    "Autenticación",
    "Web / Aplicación",
    "Datos / Almacenamiento",
    "Correo Electrónico"
  ],
  "sintomas": [
    {
      "id": "trafico_inusual_saliente",
      "label": "Tráfico inusual saliente",
      "categoria": "Red / Tráfico"
    },
    {
      "id": "latencia_alta_repentina",
      "label": "Latencia alta repentina",
      "categoria": "Red / Tráfico"
    },
    {
      "id": "conexiones_multiples_puerto_desconocido",
      "label": "Conexiones a puertos desconocidos",
      "categoria": "Red / Tráfico"
    },
    {
      "id": "paquetes_malformados_detectados",
      "label": "Paquetes malformados detectados",
      "categoria": "Red / Tráfico"
    },
    {
      "id": "escaneo_de_puertos_detectado",
      "label": "Escaneo de puertos detectado",
      "categoria": "Red / Tráfico"
    },
    {
      "id": "solicitudes_icmp_masivas",
      "label": "Solicitudes ICMP masivas",
      "categoria": "Red / Tráfico"
    },
    {
      "id": "trafico_cifrado_no_autorizado",
      "label": "Tráfico cifrado no autorizado",
      "categoria": "Red / Tráfico"
    },
    {
      "id": "arp_spoofing_detectado",
      "label": "ARP spoofing detectado",
      "categoria": "Red / Tráfico"
    },
    {
      "id": "dns_queries_anormales",
      "label": "DNS queries anómalas",
      "categoria": "Red / Tráfico"
    },
    {
      "id": "conexion_activa_ip_blacklist",
      "label": "Conexión activa a IP blacklist",
      "categoria": "Red / Tráfico"
    },
    {
      "id": "cpu_al_100_sin_proceso_visible",
      "label": "CPU al 100% sin proceso visible",
      "categoria": "Sistema Operativo"
    },
    {
      "id": "procesos_ocultos_detectados",
      "label": "Procesos ocultos detectados",
      "categoria": "Sistema Operativo"
    },
    {
      "id": "archivos_sistema_modificados",
      "label": "Archivos de sistema modificados",
      "categoria": "Sistema Operativo"
    },
    {
      "id": "servicios_desconocidos_activos",
      "label": "Servicios desconocidos activos",
      "categoria": "Sistema Operativo"
    },
    {
      "id": "logs_del_sistema_borrados",
      "label": "Logs del sistema borrados",
      "categoria": "Sistema Operativo"
    },
    {
      "id": "cuentas_de_usuario_nuevas_no_autorizadas",
      "label": "Cuentas de usuario no autorizadas",
      "categoria": "Sistema Operativo"
    },
    {
      "id": "escalacion_de_privilegios_detectada",
      "label": "Escalación de privilegios detectada",
      "categoria": "Sistema Operativo"
    },
    {
      "id": "modificacion_de_sudoers",
      "label": "Modificación de sudoers",
      "categoria": "Sistema Operativo"
    },
    {
      "id": "cron_jobs_no_autorizados",
      "label": "Cron jobs no autorizados",
      "categoria": "Sistema Operativo"
    },
    {
      "id": "kernel_modules_sospechosos_cargados",
      "label": "Módulos de kernel sospechosos",
      "categoria": "Sistema Operativo"
    },
    {
      "id": "multiples_intentos_login_fallidos",
      "label": "Múltiples intentos de login fallidos",
      "categoria": "Autenticación"
    },
    {
      "id": "login_exitoso_horario_inusual",
      "label": "Login exitoso en horario inusual",
      "categoria": "Autenticación"
    },
    {
      "id": "login_desde_ip_extranjera",
      "label": "Login desde IP extranjera",
      "categoria": "Autenticación"
    },
    {
      "id": "cambio_de_contrasena_no_solicitado",
      "label": "Cambio de contraseña no solicitado",
      "categoria": "Autenticación"
    },
    {
      "id": "token_mfa_rechazado_repetidamente",
      "label": "Token MFA rechazado repetidamente",
      "categoria": "Autenticación"
    },
    {
      "id": "sesion_activa_usuario_desconectado",
      "label": "Sesión activa de usuario desconectado",
      "categoria": "Autenticación"
    },
    {
      "id": "errores_sql_en_logs",
      "label": "Errores SQL en logs",
      "categoria": "Web / Aplicación"
    },
    {
      "id": "parametros_url_con_codigo_sql",
      "label": "Parámetros URL con código SQL",
      "categoria": "Web / Aplicación"
    },
    {
      "id": "respuesta_http_500_masiva",
      "label": "Respuesta HTTP 500 masiva",
      "categoria": "Web / Aplicación"
    },
    {
      "id": "peticiones_get_excesivas_un_ip",
      "label": "Peticiones GET excesivas de una IP",
      "categoria": "Web / Aplicación"
    },
    {
      "id": "subida_archivos_ejecutables_no_autorizada",
      "label": "Subida de archivos ejecutables",
      "categoria": "Web / Aplicación"
    },
    {
      "id": "payloads_xss_en_formularios",
      "label": "Payloads XSS en formularios",
      "categoria": "Web / Aplicación"
    },
    {
      "id": "path_traversal_en_peticiones",
      "label": "Path traversal en peticiones",
      "categoria": "Web / Aplicación"
    },
    {
      "id": "solicitudes_xmlrpc_excesivas",
      "label": "Solicitudes XML-RPC excesivas",
      "categoria": "Web / Aplicación"
    },
    {
      "id": "archivos_cifrados_extension_desconocida",
      "label": "Archivos cifrados con extensión desconocida",
      "categoria": "Datos / Almacenamiento"
    },
    {
      "id": "nota_rescate_detectada",
      "label": "Nota de rescate detectada",
      "categoria": "Datos / Almacenamiento"
    },
    {
      "id": "acceso_masivo_a_base_de_datos",
      "label": "Acceso masivo a base de datos",
      "categoria": "Datos / Almacenamiento"
    },
    {
      "id": "exfiltracion_de_datos_detectada",
      "label": "Exfiltración de datos detectada",
      "categoria": "Datos / Almacenamiento"
    },
    {
      "id": "backup_eliminado_sin_autorizacion",
      "label": "Backup eliminado sin autorización",
      "categoria": "Datos / Almacenamiento"
    },
    {
      "id": "compresion_masiva_de_archivos_repentina",
      "label": "Compresión masiva de archivos repentina",
      "categoria": "Datos / Almacenamiento"
    },
    {
      "id": "correo_con_adjunto_ejecutable_recibido",
      "label": "Correo con adjunto ejecutable recibido",
      "categoria": "Correo Electrónico"
    },
    {
      "id": "enlace_phishing_en_correo_interno",
      "label": "Enlace de phishing en correo interno",
      "categoria": "Correo Electrónico"
    },
    {
      "id": "correo_enviado_masivamente_sin_autorizacion",
      "label": "Correo enviado masivamente sin autorización",
      "categoria": "Correo Electrónico"
    },
    {
      "id": "dominio_remitente_suplantado",
      "label": "Dominio remitente suplantado",
      "categoria": "Correo Electrónico"
    }
  ],
  "factores": [
    "sin_parches_actualizacion",
    "firewall_desactivado",
    "antivirus_desactualizado",
    "puertos_abiertos_innecesarios",
    "credenciales_por_defecto_activas",
    "sin_segmentacion_de_red",
    "backups_sin_cifrado",
    "usuarios_sin_principio_minimo_privilegio",
    "logs_de_auditoria_desactivados",
    "sin_autenticacion_multifactor",
    "protocolo_telnet_activo",
    "smb_version1_activo",
    "rdp_expuesto_internet"
  ],
  "amenazas": [
    {
      "id": "ataque_ddos",
      "label": "Ataque DDoS",
      "certeza": 0.92,
      "severidad": "critico",
      "mitigacion": "Activar reglas anti-DDoS en firewall perimetral. Habilitar rate limiting. Contactar ISP para filtrado upstream. Activar CDN con protección DDoS.",
      "reglas": [
        "R01"
      ]
    },
    {
      "id": "escaneo_reconocimiento",
      "label": "Escaneo de reconocimiento",
      "certeza": 0.85,
      "severidad": "bajo",
      "mitigacion": "Documentar IPs origen. Activar reglas en IDS/IPS. Revisar información que revelan los servicios expuestos.",
      "reglas": [
        "R02"
      ]
    },
    {
      "id": "ataque_mitm",
      "label": "Ataque MITM",
      "certeza": 0.88,
      "severidad": "alto",
      "mitigacion": "Forzar HTTPS/TLS en todos los servicios. Habilitar HSTS. Implementar DNSSEC. Activar Dynamic ARP Inspection en switches.",
      "reglas": [
        "R03"
      ]
    },
    {
      "id": "c2_activo",
      "label": "C2 activo (Command & Control)",
      "certeza": 0.91,
      "severidad": "alto",
      "mitigacion": "Bloquear dominios/IPs de C2 en DNS y firewall. Aislar el host comprometido. Analizar el malware. Actualizar IOCs en SIEM.",
      "reglas": [
        "R04"
      ]
    },
    {
      "id": "exfiltracion_datos",
      "label": "Exfiltración de datos",
      "certeza": 0.93,
      "severidad": "critico",
      "mitigacion": "Bloquear canales de salida sospechosos. Revocar accesos a BD. Activar DLP. Notificar al DPO según normativa LFPDPPP.",
      "reglas": [
        "R05",
        "R19"
      ]
    },
    {
      "id": "intrusion_activa",
      "label": "Intrusión activa",
      "certeza": 0.91,
      "severidad": "critico",
      "mitigacion": "Revocar todas las sesiones activas. Cambiar credenciales de administración. Aislar el segmento comprometido. Iniciar análisis forense.",
      "reglas": [
        "R06"
      ]
    },
    {
      "id": "rootkit_presente",
      "label": "Rootkit presente",
      "certeza": 0.87,
      "severidad": "critico",
      "mitigacion": "Arrancar desde medio externo de confianza. Ejecutar chkrootkit/rkhunter. Considerar reinstalación del SO. Analizar integridad del MBR.",
      "reglas": [
        "R07"
      ]
    },
    {
      "id": "escalacion_privilegios",
      "label": "Escalación de privilegios",
      "certeza": 0.9,
      "severidad": "alto",
      "mitigacion": "Revocar permisos otorgados. Auditar sudoers y grupos wheel. Revisar CVEs del kernel. Aplicar parches urgentes.",
      "reglas": [
        "R08"
      ]
    },
    {
      "id": "apt_persistencia",
      "label": "APT — Persistencia",
      "certeza": 0.89,
      "severidad": "critico",
      "mitigacion": "Realizar threat hunting completo. Analizar mecanismos de persistencia (cron, systemd). Reconstruir línea de tiempo del ataque.",
      "reglas": [
        "R09"
      ]
    },
    {
      "id": "movimiento_lateral",
      "label": "Movimiento lateral",
      "certeza": 0.86,
      "severidad": "alto",
      "mitigacion": "Segmentar la red (VLANs). Revocar credenciales compartidas. Revisar relaciones de confianza entre hosts.",
      "reglas": [
        "R10"
      ]
    },
    {
      "id": "fuerza_bruta",
      "label": "Fuerza bruta",
      "certeza": 0.89,
      "severidad": "alto",
      "mitigacion": "Bloquear IP atacante con fail2ban. Implementar CAPTCHA. Habilitar MFA obligatorio. Activar bloqueo de cuenta tras N intentos.",
      "reglas": [
        "R11"
      ]
    },
    {
      "id": "acceso_no_autorizado",
      "label": "Acceso no autorizado",
      "certeza": 0.83,
      "severidad": "alto",
      "mitigacion": "Revocar la sesión activa. Forzar cambio de contraseña. Habilitar MFA. Revisar logs completos de la cuenta comprometida.",
      "reglas": [
        "R12",
        "R13"
      ]
    },
    {
      "id": "inyeccion_sql",
      "label": "Inyección SQL",
      "certeza": 0.94,
      "severidad": "alto",
      "mitigacion": "Bloquear IP origen en WAF. Sanitizar todos los parámetros de entrada. Implementar PreparedStatements. Auditar la base de datos.",
      "reglas": [
        "R14"
      ]
    },
    {
      "id": "ataque_xss",
      "label": "Ataque XSS",
      "certeza": 0.86,
      "severidad": "medio",
      "mitigacion": "Implementar Content Security Policy (CSP). Sanitizar salidas HTML. Revisar campos de entrada. Actualizar librerías frontend.",
      "reglas": [
        "R15"
      ]
    },
    {
      "id": "ataque_lfi_rfi",
      "label": "Ataque LFI/RFI",
      "certeza": 0.82,
      "severidad": "medio",
      "mitigacion": "Deshabilitar allow_url_include en PHP. Validar rutas de archivos. Implementar chroot para servicios web.",
      "reglas": [
        "R16"
      ]
    },
    {
      "id": "web_scraping_agresivo",
      "label": "Web scraping agresivo",
      "certeza": 0.75,
      "severidad": "bajo",
      "mitigacion": "Implementar rate limiting por IP. Agregar CAPTCHA. Revisar robots.txt. Activar reglas anti-bot en WAF.",
      "reglas": [
        "R17"
      ]
    },
    {
      "id": "ransomware_activo",
      "label": "Ransomware activo",
      "certeza": 0.97,
      "severidad": "critico",
      "mitigacion": "AISLAR EL HOST INMEDIATAMENTE de la red. No apagar el equipo. Iniciar recuperación desde backup limpio. Reportar al equipo CERT.",
      "reglas": [
        "R18"
      ]
    },
    {
      "id": "ataque_phishing",
      "label": "Phishing",
      "certeza": 0.88,
      "severidad": "medio",
      "mitigacion": "Bloquear dominio suplantador en gateway de correo. Enviar alerta a usuarios. Cambiar credenciales de afectados.",
      "reglas": [
        "R20",
        "R21"
      ]
    }
  ],
  "reglas": [
    {
      "id": "R01",
      "head": "ataque_ddos",
      "body": [
        "solicitudes_icmp_masivas",
        "latencia_alta_repentina",
        "trafico_inusual_saliente"
      ]
    },
    {
      "id": "R02",
      "head": "escaneo_reconocimiento",
      "body": [
        "escaneo_de_puertos_detectado",
        "conexiones_multiples_puerto_desconocido"
      ]
    },
    {
      "id": "R03",
      "head": "ataque_mitm",
      "body": [
        "arp_spoofing_detectado",
        "trafico_cifrado_no_autorizado"
      ]
    },
    {
      "id": "R04",
      "head": "c2_activo",
      "body": [
        "trafico_inusual_saliente",
        "conexion_activa_ip_blacklist",
        "dns_queries_anormales"
      ]
    },
    {
      "id": "R05",
      "head": "exfiltracion_datos",
      "body": [
        "trafico_inusual_saliente",
        "acceso_masivo_a_base_de_datos",
        "compresion_masiva_de_archivos_repentina"
      ]
    },
    {
      "id": "R06",
      "head": "intrusion_activa",
      "body": [
        "cuentas_de_usuario_nuevas_no_autorizadas",
        "servicios_desconocidos_activos",
        "logs_del_sistema_borrados"
      ]
    },
    {
      "id": "R07",
      "head": "rootkit_presente",
      "body": [
        "procesos_ocultos_detectados",
        "archivos_sistema_modificados",
        "kernel_modules_sospechosos_cargados"
      ]
    },
    {
      "id": "R08",
      "head": "escalacion_privilegios",
      "body": [
        "escalacion_de_privilegios_detectada",
        "modificacion_de_sudoers"
      ]
    },
    {
      "id": "R09",
      "head": "apt_persistencia",
      "body": [
        "cron_jobs_no_autorizados",
        "servicios_desconocidos_activos",
        "cuentas_de_usuario_nuevas_no_autorizadas",
        "logs_del_sistema_borrados"
      ]
    },
    {
      "id": "R10",
      "head": "movimiento_lateral",
      "body": [
        "login_exitoso_horario_inusual",
        "conexiones_multiples_puerto_desconocido",
        "cuentas_de_usuario_nuevas_no_autorizadas"
      ]
    },
    {
      "id": "R11",
      "head": "fuerza_bruta",
      "body": [
        "multiples_intentos_login_fallidos",
        "conexiones_multiples_puerto_desconocido"
      ]
    },
    {
      "id": "R12",
      "head": "acceso_no_autorizado",
      "body": [
        "login_exitoso_horario_inusual",
        "login_desde_ip_extranjera"
      ]
    },
    {
      "id": "R13",
      "head": "acceso_no_autorizado",
      "body": [
        "sesion_activa_usuario_desconectado",
        "cambio_de_contrasena_no_solicitado"
      ]
    },
    {
      "id": "R14",
      "head": "inyeccion_sql",
      "body": [
        "errores_sql_en_logs",
        "parametros_url_con_codigo_sql"
      ]
    },
    {
      "id": "R15",
      "head": "ataque_xss",
      "body": [
        "payloads_xss_en_formularios",
        "respuesta_http_500_masiva"
      ]
    },
    {
      "id": "R16",
      "head": "ataque_lfi_rfi",
      "body": [
        "path_traversal_en_peticiones",
        "subida_archivos_ejecutables_no_autorizada"
      ]
    },
    {
      "id": "R17",
      "head": "web_scraping_agresivo",
      "body": [
        "peticiones_get_excesivas_un_ip",
        "solicitudes_xmlrpc_excesivas"
      ]
    },
    {
      "id": "R18",
      "head": "ransomware_activo",
      "body": [
        "archivos_cifrados_extension_desconocida",
        "nota_rescate_detectada",
        "backup_eliminado_sin_autorizacion"
      ]
    },
    {
      "id": "R19",
      "head": "exfiltracion_datos",
      "body": [
        "acceso_masivo_a_base_de_datos",
        "exfiltracion_de_datos_detectada"
      ]
    },
    {
      "id": "R20",
      "head": "ataque_phishing",
      "body": [
        "correo_con_adjunto_ejecutable_recibido",
        "enlace_phishing_en_correo_interno"
      ]
    },
    {
      "id": "R21",
      "head": "ataque_phishing",
      "body": [
        "dominio_remitente_suplantado",
        "correo_enviado_masivamente_sin_autorizacion"
      ]
    }
  ],
  "kill_chains": [
    {
      "id": "apt_kill_chain",
      "label": "APT Kill Chain completa",
      "reqs": [
        "escaneo_reconocimiento",
        "fuerza_bruta",
        "escalacion_privilegios",
        "apt_persistencia"
      ]
    },
    {
      "id": "ransomware_c2",
      "label": "Ransomware + C2",
      "reqs": [
        "c2_activo",
        "ransomware_activo"
      ]
    },
    {
      "id": "intrusion_web_pivoting",
      "label": "Intrusión Web + Pivoting",
      "reqs": [
        "inyeccion_sql",
        "escalacion_privilegios",
        "movimiento_lateral"
      ]
    }
  ]
};
