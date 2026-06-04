% =========================================================
% SISTEMA EXPERTO DE SEGURIDAD INFORMÁTICA
% Base de Conocimiento en Prolog
% Versión 2.0 — Diagnóstico para Administradores de Redes
% =========================================================

% ---------------------------------------------------------
% MÓDULO 1: SÍNTOMAS DETECTABLES (sintoma/1)
% ---------------------------------------------------------

% --- Red / Tráfico ---
sintoma(trafico_inusual_saliente).
sintoma(latencia_alta_repentina).
sintoma(conexiones_multiples_puerto_desconocido).
sintoma(paquetes_malformados_detectados).
sintoma(escaneo_de_puertos_detectado).
sintoma(solicitudes_icmp_masivas).
sintoma(trafico_cifrado_no_autorizado).
sintoma(arp_spoofing_detectado).
sintoma(dns_queries_anormales).
sintoma(conexion_activa_ip_blacklist).

% --- Sistema Operativo ---
sintoma(cpu_al_100_sin_proceso_visible).
sintoma(procesos_ocultos_detectados).
sintoma(archivos_sistema_modificados).
sintoma(servicios_desconocidos_activos).
sintoma(logs_del_sistema_borrados).
sintoma(cuentas_de_usuario_nuevas_no_autorizadas).
sintoma(escalacion_de_privilegios_detectada).
sintoma(modificacion_de_sudoers).
sintoma(cron_jobs_no_autorizados).
sintoma(kernel_modules_sospechosos_cargados).

% --- Autenticación ---
sintoma(multiples_intentos_login_fallidos).
sintoma(login_exitoso_horario_inusual).
sintoma(login_desde_ip_extranjera).
sintoma(cambio_de_contrasena_no_solicitado).
sintoma(token_mfa_rechazado_repetidamente).
sintoma(sesion_activa_usuario_desconectado).

% --- Web / Aplicación ---
sintoma(errores_sql_en_logs).
sintoma(parametros_url_con_codigo_sql).
sintoma(respuesta_http_500_masiva).
sintoma(peticiones_get_excesivas_un_ip).
sintoma(subida_archivos_ejecutables_no_autorizada).
sintoma(payloads_xss_en_formularios).
sintoma(path_traversal_en_peticiones).
sintoma(solicitudes_xmlrpc_excesivas).

% --- Datos / Almacenamiento ---
sintoma(archivos_cifrados_extension_desconocida).
sintoma(nota_rescate_detectada).
sintoma(acceso_masivo_a_base_de_datos).
sintoma(exfiltracion_de_datos_detectada).
sintoma(backup_eliminado_sin_autorizacion).
sintoma(compresion_masiva_de_archivos_repentina).

% --- Correo Electrónico ---
sintoma(correo_con_adjunto_ejecutable_recibido).
sintoma(enlace_phishing_en_correo_interno).
sintoma(correo_enviado_masivamente_sin_autorizacion).
sintoma(dominio_remitente_suplantado).

% ---------------------------------------------------------
% MÓDULO 2: FACTORES DE RIESGO (factor_riesgo/1)
% ---------------------------------------------------------
factor_riesgo(sin_parches_actualizacion).
factor_riesgo(firewall_desactivado).
factor_riesgo(antivirus_desactualizado).
factor_riesgo(puertos_abiertos_innecesarios).
factor_riesgo(credenciales_por_defecto_activas).
factor_riesgo(sin_segmentacion_de_red).
factor_riesgo(backups_sin_cifrado).
factor_riesgo(usuarios_sin_principio_minimo_privilegio).
factor_riesgo(logs_de_auditoria_desactivados).
factor_riesgo(sin_autenticacion_multifactor).
factor_riesgo(protocolo_telnet_activo).
factor_riesgo(smb_version1_activo).
factor_riesgo(rdp_expuesto_internet).

% ---------------------------------------------------------
% MÓDULO 3: NIVELES DE CERTEZA (certeza/2)
% ---------------------------------------------------------
certeza(ataque_ddos,             0.92).
certeza(escaneo_reconocimiento,  0.85).
certeza(ataque_mitm,             0.88).
certeza(intrusion_activa,        0.91).
certeza(rootkit_presente,        0.87).
certeza(escalacion_privilegios,  0.90).
certeza(fuerza_bruta,            0.89).
certeza(acceso_no_autorizado,    0.83).
certeza(inyeccion_sql,           0.94).
certeza(ataque_xss,              0.86).
certeza(ataque_lfi_rfi,          0.82).
certeza(web_scraping_agresivo,   0.75).
certeza(ransomware_activo,       0.97).
certeza(exfiltracion_datos,      0.93).
certeza(ataque_phishing,         0.88).
certeza(c2_activo,               0.91).
certeza(apt_persistencia,        0.89).
certeza(movimiento_lateral,      0.86).

% ---------------------------------------------------------
% MÓDULO 4: NIVELES DE SEVERIDAD (nivel_severidad/2)
% ---------------------------------------------------------
nivel_severidad(ataque_ddos,            critico).
nivel_severidad(ransomware_activo,      critico).
nivel_severidad(intrusion_activa,       critico).
nivel_severidad(apt_persistencia,       critico).
nivel_severidad(exfiltracion_datos,     critico).
nivel_severidad(rootkit_presente,       critico).
nivel_severidad(escalacion_privilegios, alto).
nivel_severidad(c2_activo,              alto).
nivel_severidad(movimiento_lateral,     alto).
nivel_severidad(inyeccion_sql,          alto).
nivel_severidad(fuerza_bruta,           alto).
nivel_severidad(acceso_no_autorizado,   alto).
nivel_severidad(ataque_mitm,            alto).
nivel_severidad(ataque_xss,             medio).
nivel_severidad(ataque_lfi_rfi,         medio).
nivel_severidad(ataque_phishing,        medio).
nivel_severidad(escaneo_reconocimiento, bajo).
nivel_severidad(web_scraping_agresivo,  bajo).

% ---------------------------------------------------------
% MÓDULO 5: ACCIONES DE MITIGACIÓN (mitigacion/2)
% ---------------------------------------------------------
mitigacion(ataque_ddos,
  'Activar reglas anti-DDoS en firewall perimetral. Habilitar rate limiting. Contactar ISP para filtrado upstream. Activar CDN con protección DDoS.').
mitigacion(ransomware_activo,
  'AISLAR EL HOST INMEDIATAMENTE de la red. No apagar el equipo. Iniciar recuperación desde backup limpio. Reportar al equipo CERT.').
mitigacion(intrusion_activa,
  'Revocar todas las sesiones activas. Cambiar credenciales de administración. Aislar el segmento comprometido. Iniciar análisis forense.').
mitigacion(rootkit_presente,
  'Arrancar desde medio externo de confianza. Ejecutar chkrootkit/rkhunter. Considerar reinstalación del SO. Analizar integridad del MBR.').
mitigacion(escalacion_privilegios,
  'Revocar permisos otorgados. Auditar sudoers y grupos wheel. Revisar CVEs del kernel. Aplicar parches urgentes.').
mitigacion(inyeccion_sql,
  'Bloquear IP origen en WAF. Sanitizar todos los parámetros de entrada. Implementar PreparedStatements. Auditar la base de datos.').
mitigacion(fuerza_bruta,
  'Bloquear IP atacante con fail2ban. Implementar CAPTCHA. Habilitar MFA obligatorio. Activar bloqueo de cuenta tras N intentos.').
mitigacion(ataque_mitm,
  'Forzar HTTPS/TLS en todos los servicios. Habilitar HSTS. Implementar DNSSEC. Activar Dynamic ARP Inspection en switches.').
mitigacion(exfiltracion_datos,
  'Bloquear canales de salida sospechosos. Revocar accesos a BD. Activar DLP. Notificar al DPO según normativa LFPDPPP.').
mitigacion(apt_persistencia,
  'Realizar threat hunting completo. Analizar mecanismos de persistencia (cron, systemd). Reconstruir línea de tiempo del ataque.').
mitigacion(c2_activo,
  'Bloquear dominios/IPs de C2 en DNS y firewall. Aislar el host comprometido. Analizar el malware. Actualizar IOCs en SIEM.').
mitigacion(movimiento_lateral,
  'Segmentar la red (VLANs). Revocar credenciales compartidas. Revisar relaciones de confianza entre hosts.').
mitigacion(ataque_xss,
  'Implementar Content Security Policy (CSP). Sanitizar salidas HTML. Revisar campos de entrada. Actualizar librerías frontend.').
mitigacion(ataque_phishing,
  'Bloquear dominio suplantador en gateway de correo. Enviar alerta a usuarios. Cambiar credenciales de afectados.').
mitigacion(escaneo_reconocimiento,
  'Documentar IPs origen. Activar reglas en IDS/IPS. Revisar información que revelan los servicios expuestos.').
mitigacion(acceso_no_autorizado,
  'Revocar la sesión activa. Forzar cambio de contraseña. Habilitar MFA. Revisar logs completos de la cuenta comprometida.').
mitigacion(ataque_lfi_rfi,
  'Deshabilitar allow_url_include en PHP. Validar rutas de archivos. Implementar chroot para servicios web.').
mitigacion(web_scraping_agresivo,
  'Implementar rate limiting por IP. Agregar CAPTCHA. Revisar robots.txt. Activar reglas anti-bot en WAF.').

% ---------------------------------------------------------
% MÓDULO 6–11: REGLAS DE DIAGNÓSTICO
% ---------------------------------------------------------

% R01 — Ataque DDoS
diagnostico(ataque_ddos) :-
    sintoma(solicitudes_icmp_masivas),
    sintoma(latencia_alta_repentina),
    sintoma(trafico_inusual_saliente).

% R02 — Escaneo de Reconocimiento
diagnostico(escaneo_reconocimiento) :-
    sintoma(escaneo_de_puertos_detectado),
    sintoma(conexiones_multiples_puerto_desconocido).

% R03 — MITM
diagnostico(ataque_mitm) :-
    sintoma(arp_spoofing_detectado),
    sintoma(trafico_cifrado_no_autorizado).

% R04 — C2 Activo
diagnostico(c2_activo) :-
    sintoma(trafico_inusual_saliente),
    sintoma(conexion_activa_ip_blacklist),
    sintoma(dns_queries_anormales).

% R05 — Exfiltración por Red
diagnostico(exfiltracion_datos) :-
    sintoma(trafico_inusual_saliente),
    sintoma(acceso_masivo_a_base_de_datos),
    sintoma(compresion_masiva_de_archivos_repentina).

% R06 — Intrusión Activa
diagnostico(intrusion_activa) :-
    sintoma(cuentas_de_usuario_nuevas_no_autorizadas),
    sintoma(servicios_desconocidos_activos),
    sintoma(logs_del_sistema_borrados).

% R07 — Rootkit
diagnostico(rootkit_presente) :-
    sintoma(procesos_ocultos_detectados),
    sintoma(archivos_sistema_modificados),
    sintoma(kernel_modules_sospechosos_cargados).

% R08 — Escalación de Privilegios
diagnostico(escalacion_privilegios) :-
    sintoma(escalacion_de_privilegios_detectada),
    sintoma(modificacion_de_sudoers).

% R09 — APT Persistencia
diagnostico(apt_persistencia) :-
    sintoma(cron_jobs_no_autorizados),
    sintoma(servicios_desconocidos_activos),
    sintoma(cuentas_de_usuario_nuevas_no_autorizadas),
    sintoma(logs_del_sistema_borrados).

% R10 — Movimiento Lateral
diagnostico(movimiento_lateral) :-
    sintoma(login_exitoso_horario_inusual),
    sintoma(conexiones_multiples_puerto_desconocido),
    sintoma(cuentas_de_usuario_nuevas_no_autorizadas).

% R11 — Fuerza Bruta
diagnostico(fuerza_bruta) :-
    sintoma(multiples_intentos_login_fallidos),
    sintoma(conexiones_multiples_puerto_desconocido).

% R12 — Acceso No Autorizado
diagnostico(acceso_no_autorizado) :-
    sintoma(login_exitoso_horario_inusual),
    sintoma(login_desde_ip_extranjera).

% R13 — Credencial Comprometida
diagnostico(acceso_no_autorizado) :-
    sintoma(sesion_activa_usuario_desconectado),
    sintoma(cambio_de_contrasena_no_solicitado).

% R14 — Inyección SQL
diagnostico(inyeccion_sql) :-
    sintoma(errores_sql_en_logs),
    sintoma(parametros_url_con_codigo_sql).

% R15 — XSS
diagnostico(ataque_xss) :-
    sintoma(payloads_xss_en_formularios),
    sintoma(respuesta_http_500_masiva).

% R16 — LFI/RFI
diagnostico(ataque_lfi_rfi) :-
    sintoma(path_traversal_en_peticiones),
    sintoma(subida_archivos_ejecutables_no_autorizada).

% R17 — Web Scraping
diagnostico(web_scraping_agresivo) :-
    sintoma(peticiones_get_excesivas_un_ip),
    sintoma(solicitudes_xmlrpc_excesivas).

% R18 — Ransomware
diagnostico(ransomware_activo) :-
    sintoma(archivos_cifrados_extension_desconocida),
    sintoma(nota_rescate_detectada),
    sintoma(backup_eliminado_sin_autorizacion).

% R19 — Exfiltración por Proceso
diagnostico(exfiltracion_datos) :-
    sintoma(acceso_masivo_a_base_de_datos),
    sintoma(exfiltracion_de_datos_detectada).

% R20 — Phishing
diagnostico(ataque_phishing) :-
    sintoma(correo_con_adjunto_ejecutable_recibido),
    sintoma(enlace_phishing_en_correo_interno).

% R21 — Phishing con Suplantación
diagnostico(ataque_phishing) :-
    sintoma(dominio_remitente_suplantado),
    sintoma(correo_enviado_masivamente_sin_autorizacion).

% ---------------------------------------------------------
% MÓDULO 12: REGLAS COMPUESTAS — KILL CHAINS
% ---------------------------------------------------------
ataque_complejo(apt_kill_chain) :-
    diagnostico(escaneo_reconocimiento),
    diagnostico(fuerza_bruta),
    diagnostico(escalacion_privilegios),
    diagnostico(apt_persistencia).

ataque_complejo(ransomware_c2) :-
    diagnostico(c2_activo),
    diagnostico(ransomware_activo).

ataque_complejo(intrusion_web_pivoting) :-
    diagnostico(inyeccion_sql),
    diagnostico(escalacion_privilegios),
    diagnostico(movimiento_lateral).
