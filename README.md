# ebpf-guard

[![Pruebas](https://github.com/JaponPLX/ebpf-guard/actions/workflows/tests.yml/badge.svg)](https://github.com/JaponPLX/ebpf-guard/actions/workflows/tests.yml)

Vigila un equipo Linux y sus contenedores en tiempo real, avisa cuando algo parece un ataque y lo explica en lenguaje sencillo.

![Consola web con una alerta explicada](docs/consola.png)

*Datos de una simulación.*

- **Detecta** consolas abiertas por un servicio web, robo de credenciales, escalada de privilegios, programas ocultos en memoria y cifrado masivo de archivos.
- **Responde** cerrando, congelando o aislando el programa. Antes ofrece un simulacro que solo anota lo que habría hecho.
- **Funciona** con eBPF en el kernel (C) y un motor en Python con SQLite, API REST, eventos en vivo y consola web sin frameworks.
- **Se prueba** en cada cambio: pruebas unitarias en tres versiones de Python, carga del sensor en un kernel real e instalación del paquete `.deb`.

**In English:** Real-time security monitoring for Linux hosts and containers. An eBPF sensor (C) feeds a Python engine that detects, explains and can stop suspicious processes, with a web console, REST API and packages for Debian and Arch.

**Estado:** proyecto personal; no se ha usado en servidores de producción. Los límites conocidos están en cada sección.

**Licencia:** el código se publica para que se pueda leer. No tiene licencia de uso: todos los derechos reservados.

## Capacidades principales
- **Multi-sensores eBPF (`ebpf_guard/sensors/ebpf_bcc.py`)**: `execve` (con bloqueo en kernel opcional mediante mapas BPF y `bpf_send_signal(SIGKILL)`), `openat`, `connect`, `setuid` (`priv_esc`), `ptrace` (inyección) y `memfd_create` (ejecución fileless en RAM).
- **Modos de operación**:
  - `ebpf`: captura real en kernel vía BCC (`root` + headers).
  - `procmon`: monitoreo real en userspace (`psutil` + `/proc`), incluyendo detección de binarios `(deleted)` / `memfd:`, sockets TCP y archivos sensibles abiertos.
  - `simulator`: laboratorio de ataques integrado con escenarios RCE, Reverse Shell, Robo de Credenciales, `ptrace`/`memfd`, IOCs ofuscados, Baseline Drift y Kill-Chain completa.
- **Motor de Reglas Declarativas + Threat Intel + Baseline**: reglas integradas, constructor visual de reglas personalizadas (`match`), feed local de IOCs (patrones de comandos, IPs, SHA-256), matriz MITRE ATT&CK y aprendizaje de línea base conductual.
- **Correlación Multi-Etapa, FIM, Forense y SOAR**:
  - Agrupación automática de alertas en **Incidentes Correlacionados** con exportación de reporte `.md`.
  - **FIM (File Integrity Monitoring)** con hashes SHA-256 y detección de adición de bit SUID.
  - **Captura forense `/proc`** (`exe_sha256`, `cwd`, `cmdline`, sockets, archivos abiertos, nombres de variables de entorno sin exponer secretos) y playbooks automáticos.
- **Consola Web SOC + App de Escritorio PySide6**: topología SVG interactiva, stream SSE, inspector forense, triaje IA (Anthropic / OpenAI / Ollama / heurístico offline), webhooks (Slack / Discord / SIEM), autenticación opcional `--token` y generador de unidad `systemd`.

## Uso rápido

```bash
# 0) Instalacion en un comando (crea .venv, instala dependencias, verifica el entorno)
./install.sh            # anade --with-pdf para el informe semanal en PDF
#    Si te falta python3 o python3-venv, el script te dice como instalarlos.

# 1) Pruebas completas (no requieren root ni eBPF)
.venv/bin/python -m unittest discover -s tests -v

# 2) Diagnóstico del entorno
python3 -m ebpf_guard doctor

# 3) Consola Web SOC (http://127.0.0.1:8765)
python3 -m ebpf_guard ui --open-browser

# 4) Consola Web protegida con token Bearer
python3 -m ebpf_guard ui --host 0.0.0.0 --port 8765 --token mi_token_seguro

# 5) App de Escritorio PySide6 con bandeja y notificaciones
python3 -m ebpf_guard desktop

# 6) Arranque automatico: copia el programa a /usr/lib/ebpf-guard y lo activa como servicio
sudo python3 -m ebpf_guard install-service --install
sudo cat /etc/ebpf-guard/admin-token     # tu clave para entrar en la consola
sudo ebpf-guard uninstall-service        # quitarlo (conserva configuracion e historial)

# 7) Sensores eBPF reales en kernel (como root)
sudo -E python3 -m ebpf_guard ui --mode ebpf --kernel-enforce
```

## Uso en empresa: usuarios, roles y SIEM

```bash
# Crear usuarios (el token se muestra una sola vez; en users.yaml solo queda su hash).
# Cada usuario lleva su cliente (--tenant): solo ve los datos de ese cliente.
python3 -m ebpf_guard add-user ana --role analyst --tenant acme
python3 -m ebpf_guard add-user jefe --role admin --tenant acme
python3 -m ebpf_guard list-users

# Con users.yaml presente, la consola pide inicio de sesion
python3 -m ebpf_guard ui --host 0.0.0.0
```

| Rol | Puede |
|---|---|
| `viewer` | Ver alertas, eventos, topologia y MITRE |
| `analyst` | Lo anterior + contener (pause/kill), forense, cambiar estado, triaje IA, exportar |
| `admin` | Todo: politica, reglas, allowlist, integraciones, auditoria |

- Escuchar fuera de `localhost` sin autenticacion esta bloqueado (`--insecure` lo permite).
- La auditoria registra el **usuario real** y los intentos denegados (`access_denied`).
- Tras 10 intentos fallidos en un minuto, la IP recibe `429` temporalmente.
- `--token` / `EBPF_GUARD_TOKEN` sigue funcionando y equivale a un usuario `admin`.
- El token ya no se acepta en la URL (`?token=`); la consola usa tickets de un solo uso para el stream en vivo.

### SIEM por syslog (CEF)

En `Integraciones` (o en `policy.yaml`) define `syslog_host`, `syslog_port` y `syslog_proto` (`udp`/`tcp`)
dentro de `settings.webhooks`. Las alertas salen en formato CEF, que Splunk, Sentinel, QRadar y Elastic leen de serie.

### Despliegue

- `deploy/Dockerfile`: imagen de partida (construir desde la raiz del proyecto).
- `deploy/k8s/daemonset.yaml`: un agente por nodo + Service para la consola.
  Aun no probado en un cluster real: revisalo antes de usarlo en produccion.

## Funciones y sus limites

### Modo Simulacro (dry-run)
`--dry-run` (o "Simulacro" en la consola) evalua todo como en `enforce`, pero **no toca ningun proceso**: anota en cada alerta
lo que habria hecho (`would_kill`, `would_pause`, `would_isolate`). `GET /api/dryrun` agrupa esas acciones para revisarlas.
Si el bloqueo en kernel (`--kernel-enforce`) ya estaba cargado, sigue actuando: la consola lo avisa y hay que reiniciar el sensor.

### Donde actua el modo `enforce`
- `settings.enforce_scope: containers` (por defecto): en contenedores mata o pausa; en el **host** solo alerta y la accion queda como `host_protected`.
  Con `all` tambien actua en el host. `host_enforce_rules` lista las reglas que actuan en el host aunque el ambito sea `containers` (por defecto, `cryptominer_process` y `ransomware_behavior`).
  Los limites de agentes de IA y las acciones manuales del operador siempre actuan.
- `settings.relax_user_session: true`: en una sesion de usuario (`user.slice`: terminal, escritorio, SSH) no se alerta por `sudo`, `su` o `curl`,
  y `gdb` o un editor que abre una shell se registran con severidad `low`. Limite: un servicio lanzado a mano desde una terminal cuenta como sesion de usuario.
- `--kernel-enforce` respeta el mismo ambito: distingue contenedores por su espacio de PID, asi que un contenedor con `hostPID`/`--pid=host` cuenta como host
  y una aplicacion en sandbox (Flatpak) cuenta como contenedor.
- Antes de actuar se comprueba que el PID siga siendo el mismo proceso (`pid_reused` si no lo es). Las alertas de versiones anteriores no guardan ese dato y no permiten matar ni pausar.

### Retencion
`settings.retention`: `max_events` (5000) y `max_alerts` (100000); al superarlos se borra lo mas antiguo (se aplican al arrancar).
`alerts.jsonl` rota a los 20 MB y conserva 5 archivos. Si necesitas guardar mas, exporta o envia las alertas a un SIEM.

### Quien administra cada servidor
Un usuario solo administra el servidor (politica, auditoria, sensores, agentes de IA) si su `--tenant` coincide con `settings.tenant`.
Los usuarios de otros clientes solo ven y gestionan sus propias alertas e incidentes.

### Reglas nuevas
| Amenaza | Reglas | Como detecta | Limite honesto |
|---|---|---|---|
| Mineria de criptomonedas | `cryptominer_process`, `cryptominer_cmdline`, `cryptominer_pool_connection` | nombre del binario, argumentos (stratum, RandomX) y puertos de pools | un minero renombrado y sin argumentos tipicos solo lo ve la regla de conexion |
| Ransomware | `ransomware_canary_tampered`, `ransomware_artifacts` | archivos senuelo (`settings.canary.paths`) vigilados por SHA-256, y extensiones/notas de rescate conocidas | no ve el cifrado en el momento: detecta cuando toca un senuelo o deja marcas. Detectar escrituras masivas pide una sonda eBPF adicional |
| Persistencia | `service_persistence_exec`, `persistence_file_change` | servicios que ejecutan `crontab`/`systemctl`/`useradd`, y cambios en cron, systemd, `authorized_keys`, `rc.local` | requiere el monitor FIM activo (lo esta por defecto) |
| Fuerza bruta SSH | `ssh_bruteforce` | `auth.log`, `/var/log/secure` o `journalctl` (activar `settings.auth_watch.enabled`) y, al superar 5 fallos en 10 minutos (configurable: `block_threshold` / `block_window_seconds`), bloquea la IP con una regla iptables DROP. Para quitar un bloqueo: `python3 -m ebpf_guard unblock-ip <ip>` | solo funciona como root y con iptables disponible; sin root o sin iptables solo queda registrado que no se pudo bloquear. Nunca bloquea 127.0.0.1, ::1 ni IPs de la allowlist. En modo simulacro solo anota `would_block_ip`, sin tocar iptables. El bloqueo es por IP de origen en el INPUT del host, no por usuario ni por puerto. **Persistencia:** cada IP bloqueada se guarda en `blocked_ips.txt` junto a la base SQLite y se restaura al arrancar el motor (reinsertando la regla si falta). Las reglas iptables en si no sobreviven a un reinicio del SISTEMA: para eso instala `iptables-persistent` (`sudo apt install iptables-persistent`, luego `sudo netfilter-persistent save`) o usa el servicio systemd, que arranca el motor y restaura las reglas desde el archivo. |
| Escape de contenedor | `container_escape_tooling`, `container_escape_args` | `nsenter`, `unshare`, `chroot`, `release_agent`, montajes de cgroup/discos | detecta herramientas y argumentos; no ve exploits del kernel |

Las politicas guardadas antes de actualizar reciben las reglas nuevas automaticamente (las existentes no se tocan).

### Aislar en vez de matar
Accion `isolate`/`unisolate`: inserta reglas iptables dentro del namespace de red del proceso (necesita root, `nsenter` e `iptables`),
conserva el proceso y su memoria como evidencia y se deshace con un clic. **Se niega a actuar sobre la red del host o la del propio agente.**
Pendiente de validar en un cluster real (hay tests con comandos simulados, no contra iptables reales).

### Avisos por Telegram, correo y WhatsApp
Configura en `settings.webhooks` (`telegram_chat_id`, `email_to` + `smtp_host`, `whatsapp_to` + `twilio_account_sid`...).
Los secretos van en variables de entorno: `TELEGRAM_BOT_TOKEN`, `SMTP_PASSWORD`, `TWILIO_AUTH_TOKEN`.
No repite el mismo aviso (canal + regla + proceso) durante `throttle_seconds`. WhatsApp usa Twilio; fuera de la ventana de 24 h
Meta exige plantillas aprobadas.

### Lista de IPs maliciosas automatica
`settings.threat_feeds.enabled: true` descarga cada `interval_hours` las listas indicadas (por defecto Feodo Tracker y Emerging Threats).
Esta apagada por defecto porque exige salida a Internet. Si una lista falla se conserva lo anterior. Verifica que las URLs sigan vigentes.

### Varios servidores en un panel (consola central)
```bash
# En la central: un token por agente (el agente solo puede enviar alertas)
python3 -m ebpf_guard add-user sucursal-norte --role agent --tenant acme
# En cada agente (settings.central): enabled: true, url: https://central:8765  y  EBPF_GUARD_CENTRAL_KEY=<token>
```
La central fija el nombre del agente y el cliente a partir del token (el agente no puede suplantar a otro). Las acciones (kill, pausar,
forense) sobre alertas remotas se rechazan: hay que ejecutarlas en el servidor de origen. Usa HTTPS delante de la central.

### Uso diario: avisos, excepciones y bloqueo

- **Explicacion:** cada alerta dice que paso, por que importa y que hacer.
- **Agrupadas:** las alertas iguales salen en una fila con su numero de veces. Todas se conservan en la base de datos.
- **"Esto es normal":** ignora solo ese caso (24 h o siempre), ese programa en ese tipo de aviso, o ese programa en casi todos.
  La ultima opcion no se permite con programas que tambien usan los atacantes (`bash`, `python`, `curl`...) y nunca apaga
  la inteligencia de amenazas ni la deteccion de ransomware.
- **Asistente de bloqueo** (pestana de resumen): tras unos dias de simulacro pregunta por cada programa que habria cerrado.
  Solo deja activar el bloqueo cuando no queda ninguno por revisar.

### Ransomware por comportamiento

Con el sensor eBPF, `ransomware_behavior` salta cuando un proceso sustituye 20 archivos por copias con otra extension en 10
segundos, y lo congela (tambien en el host). `mass_file_changes` avisa de 500 borrados o renombrados. Limites:

- los primeros 20 archivos ya estan cifrados cuando actua: **no sustituye a las copias de seguridad**;
- no ve el cifrado que conserva el nombre original, ni el que lanza un proceso nuevo por archivo (para eso estan los archivos trampa);
- comprimir muchos archivos **dentro de un contenedor** puede activarlo; en el host, `lists.trusted_file_tools` lo evita;
- no funciona en modo ProcMon.

### Conexiones por nombre

Como root, ebpf-guard lee las respuestas DNS del equipo y de los contenedores y muestra el dominio junto a la IP.
`settings.threat_intel.bad_domains` avisa de dominios concretos y sus subdominios. No ve DNS cifrado (DoH/DoT), y el nombre es una
pista, no una prueba: si varias webs comparten la IP, solo avisa. Los `allowed_hosts` por nombre de los agentes de IA usan este dato.

### Instaladores y pruebas

```bash
packaging/build.sh deb     # dist/ebpf-guard_1.0.0_all.deb   (Debian y Ubuntu)
packaging/build.sh arch    # dist/ebpf-guard-1.0.0-1-any.pkg.tar.zst
sudo python3 scripts/stress.py --minutes 120   # resistencia: memoria, retraso y eventos perdidos
```

`.github/workflows/tests.yml` ejecuta las pruebas, carga el sensor en un kernel real e instala el `.deb` en cada cambio.

### Aislamiento entre clientes (multi-tenant)
Cada usuario nominal solo ve alertas, eventos, incidentes, agentes, informes (HTML/MD/JSON/PDF), exportaciones, topologia, MITRE, dry-run y
estadisticas de **su propio tenant**; el ambito lo fija el token, nunca el parametro `?tenant=` de la URL (se ignora). Pedir una alerta de otro
cliente por id directo responde `404`, sin delatar que existe. Un usuario sin tenant asignado **no ve nada**. Un token de agente sin tenant no
puede enviar alertas (`403`); con tenant, solo envia de ese cliente, aunque el cuerpo diga otro. El stream en vivo (SSE) tambien filtra por tenant.
```bash
python3 -m ebpf_guard add-user ana --role analyst --tenant acme   # ve solo acme
python3 -m ebpf_guard add-user bea --role analyst --tenant beta   # ve solo beta
python3 -m ebpf_guard add-user sin --role analyst                 # sin tenant: no ve nada
```
**Limites honestos del aislamiento:** el token unico legacy (`--token` / `EBPF_GUARD_TOKEN`) es el operador local y solo ve las alertas locales
(tenant de `settings.tenant`, normalmente vacio), no las de otros clientes; sin autenticacion (solo loopback) no hay identidad que aislar y se ve
todo. La auditoria (`/api/audit`, solo admin) y la politica, reglas, baselines, FIM, feeds y la parte de usuarios del informe de cumplimiento son
globales, no por cliente; tampoco lo son los perfiles de agentes de IA (`/api/ai-agents`), que son configuracion del servidor. Si un usuario
existente se creo sin `--tenant`, no vera nada hasta que le pongas `tenant:` en `users.yaml` (el hash del token no cambia).

### Informes
- `python3 -m ebpf_guard report --days 7 --output informe.html` (o `--send` por correo). En la consola: boton "Informe semanal". Para PDF, imprimir desde el navegador.
- `python3 -m ebpf_guard report --weekly-pdf --output informe-semanal.pdf` (o boton "Informe semanal (PDF)" en la consola): PDF en espanol con periodo (ultimos 7 dias), total de alertas, alertas por severidad y por regla (top 5), incidentes correlacionados, acciones tomadas (procesos terminados/congelados/aislados e IPs bloqueadas), servidores que reportaron y un resumen en lenguaje sencillo ("esta semana se frenaron X ataques..."). Requiere reportlab: `./install.sh --with-pdf` o `pip install "ebpf-guard[pdf]"`. Sin reportlab el comando explica como instalarlo. El informe HTML existente sigue funcionando igual.
- `python3 -m ebpf_guard report --compliance --output cumplimiento.html`: evidencia de apoyo para ISO/IEC 27001:2022, PCI DSS v4.0 y Ley 1581 de 2012.
  **No certifica cumplimiento**; muestra que evidencia produce la herramienta para cada control.
- Automatizar: `0 8 * * 1 python3 -m ebpf_guard report --send` (cron, lunes 8:00).

## Seguridad para agentes de IA

Vigila que hacen los agentes de IA en el servidor (comandos, archivos, conexiones) y bloquea o aisla lo peligroso. La identidad va en cada evento, alerta e incidente (`agent_id`, `task_id` opcional).

### 1) Identidad por agente
Un evento pertenece a un agente si: el evento ya trae `agent_id`, el nombre del ejecutable o el script que lanza coincide con un marcador del agente (p. ej. `claude`, `codex`), o la variable `EBPF_GUARD_AGENT_ID` del proceso que lanza el agente. Un marcador dentro de un argumento cualquiera **no** identifica al proceso (un `curl` que llama a la API del agente no ES el agente). Los agentes se declaran en `agents:` en `policy.yaml` (por defecto: `claude-code`, `codex`, `agente-propio`, con nivel de confianza `trust_level`).

### 2) Limites por agente (guardrails)
Por agente en la politica: `allowed_paths`, `denied_paths` (p. ej. `/etc/shadow`, `~/.ssh`), `denied_commands` (p. ej. `rm -rf /`, `shutdown`, `chmod 777`), `allowed_hosts` (IPs o CIDR; los nombres de host no se pueden comprobar sin DNS). Si un agente se sale de sus limites, salta una alerta `agent_guardrail_*` de severidad alta con el agente, la accion y el objetivo, y se ejecuta la accion configurada (`pause` por defecto, o `kill` / `isolate` / `observe`) segun el modo (`observe`, `dryrun` o `enforce`). **Nunca** se toca el propio ebpf-guard, PID 1, ni la cadena de procesos que invoca al guard (el shell que corre `agent-pause claude-code` no se pausa a si mismo).

### 3) Modo aprendizaje
Cada agente trae `learning_mode: true` por defecto (7 dias, configurable con `learning_days`; tambien hay `settings.agent_guard.learning_mode` global). En aprendizaje solo se observa y se registra (comandos, rutas, hosts) sin bloquear nada. Ver el perfil y la politica sugerida:
```bash
python3 -m ebpf_guard agent-profile claude-code
python3 -m ebpf_guard agent-apply-policy claude-code   # pide escribir SI; con --yes no pregunta
```
Aplicar la politica solo toca `allowed_paths` / `allowed_commands` / `allowed_hosts` y apaga `learning_mode`. Los limites denegados nunca se tocan. Sin terminal interactiva, `agent-apply-policy` exige `--yes` en vez de quedarse esperando.

### 4) Boton de panico
```bash
python3 -m ebpf_guard agent-pause claude-code     # congela todos sus procesos (SIGSTOP)
python3 -m ebpf_guard agent-isolate claude-code   # les corta la red (conserva la evidencia)
python3 -m ebpf_guard agent-resume claude-code    # los reanuda
python3 -m ebpf_guard agent-list                  # agentes, modo y muestras aprendidas
```
Cada accion queda en la auditoria. En la consola web hay una tarjeta "Agentes IA" en el resumen con los botones Pausar / Aislar / Reanudar (API: `GET /api/ai-agents`, `POST /api/ai-agents/<id>/<pause|isolate|resume>`, rol minimo analyst).

### Limites honestos de esta funcion
- La identidad es por nombre de proceso/marcador: un agente renombrado o lanzado con otro nombre no se reconoce hasta declararlo en `agents:` con sus marcadores.
- `allowed_hosts` con nombres de host (p. ej. `api.anthropic.com`) no se puede comprobar solo con la IP del evento: usa IPs o CIDR para que el limite se aplique de verdad.
- `allowed_paths` solo se aplica a archivos abiertos (`openat`) y a rutas en argumentos de comandos; no vigila cada lectura de librerias del sistema.
- El boton de panico actua sobre procesos vivos de ESTE servidor; si el agente corre en otro servidor, ejecuta el comando alli.
- Los procesos hijos que el agente lanza con otro nombre (p. ej. `bash`) se atribuyen por el padre solo un nivel; los nietos con padre distinto no se atribuyen automaticamente.

## Prueba real paso a paso (sin simulador)

> **Regla de oro: nunca en tu computador principal ni en un servidor con clientes.**
> Hazla en una maquina desechable. Si algo se rompe, la borras y tu computador no sufre nada.
> No descargues malware real ni un minero de verdad, ni siquiera para probar.

### Opcion A (recomendada): maquina virtual en tu computador
1. Instala VirtualBox (gratis) y crea una maquina virtual con Ubuntu/Debian.
2. Antes de instalar nada, hazle una foto/snapshot a la maquina virtual.
3. Ten a mano el acceso por la consola del proveedor o de VirtualBox, por si te bloqueas la IP.

### Opcion B: servidor gratis en la nube
Oracle Cloud tiene servidores gratis siempre y Google Cloud da credito de prueba.
Ahi instalas el proyecto y pruebas con SSH real desde tu casa. Tarda mas en crearse,
pero es un servidor de verdad. Haz tambien snapshot antes de empezar.

### 1. Instalar desde cero en la maquina de prueba
```bash
unzip ebpf-guard-nuevo.zip
cd ebpf-guard
./install.sh --with-pdf
```

### 2. Abrir la consola y probar primero en modo simulacro
```bash
.venv/bin/python -m ebpf_guard ui --dry-run --open-browser
```
Abre http://127.0.0.1:8765 y deja esa ventana abierta. En modo simulacro las alertas
diran `would_block_ip` / `would_kill` en vez de bloquear o matar nada de verdad.

### 3. Probar que detecta un ataque (simulado, sin peligro)
En otra terminal, en la misma carpeta:
```bash
bash scripts/simulate_attack.sh
```
O desde la consola, usa el modo simulador. Tienes que ver alertas nuevas, por ejemplo
de reverse shell o robo de credenciales, y el incidente correlacionado.

### 4. Modo seguro con procesos reales (procmon), antes de tocar el kernel
```bash
.venv/bin/python -m ebpf_guard ui --mode procmon --open-browser
```
Este modo vigila procesos reales sin tocar el kernel. Solo cuando esto funcione bien,
pruebas el modo eBPF con root (paso 8).

> **Bug corregido el 2026-12-11 (procmon no alertaba en VM real):** el comando
> `.venv/bin/python -m ebpf_guard --mode procmon --include-host --dry-run --db ... --log ... run`
> arrancaba con `include_host=False` y modo `OBSERVE`, y un script en `/tmp` no generaba
> ninguna alerta. Causas reales encontradas y arregladas:
> 1. **Los flags antes del subcomando se perdian**: argparse dejaba que los defaults del
>    subparser (`run`, `ui`, ...) sobrescribieran silenciosamente `--mode`, `--include-host`,
>    `--dry-run`, `--db` y `--log`. Ahora los flags valen igual antes o despues del subcomando.
> 2. **`--dry-run` se ignoraba en el comando `run`**: siempre caia en modo `observe`.
>    Ahora `run` respeta `--dry-run` y arranca en modo `dryrun` (`would_kill`, sin tocar procesos).
> 3. **La regla `temp_or_memfd_exec` no veia scripts**: procmon registra el interprete como
>    `fname` (`/usr/bin/bash`) y el script va en `args` (`bash /tmp/evil.sh`), asi que la regla,
>    que solo miraba `fname`, nunca disparaba con scripts. Ahora tambien mira el programa
>    que ejecuta el interprete (primer argumento no-opcion), incluidos scripts de Python/Node.
>    Solo cuenta si la ruta temporal es el programa: un `cat /tmp/x` o un `bash -c '... /tmp/x'`
>    que solo leen `/tmp` como dato no alertan.
>
> Verificacion real en esta VM (2026-12-11, sin simulador): con el comando exacto de arriba el
> banner ya dice `sensor=procmon | modo=DRYRUN | include_host=True`, y al ejecutar un script real
> en `/tmp` salio la alerta `temp_or_memfd_exec` (severidad high, `exec: /usr/bin/dash`,
> `args: /bin/sh /tmp/ebpf-real4/evil.sh`, accion `would_kill`, `simulated: false`).
>
> **Limite que queda:** procmon sondea `/proc` cada 0,75 s, asi que un proceso que vive menos
> que eso (p. ej. `ls /tmp/x` o un script de una linea) puede no ser visto nunca. Para cazar
> ejecuciones instantaneas hace falta el sensor eBPF del kernel o fanotify; en esta VM fanotify
> esta bloqueado (EPERM incluso como root). En la prueba real usa un proceso que viva unos
> segundos (p. ej. un script con `sleep 10`) para que procmon lo vea.

### 5. Prueba real 1: fuerza bruta SSH
Desde otro equipo, o desde tu celular con datos (nunca desde tu propia IP de trabajo),
intenta entrar por SSH con contrasena incorrecta 6 veces seguidas.
Tienes que ver la alerta `ssh_bruteforce` y que esa IP quede bloqueada
(a los 5 fallos en 10 minutos). Despues la desbloqueas con:
```bash
.venv/bin/python -m ebpf_guard unblock-ip <la IP>
```
El bloqueo nunca toca 127.0.0.1, ::1 ni las IPs de la allowlist.

### 6. Prueba real 2: archivo senuelo (ransomware)
Toca o borra un archivo canario de los que vigila el sistema (ver `settings.canary.paths`).
Tiene que saltar la alerta de ransomware por manipulacion del senuelo.

### 7. Prueba real 3: proceso sospechoso de verdad
En esa maquina de prueba, ejecuta algo real que el sistema marque, por ejemplo un `nc`
haciendo una conexion inversa hacia tu propio equipo de escucha, o un script que abra
muchos archivos de golpe. No descargues malware real ni un minero de verdad.

### 8. Solo al final: modo eBPF real
Con snapshot hecho y con acceso por consola:
```bash
sudo -E .venv/bin/python -m ebpf_guard ui --mode ebpf --kernel-enforce
```
Esto ya toca el kernel y puede matar procesos de verdad. Por eso va al final.

### 9. Probar el informe semanal en PDF
```bash
.venv/bin/python -m ebpf_guard report --weekly-pdf --output informe-semanal.pdf
```
Se tiene que crear el archivo `informe-semanal.pdf` y abrirse en espanol.
Tambien esta el boton "Informe semanal (PDF)" en la consola.

### 10. Probar que todo el codigo sigue bien
```bash
.venv/bin/python -m unittest discover -s tests
```
Tiene que salir `OK` al final.

### Si alguna prueba no genera alerta
No lo fuerces: anota que hiciste, que salio en la consola y en que paso te quedaste,
y revisalo antes de seguir. Una prueba que no genera alerta es informacion, no un fracaso.

### Limites que siguen vigentes despues de esta prueba
- Las reglas iptables en si no sobreviven a un reinicio del SISTEMA: sobrevive el registro en `blocked_ips.txt` y el motor las
  reinsertara al arrancar, pero entre el arranque del sistema y el del motor no hay bloqueo. Para cubrir ese hueco instala
  `iptables-persistent` (ver la fila de fuerza bruta SSH mas arriba).
- El aislamiento entre clientes cubre alertas, eventos, incidentes, agentes, informes, exportaciones, topologia, MITRE, dry-run,
  estadisticas y el stream SSE; **no** cubre la auditoria (`/api/audit`, solo admin), la politica/reglas/baselines/FIM/feeds ni los
  perfiles de agentes de IA, que siguen siendo globales. El token legacy `--token` solo ve lo local y sin autenticacion se ve todo.
- El sensor eBPF real, el bloqueo por iptables y el aislamiento no se han probado
  en un servidor de produccion: esta guia es para probarlos primero en una maquina desechable.
