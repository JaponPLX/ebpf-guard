"""Explicacion de cada alerta en lenguaje sencillo: que paso, si es peligroso y que hacer."""
import os

# regla -> (que paso, por que importa, que hacer). {p}=programa, {padre}=quien lo lanzo, {obj}=objetivo
_TEXTS = {
    "service_spawned_shell": (
        "El servicio «{padre}» abrió una consola de comandos ({p}).",
        "Un servicio web casi nunca necesita una consola. Es lo primero que hace un atacante al entrar.",
        "Si no estabas desplegando ni reparando ese servicio, detenlo y revisa sus registros."),
    "container_any_shell": (
        "Alguien abrió una consola dentro de un contenedor.",
        "Es normal si entraste tú con «docker exec»; si no, alguien más está dentro.",
        "Comprueba si fuiste tú o alguien de tu equipo."),
    "service_downloader_exec": (
        "«{padre}» usó {p} para descargar o enviar datos.",
        "Los atacantes descargan así sus herramientas después de entrar.",
        "Mira la dirección de la descarga. Si no la reconoces, detenlo."),
    "temp_or_memfd_exec": (
        "Se ejecutó un programa guardado en una carpeta temporal: {obj}.",
        "Los programas normales no viven ahí. Algunos instaladores sí lo hacen durante un momento.",
        "Si no estabas instalando ni compilando nada, no lo dejes seguir."),
    "service_outbound_reverse_shell": (
        "{p} se conectó a {obj}, un destino o puerto poco habitual.",
        "Puede ser alguien controlando tu equipo a distancia.",
        "Si no reconoces ese destino, detenlo y desconecta el servicio de la red."),
    "sensitive_file_access": (
        "{p} abrió un archivo con contraseñas o claves: {obj}.",
        "Con ese archivo se puede entrar en este o en otros equipos.",
        "Si no lo esperabas, cambia las claves afectadas."),
    "privilege_escalation": (
        "{p} intentó conseguir permisos de administrador.",
        "Con esos permisos se puede cambiar cualquier cosa del equipo.",
        "Si no fuiste tú con una herramienta conocida, trata el equipo como comprometido."),
    "ptrace_injection": (
        "{p} intentó leer o modificar otro programa mientras funcionaba.",
        "Lo hacen los depuradores, pero también quien roba contraseñas de la memoria.",
        "Si no estabas depurando un programa, detenlo."),
    "memfd_fileless_exec": (
        "{p} usó un programa que solo existe en la memoria, sin archivo en el disco.",
        "Es una forma de esconderse del antivirus.",
        "Pulsa «Capturar Ahora» para guardar pruebas y después detenlo."),
    "deleted_binary_exec": (
        "Se inició un programa cuyo archivo ya no existe: {obj}.",
        "Suele pasar al actualizar el sistema. A veces es malware ocultándose.",
        "Si acabas de actualizar, reinicia ese programa y olvídalo."),
    "ioc_match": (
        "{p} coincide con algo que ya se conoce como malicioso.",
        "Las coincidencias de esta lista rara vez son casualidad.",
        "Detenlo y revisa qué más hizo ese programa."),
    "fim_tampering": (
        "Cambió un archivo importante del sistema: {obj}.",
        "Cambiarlo puede dar acceso o quitar protecciones.",
        "Es normal tras actualizar o configurar algo. Si no, compara el archivo con una copia."),
    "persistence_file_change": (
        "Se añadió o cambió algo que arranca solo: {obj}.",
        "Así sobrevive un atacante a un reinicio, aunque también lo hacen muchos instaladores.",
        "Abre el archivo y comprueba que reconoces lo que ejecuta."),
    "baseline_drift": (
        "«{padre}» hizo algo que nunca había hecho: {obj}.",
        "Puede ser una versión nueva del servicio o un intruso.",
        "Si hubo un despliegue reciente, márcalo como normal."),
    "cryptominer_process": (
        "Se inició un programa que usa tu equipo para minar criptomonedas.",
        "Gasta tu electricidad y significa que alguien pudo instalar programas.",
        "Detenlo y busca cómo llegó hasta ahí."),
    "ransomware_canary_tampered": (
        "Alguien modificó o borró el archivo trampa {obj}.",
        "Nadie debería tocarlo. Es una señal fuerte de que se están cifrando tus archivos.",
        "Actúa ya: desconecta el equipo de la red y comprueba tus copias de seguridad."),
    "ransomware_artifacts": (
        "{p} tiene abiertos archivos con nombres típicos de un secuestro de datos.",
        "Es probable que se estén cifrando tus archivos.",
        "Actúa ya: detén el programa y desconecta el equipo de la red."),
    "ransomware_behavior": (
        "{p} está sustituyendo muchos archivos seguidos por copias con otra extensión.",
        "Es justo lo que hace un programa que cifra tus datos para pedir un rescate.",
        "Actúa ya, salvo que estés comprimiendo o renombrando archivos tú mismo."),
    "mass_file_changes": (
        "{p} borró o renombró cientos de archivos en pocos segundos.",
        "Suele ser una limpieza o una instalación; también puede ser un sabotaje.",
        "Si no sabes qué programa es, detenlo y revisa tus archivos."),
    "ssh_bruteforce": (
        "Alguien está probando contraseñas para entrar por SSH desde {ip}.",
        "Es muy común en Internet. Solo es grave si la contraseña es débil.",
        "Usa claves SSH en lugar de contraseñas y bloquea esa dirección."),
    "container_escape_tooling": (
        "Dentro de un contenedor se usó {p}, que sirve para salir de él.",
        "Si lo consigue, controla todo el servidor.",
        "Aísla ese contenedor y no lo reutilices."),
    "service_persistence_exec": (
        "«{padre}» intentó crear una tarea, un servicio o un usuario con {p}.",
        "Un servicio web no debería hacerlo. Así se asegura un atacante de poder volver.",
        "Detenlo y revisa usuarios y tareas programadas."),
}
_ALIASES = {
    "cryptominer_cmdline": "cryptominer_process",
    "cryptominer_pool_connection": "cryptominer_process",
    "container_escape_args": "container_escape_tooling",
}
_LEVELS = {
    "critical": "Muy peligroso si no fuiste tú",
    "high": "Peligroso si no fuiste tú",
    "medium": "Conviene revisarlo",
    "low": "Probablemente normal",
}
_ACTIONS = {
    "observed": "No se hizo nada: solo se anotó.",
    "host_protected": "No se tocó: en tu equipo solo se avisa.",
    "process_not_found": "El programa ya había terminado.",
    "exited_before_kill": "El programa ya había terminado.",
    "pid_reused": "No se tocó: ese proceso ya era otro.",
    "cooldown_skipped": "No se repitió la acción: acababa de aplicarse.",
    "killed": "Se cerró el programa.",
    "kernel_killed": "Se bloqueó antes de que llegara a ejecutarse.",
    "tree_killed": "Se cerró el programa y todo lo que había lanzado.",
    "paused": "El programa está congelado; puedes reanudarlo.",
    "isolated": "Se le cortó la red.",
    "resumed": "Se reanudó el programa.",
    "would_kill": "Simulacro: lo habría cerrado.",
    "would_pause": "Simulacro: lo habría congelado.",
    "would_isolate": "Simulacro: le habría cortado la red.",
}


def explain_alert(alert: dict) -> dict:
    rule = str(alert.get("rule", ""))
    # En un execve, comm es quien lanza; lo que se ejecuta esta en exec.
    is_exec = alert.get("sensor", "execve") == "execve" and alert.get("exec")
    program = os.path.basename(str(alert["exec"])) if is_exec else str(alert.get("comm") or "")
    target = str(alert.get("exec") or "")
    if alert.get("dst_host"):
        target = f"{alert['dst_host']} ({alert.get('dst_ip')}:{alert.get('dst_port')})"
    values = {
        "p": f"«{program}»" if program else "un programa",
        "padre": str(alert.get("parent") or "un programa desconocido"),
        "obj": target or "sin datos",
        "ip": str(alert.get("dst_ip") or "una dirección desconocida"),
    }
    texts = _TEXTS.get(_ALIASES.get(rule, rule))
    if texts is None and rule.startswith("agent_guardrail_"):
        texts = (
            "El agente de IA «{agente}» intentó hacer algo que no tiene permitido: {obj}.",
            "Puede ser un error del agente o instrucciones maliciosas que leyó.",
            "Revisa qué tarea estaba haciendo antes de reanudarlo.")
        values["agente"] = str(alert.get("agent_id") or "desconocido")
    if texts is None:
        texts = (str(alert.get("title") or rule) + ".", str(alert.get("description") or ""),
                 "Comprueba si reconoces el programa y lo que estaba haciendo.")
        what, why, todo = texts  # texto de una regla propia: puede llevar llaves, no se formatea
    else:
        # Los datos del atacante entran como valores, nunca como plantilla.
        what, why, todo = (t.format(**values) for t in texts)
        what = what[:1].upper() + what[1:]
    action = str(alert.get("action") or "observed")
    return {
        "level": _LEVELS.get(str(alert.get("severity")), _LEVELS["medium"]),
        "what": what,
        "why": why,
        "todo": todo,
        "done": _ACTIONS.get(action, _ACTIONS.get(action.replace("simulated_", ""), f"Acción: {action}.")),
    }
