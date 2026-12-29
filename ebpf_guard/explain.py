"""Explicacion de cada alerta en lenguaje sencillo: que paso, si es peligroso y que hacer."""

# regla -> (que paso, por que importa, que hacer). {p}=programa, {padre}=quien lo lanzo, {obj}=objetivo
_TEXTS = {
    "service_spawned_shell": (
        "El servicio «{padre}» abrio una consola de comandos ({p}).",
        "Un servicio web casi nunca necesita una consola. Es lo primero que hace un atacante al entrar.",
        "Si no estabas desplegando ni reparando ese servicio, detenlo y revisa sus registros."),
    "container_any_shell": (
        "Alguien abrio una consola dentro de un contenedor.",
        "Es normal si entraste tu con «docker exec»; si no, alguien mas esta dentro.",
        "Comprueba si fuiste tu o alguien de tu equipo."),
    "service_downloader_exec": (
        "«{padre}» uso {p} para descargar o enviar datos.",
        "Los atacantes descargan asi sus herramientas despues de entrar.",
        "Mira la direccion de la descarga. Si no la reconoces, detenlo."),
    "temp_or_memfd_exec": (
        "Se ejecuto un programa guardado en una carpeta temporal: {obj}.",
        "Los programas normales no viven ahi. Algunos instaladores si lo hacen durante un momento.",
        "Si no estabas instalando ni compilando nada, no lo dejes seguir."),
    "service_outbound_reverse_shell": (
        "{p} se conecto a {obj}, un destino o puerto poco habitual.",
        "Puede ser alguien controlando tu equipo a distancia.",
        "Si no reconoces ese destino, detenlo y desconecta el servicio de la red."),
    "sensitive_file_access": (
        "{p} abrio un archivo con contrasenas o claves: {obj}.",
        "Con ese archivo se puede entrar en este o en otros equipos.",
        "Si no lo esperabas, cambia las claves afectadas."),
    "privilege_escalation": (
        "{p} intento conseguir permisos de administrador.",
        "Con esos permisos se puede cambiar cualquier cosa del equipo.",
        "Si no fuiste tu con una herramienta conocida, trata el equipo como comprometido."),
    "ptrace_injection": (
        "{p} intento leer o modificar otro programa mientras funcionaba.",
        "Lo hacen los depuradores, pero tambien quien roba contrasenas de la memoria.",
        "Si no estabas depurando un programa, detenlo."),
    "memfd_fileless_exec": (
        "{p} uso un programa que solo existe en la memoria, sin archivo en el disco.",
        "Es una forma de esconderse del antivirus.",
        "Pulsa «Capturar Ahora» para guardar pruebas y despues detenlo."),
    "deleted_binary_exec": (
        "Se inicio un programa cuyo archivo ya no existe: {obj}.",
        "Suele pasar al actualizar el sistema. A veces es malware ocultandose.",
        "Si acabas de actualizar, reinicia ese programa y olvidalo."),
    "ioc_match": (
        "{p} coincide con algo que ya se conoce como malicioso.",
        "Las coincidencias de esta lista rara vez son casualidad.",
        "Detenlo y revisa que mas hizo ese programa."),
    "fim_tampering": (
        "Cambio un archivo importante del sistema: {obj}.",
        "Cambiarlo puede dar acceso o quitar protecciones.",
        "Es normal tras actualizar o configurar algo. Si no, compara el archivo con una copia."),
    "persistence_file_change": (
        "Se anadio o cambio algo que arranca solo: {obj}.",
        "Asi sobrevive un atacante a un reinicio, aunque tambien lo hacen muchos instaladores.",
        "Abre el archivo y comprueba que reconoces lo que ejecuta."),
    "baseline_drift": (
        "«{padre}» hizo algo que nunca habia hecho: {obj}.",
        "Puede ser una version nueva del servicio o un intruso.",
        "Si hubo un despliegue reciente, marcalo como normal."),
    "cryptominer_process": (
        "Se inicio un programa que usa tu equipo para minar criptomonedas.",
        "Gasta tu electricidad y significa que alguien pudo instalar programas.",
        "Detenlo y busca como llego hasta ahi."),
    "ransomware_canary_tampered": (
        "Alguien modifico o borro el archivo trampa {obj}.",
        "Nadie deberia tocarlo. Es una senal fuerte de que se estan cifrando tus archivos.",
        "Actua ya: desconecta el equipo de la red y comprueba tus copias de seguridad."),
    "ransomware_artifacts": (
        "{p} tiene abiertos archivos con nombres tipicos de un secuestro de datos.",
        "Es probable que se esten cifrando tus archivos.",
        "Actua ya: deten el programa y desconecta el equipo de la red."),
    "ransomware_behavior": (
        "{p} esta sustituyendo muchos archivos seguidos por copias con otra extension.",
        "Es justo lo que hace un programa que cifra tus datos para pedir un rescate.",
        "Actua ya, salvo que estes comprimiendo o renombrando archivos tu mismo."),
    "mass_file_changes": (
        "{p} borro o renombro cientos de archivos en pocos segundos.",
        "Suele ser una limpieza o una instalacion; tambien puede ser un sabotaje.",
        "Si no sabes que programa es, detenlo y revisa tus archivos."),
    "ssh_bruteforce": (
        "Alguien esta probando contrasenas para entrar por SSH desde {ip}.",
        "Es muy comun en Internet. Solo es grave si la contrasena es debil.",
        "Usa claves SSH en lugar de contrasenas y bloquea esa direccion."),
    "container_escape_tooling": (
        "Dentro de un contenedor se uso {p}, que sirve para salir de el.",
        "Si lo consigue, controla todo el servidor.",
        "Aisla ese contenedor y no lo reutilices."),
    "service_persistence_exec": (
        "«{padre}» intento crear una tarea, un servicio o un usuario con {p}.",
        "Un servicio web no deberia hacerlo. Asi se asegura un atacante de poder volver.",
        "Detenlo y revisa usuarios y tareas programadas."),
}
_ALIASES = {
    "cryptominer_cmdline": "cryptominer_process",
    "cryptominer_pool_connection": "cryptominer_process",
    "container_escape_args": "container_escape_tooling",
}
_LEVELS = {
    "critical": "Muy peligroso si no fuiste tu",
    "high": "Peligroso si no fuiste tu",
    "medium": "Conviene revisarlo",
    "low": "Probablemente normal",
}
_ACTIONS = {
    "observed": "No se hizo nada: solo se anoto.",
    "host_protected": "No se toco: en tu equipo solo se avisa.",
    "process_not_found": "El programa ya habia terminado.",
    "exited_before_kill": "El programa ya habia terminado.",
    "pid_reused": "No se toco: ese proceso ya era otro.",
    "cooldown_skipped": "No se repitio la accion: acababa de aplicarse.",
    "killed": "Se cerro el programa.",
    "kernel_killed": "Se bloqueo antes de que llegara a ejecutarse.",
    "tree_killed": "Se cerro el programa y todo lo que habia lanzado.",
    "paused": "El programa esta congelado; puedes reanudarlo.",
    "isolated": "Se le corto la red.",
    "resumed": "Se reanudo el programa.",
    "would_kill": "Simulacro: lo habria cerrado.",
    "would_pause": "Simulacro: lo habria congelado.",
    "would_isolate": "Simulacro: le habria cortado la red.",
}


def explain_alert(alert: dict) -> dict:
    rule = str(alert.get("rule", ""))
    comm = str(alert.get("comm") or "")
    target = str(alert.get("exec") or "")
    if alert.get("dst_host"):
        target = f"{alert['dst_host']} ({alert.get('dst_ip')}:{alert.get('dst_port')})"
    values = {
        "p": f"«{comm}»" if comm else "Un programa",
        "padre": str(alert.get("parent") or "un programa desconocido"),
        "obj": target or "sin datos",
        "ip": str(alert.get("dst_ip") or "una direccion desconocida"),
    }
    texts = _TEXTS.get(_ALIASES.get(rule, rule))
    if texts is None and rule.startswith("agent_guardrail_"):
        texts = (
            "El agente de IA «{agente}» intento hacer algo que no tiene permitido: {obj}.",
            "Puede ser un error del agente o instrucciones maliciosas que leyo.",
            "Revisa que tarea estaba haciendo antes de reanudarlo.")
        values["agente"] = str(alert.get("agent_id") or "desconocido")
    if texts is None:
        texts = (str(alert.get("title") or rule) + ".", str(alert.get("description") or ""),
                 "Comprueba si reconoces el programa y lo que estaba haciendo.")
        what, why, todo = texts  # texto de una regla propia: puede llevar llaves, no se formatea
    else:
        # Los datos del atacante entran como valores, nunca como plantilla.
        what, why, todo = (t.format(**values) for t in texts)
    action = str(alert.get("action") or "observed")
    return {
        "level": _LEVELS.get(str(alert.get("severity")), _LEVELS["medium"]),
        "what": what,
        "why": why,
        "todo": todo,
        "done": _ACTIONS.get(action, _ACTIONS.get(action.replace("simulated_", ""), f"Accion: {action}.")),
    }
