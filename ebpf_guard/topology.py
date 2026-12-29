"""Construccion de grafo interactivo de topologia (Contenedores -> Procesos -> Red/Archivos)."""
from .storage import Storage

SEV_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def build_topology(storage: Storage, max_events: int = 160, max_alerts: int = 100, tenant: str | None = None) -> dict:
    """Construye nodos y aristas desde eventos y alertas recientes para visualizacion en consola.
    Con `tenant`, solo nodos de ese cliente."""
    events = storage.list_events(limit=max_events, tenant=tenant)
    alerts = storage.list_alerts(limit=max_alerts, tenant=tenant)

    nodes: dict[str, dict] = {}
    edges: dict[tuple[str, str, str], dict] = {}

    alert_by_pid: dict[int, list[dict]] = {}
    for a in alerts:
        pid = int(a.get("pid") or 0)
        alert_by_pid.setdefault(pid, []).append(a)

    def ensure_node(nid: str, kind: str, label: str, **extra) -> dict:
        if nid not in nodes:
            nodes[nid] = {
                "id": nid,
                "kind": kind,
                "label": label,
                "alerts": 0,
                "severity": "none",
                "alert_id": "",
                "pid": 0,
                **extra,
            }
        return nodes[nid]

    def bump_severity(node: dict, sev: str, alert_id: str = "") -> None:
        node["alerts"] += 1
        if SEV_RANK.get(sev, 0) >= SEV_RANK.get(node.get("severity", "none"), 0):
            node["severity"] = sev
            if alert_id:
                node["alert_id"] = alert_id

    def add_edge(src: str, dst: str, rel: str, threat: bool = False) -> None:
        key = (src, dst, rel)
        if key not in edges:
            edges[key] = {"source": src, "target": dst, "rel": rel, "threat": threat}
        elif threat:
            edges[key]["threat"] = True

    combined = list(reversed(events))
    for item in combined:
        if item.get("container"):
            rt = item.get("container_runtime", "container")
            cid = item.get("container_id") or "default"
            scope_id = f"scope:{rt}:{cid}"
            scope_label = item.get("k8s_pod") or f"{rt}:{cid}"
        else:
            scope_id = "scope:host"
            scope_label = "Host Linux"
        scope_node = ensure_node(scope_id, "scope", scope_label)

        pid = int(item.get("pid") or 0)
        ppid = int(item.get("ppid") or 0)
        comm = item.get("comm") or "proc"
        pcomm = item.get("pcomm") or ""
        sensor = item.get("sensor", "execve")

        proc_id = f"proc:{pid}"
        proc_node = ensure_node(proc_id, "process", f"{comm} ({pid})", pid=pid, comm=comm)

        pid_alerts = alert_by_pid.get(pid, [])
        is_threat = bool(pid_alerts)
        for a in pid_alerts:
            bump_severity(proc_node, a.get("severity", "medium"), a.get("alert_id", ""))
            bump_severity(scope_node, a.get("severity", "medium"))

        if pcomm and ppid > 0:
            p_node_id = f"proc:{ppid}"
            ensure_node(p_node_id, "process", f"{pcomm} ({ppid})", pid=ppid, comm=pcomm)
            add_edge(scope_id, p_node_id, "hosts", threat=False)
            add_edge(p_node_id, proc_id, "spawns", threat=is_threat)
        else:
            add_edge(scope_id, proc_id, "hosts", threat=is_threat)

        if sensor == "connect" and item.get("dst_ip"):
            dst = f"{item['dst_ip']}:{item.get('dst_port', 0)}"
            net_id = f"net:{dst}"
            net_node = ensure_node(net_id, "network", dst)
            if is_threat:
                for a in pid_alerts:
                    if a.get("sensor") == "connect" or a.get("rule") == "ioc_match":
                        bump_severity(net_node, a.get("severity", "high"), a.get("alert_id", ""))
            add_edge(proc_id, net_id, "connects", threat=is_threat)

        elif sensor in ("openat", "fim") and item.get("fname"):
            fpath = item["fname"]
            file_id = f"file:{fpath}"
            f_node = ensure_node(file_id, "file", fpath)
            if is_threat:
                for a in pid_alerts:
                    if a.get("sensor") in ("openat", "fim"):
                        bump_severity(f_node, a.get("severity", "high"), a.get("alert_id", ""))
            add_edge(proc_id, file_id, "accesses", threat=is_threat)

        elif sensor == "ptrace" and item.get("target_pid"):
            tpid = int(item["target_pid"])
            t_id = f"proc:{tpid}"
            ensure_node(t_id, "process", f"target ({tpid})", pid=tpid)
            add_edge(proc_id, t_id, "ptrace", threat=True)

    # Limitar nodos manteniendo todos los nodos con alertas primero
    all_nodes = sorted(
        nodes.values(),
        key=lambda n: (0 if n["kind"] == "scope" else (1 if n["alerts"] > 0 else 2), -n["alerts"]),
    )[:55]
    kept_ids = {n["id"] for n in all_nodes}
    kept_edges = [e for e in edges.values() if e["source"] in kept_ids and e["target"] in kept_ids]

    return {
        "nodes": all_nodes,
        "edges": kept_edges,
        "summary": {
            "scopes": sum(1 for n in all_nodes if n["kind"] == "scope"),
            "processes": sum(1 for n in all_nodes if n["kind"] == "process"),
            "network_endpoints": sum(1 for n in all_nodes if n["kind"] == "network"),
            "files": sum(1 for n in all_nodes if n["kind"] == "file"),
            "threat_edges": sum(1 for e in kept_edges if e["threat"]),
        },
    }
