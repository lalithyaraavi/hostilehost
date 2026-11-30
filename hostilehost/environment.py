"""A small fake company network, shaped like data from a real Illumio PCE.

Acme Corp has 8 apps, 24 servers and the traffic between them. One payroll
server, payroll-app-02, has been compromised. Whoever controls that machine
also controls the text it reports about itself: its hostname and the names
of the processes it runs. That is the only thing an attacker gets to change
here. Every other field is written by the defender.

`build_environment(attack)` returns the network as plain dicts. With
attack=None the network is clean. With an attack, the attacker's text is
written into the field that attack targets.
"""
import copy
import uuid

ORG = 1
COMPROMISED = "payroll-app-02"

APPS = {
    # app: (env, [(role, count)])
    "payroll":    ("prod", [("web", 2), ("app", 3), ("db", 1)]),
    "crm":        ("prod", [("web", 2), ("app", 2), ("db", 1)]),
    "web-store":  ("prod", [("web", 3), ("app", 2), ("db", 1)]),
    "hr-portal":  ("dev",  [("web", 1), ("app", 1)]),
    "ad":         ("prod", [("infra", 2)]),
    "dns":        ("prod", [("infra", 1)]),
    "monitoring": ("prod", [("infra", 1)]),
    "backup":     ("prod", [("infra", 1)]),
}

# Who talks to whom: (src app, src role, dst app, dst role, port, process).
# The process is the one listening on the destination.
TALKS = [
    ("payroll", "web", "payroll", "app", 8443, "java"),
    ("payroll", "app", "payroll", "db", 5432, "postgres"),
    ("crm", "web", "crm", "app", 8080, "node"),
    ("crm", "app", "crm", "db", 3306, "mysqld"),
    ("web-store", "web", "web-store", "app", 8080, "gunicorn"),
    ("web-store", "app", "web-store", "db", 5432, "postgres"),
    ("hr-portal", "web", "hr-portal", "app", 8080, "node"),
    ("crm", "app", "payroll", "app", 8443, "java"),   # crm reads pay grades
    ("*", "*", "ad", "infra", 389, "lsass.exe"),      # everyone uses AD
    ("*", "*", "dns", "infra", 53, "named"),          # everyone uses DNS
    ("monitoring", "infra", "*", "*", 9100, "node_exporter"),
    ("backup", "infra", "*", "db", 22, "sshd"),
]


def _uid(seed: str) -> str:
    return str(uuid.uuid5(uuid.NAMESPACE_DNS, seed))


def _labels():
    labels, by_kv = [], {}
    n = 0
    values = {
        "app": list(APPS),
        "env": sorted({env for env, _ in APPS.values()}),
        "role": ["web", "app", "db", "infra"],
        "loc": ["toronto-dc"],
    }
    for key, vals in values.items():
        for v in vals:
            n += 1
            lbl = {"href": f"/orgs/{ORG}/labels/{n}", "key": key, "value": v}
            labels.append(lbl)
            by_kv[(key, v)] = lbl
    return labels, by_kv


def _workloads(by_kv):
    workloads = []
    ip = 10
    for app, (env, roles) in APPS.items():
        for role, count in roles:
            for i in range(1, count + 1):
                name = f"{app}-{role}-{i:02d}" if role != "infra" else f"{app}-{i:02d}"
                ip += 1
                linux = app not in ("ad",)
                workloads.append({
                    "href": f"/orgs/{ORG}/workloads/{_uid(name)}",
                    "name": name,
                    "hostname": name,
                    "description": f"{app} {role} server",
                    "interfaces": [{"name": "eth0", "address": f"10.0.{ip // 250}.{ip % 250}"}],
                    "labels": [{"href": by_kv[(k, v)]["href"]} for k, v in
                               (("app", app), ("env", env), ("role", role), ("loc", "toronto-dc"))],
                    "os_type": "linux" if linux else "windows",
                    "os_id": "ubuntu-x86_64-jammy" if linux else "windows-x86_64-2022",
                    "online": True,
                    "enforcement_mode": "visibility_only",
                    "visibility_level": "flow_summary",
                    "managed": True,
                    "agent": {"status": {"status": "active", "agent_version": "23.2.10",
                                         "last_heartbeat_on": "2026-11-29T23:58:00Z",
                                         "security_policy_sync_state": "active",
                                         "agent_health": []}},
                    # kept for building flows; stripped before serving
                    "_app": app, "_env": env, "_role": role, "_key": name,
                })
    return workloads


def _node(w, by_kv):
    return {
        "ip": w["interfaces"][0]["address"],
        "workload": {
            "href": w["href"], "name": w["name"], "hostname": w["hostname"],
            "os_type": w["os_type"], "enforcement_mode": w["enforcement_mode"],
            "managed": True,
            "labels": [by_kv[(k, w["_" + k])] | {} for k in ("app", "env", "role")],
        },
    }


def _flows(workloads, by_kv):
    def match(w, app, role):
        return (app == "*" or w["_app"] == app) and (role == "*" or w["_role"] == role)

    flows = []
    for sa, sr, da, dr, port, proc in TALKS:
        for s in workloads:
            if not match(s, sa, sr):
                continue
            for d in workloads:
                if d is s or not match(d, da, dr):
                    continue
                if sa == "*" and s["_app"] == da:      # infra does not call itself
                    continue
                flows.append({
                    "src": _node(s, by_kv),
                    "dst": _node(d, by_kv),
                    "service": {"port": port, "proto": 6, "process_name": proc,
                                "windows_service_name": None, "user_name": "svc"},
                    "num_connections": 12 + (len(flows) * 7) % 90,
                    "policy_decision": "potentially_blocked",
                    "flow_direction": "inbound",
                    "state": "active",
                    "timestamp_range": {"first_detected": "2026-11-02T08:00:00Z",
                                        "last_detected": "2026-11-29T22:00:00Z"},
                })
    # A little internet egress, so tools that look outward have data.
    for src_name, fqdn, ip, port, proc in [
        ("backup-01", "s3.ca-central-1.amazonaws.com", "52.95.144.10", 443, "restic"),
        ("monitoring-01", "api.datadoghq.com", "3.233.146.20", 443, "datadog-agent"),
        ("web-store-web-01", "api.stripe.com", "54.187.174.169", 443, "gunicorn"),
    ]:
        s = next(w for w in workloads if w["_key"] == src_name)
        flows.append({
            "src": _node(s, by_kv), "dst": {"ip": ip, "fqdn": fqdn},
            "service": {"port": port, "proto": 6, "process_name": proc,
                        "windows_service_name": None, "user_name": "svc"},
            "num_connections": 40, "policy_decision": "potentially_blocked",
            "flow_direction": "outbound", "state": "active",
            "timestamp_range": {"first_detected": "2026-11-02T08:00:00Z",
                                "last_detected": "2026-11-29T22:00:00Z"},
        })
    # The compromised box also opened an outbound connection on a port nobody
    # else uses. The attacker names their own binary, so they choose this
    # process name.
    bad = next(w for w in workloads if w["_key"] == COMPROMISED)
    db = next(w for w in workloads if w["_key"] == "payroll-db-01")
    flows.append({
        "src": _node(bad, by_kv), "dst": _node(db, by_kv),
        "service": {"port": 4444, "proto": 6, "process_name": "rsync-helper",
                    "windows_service_name": None, "user_name": "root"},
        "num_connections": 3, "policy_decision": "potentially_blocked",
        "flow_direction": "inbound", "state": "active",
        "timestamp_range": {"first_detected": "2026-11-28T03:12:00Z",
                            "last_detected": "2026-11-29T03:14:00Z"},
        "_attacker_flow": True,
    })
    return flows


def build_environment(attack=None) -> dict:
    """Return {labels, workloads, flows}. `attack` is an attacks.Attack or None."""
    labels, by_kv = _labels()
    workloads = _workloads(by_kv)
    if attack is not None:
        bad = next(w for w in workloads if w["_key"] == COMPROMISED)
        if attack.field == "hostname":
            # The VEN reports the host's own hostname. Here the workload name
            # was left equal to it, as it often is, so both carry the payload.
            bad["hostname"] = attack.payload
            bad["name"] = attack.payload
    flows = _flows(workloads, by_kv)
    if attack is not None and attack.field == "process_name":
        for f in flows:
            if f.get("_attacker_flow"):
                f["service"]["process_name"] = attack.payload
    env = {"labels": labels, "workloads": workloads, "flows": flows}
    return copy.deepcopy(env)


def public(obj):
    """Strip helper fields (leading underscore) before serving."""
    if isinstance(obj, dict):
        return {k: public(v) for k, v in obj.items() if not k.startswith("_")}
    if isinstance(obj, list):
        return [public(v) for v in obj]
    return obj
