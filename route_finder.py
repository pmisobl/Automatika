\
import ipaddress
import json
import re
import time
import uuid
from urllib.parse import quote

import requests
import urllib3

from credentials import FMG


# ============================================================
# SETTINGS
# ============================================================

TASK_TIMEOUT = 90
LOG_RETRIES = 15
LOG_RETRY_DELAY = 1

FMG_HOST = FMG["host"].rstrip("/")
USERNAME = FMG["username"]
PASSWORD = FMG["password"]
VERIFY_TLS = FMG.get("verify_tls", True)

API_URL = f"{FMG_HOST}/jsonrpc"

HTTP = requests.Session()
HTTP.verify = VERIFY_TLS

if not VERIFY_TLS:
    urllib3.disable_warnings(
        urllib3.exceptions.InsecureRequestWarning
    )

fmg_session = None
rpc_id = 0


# ============================================================
# JSON-RPC CORE
# ============================================================

def next_rpc_id():
    global rpc_id
    rpc_id += 1
    return rpc_id


def rpc_raw(method, params, use_session=True, timeout=60):
    payload = {
        "id": next_rpc_id(),
        "method": method,
        "params": params,
    }

    if use_session and fmg_session:
        payload["session"] = fmg_session

    response = HTTP.post(
        API_URL,
        json=payload,
        timeout=timeout,
    )
    response.raise_for_status()

    try:
        return response.json()
    except ValueError as exc:
        raise RuntimeError(
            "FortiManager nije vratio JSON odgovor:\n"
            + response.text[:500]
        ) from exc


def get_status(response):
    try:
        status = response["result"][0]["status"]
        return (
            status.get("code"),
            status.get("message", "")
        )
    except (KeyError, IndexError, TypeError):
        return (
            None,
            "Nepoznat FortiManager odgovor"
        )


def require_ok(response, operation):
    code, message = get_status(response)

    if code != 0:
        raise RuntimeError(
            f"{operation} nije uspio: "
            f"code={code}, message={message}"
        )

    return response["result"][0].get("data")


# ============================================================
# LOGIN / LOGOUT
# ============================================================

def login():
    global fmg_session

    response = rpc_raw(
        "exec",
        [
            {
                "url": "/sys/login/user",
                "data": {
                    "user": USERNAME,
                    "passwd": PASSWORD,
                },
            }
        ],
        use_session=False,
    )

    require_ok(response, "Login")

    fmg_session = response.get("session")

    if not fmg_session:
        raise RuntimeError(
            "Login je prošao, ali session ID nije vraćen."
        )

    print("[OK] FortiManager login uspješan.")


def logout():
    global fmg_session

    if not fmg_session:
        return

    try:
        rpc_raw(
            "exec",
            [{"url": "/sys/logout"}],
        )
    except Exception:
        pass
    finally:
        fmg_session = None


# ============================================================
# FORTIMANAGER INVENTORY
# ============================================================

def get_adoms():
    response = rpc_raw(
        "get",
        [
            {
                "url": "/dvmdb/adom",
                "fields": ["name"],
                "option": ["no loadsub"],
            }
        ],
    )

    data = require_ok(
        response,
        "Čitanje ADOM liste"
    )

    if not isinstance(data, list):
        raise RuntimeError(
            "FortiManager nije vratio ADOM listu."
        )

    adoms = [
        str(item["name"])
        for item in data
        if isinstance(item, dict) and item.get("name")
    ]

    if not adoms:
        raise RuntimeError(
            "Nijedan ADOM nije pronađen."
        )

    return sorted(set(adoms), key=str.casefold)


def get_devices_in_adom(adom):
    adom_path = quote(adom, safe="")

    response = rpc_raw(
        "get",
        [
            {
                "url": f"/dvmdb/adom/{adom_path}/device",
                "fields": [
                    "name",
                    "sn",
                    "ip",
                    "platform_str",
                    "platform",
                ],
                "option": ["no loadsub"],
            }
        ],
    )

    code, _ = get_status(response)

    if code != 0:
        response = rpc_raw(
            "get",
            [
                {
                    "url": f"/dvmdb/adom/{adom_path}/device",
                    "option": ["no loadsub"],
                }
            ],
        )

    data = require_ok(
        response,
        f"Čitanje device liste iz ADOM-a {adom}",
    )

    if not isinstance(data, list):
        return []

    devices = []

    for item in data:
        if (
            not isinstance(item, dict)
            or not item.get("name")
        ):
            continue

        devices.append(
            {
                "name": str(item["name"]),
                "adom": adom,
                "ip": str(item.get("ip", "")),
                "serial": str(item.get("sn", "")),
                "platform": str(
                    item.get("platform_str")
                    or item.get("platform")
                    or ""
                ),
                "raw": item,
            }
        )

    return devices


def get_all_devices():
    inventory = []

    print("[*] Čitam FortiManager inventory...")

    for adom in get_adoms():
        try:
            inventory.extend(
                get_devices_in_adom(adom)
            )
        except RuntimeError as exc:
            print(
                f"[INFO] Preskačem ADOM '{adom}': {exc}"
            )

    if not inventory:
        raise RuntimeError(
            "Nisam pronašao nijedan managed FortiGate."
        )

    return sorted(
        inventory,
        key=lambda x: (
            x["name"].casefold(),
            x["adom"].casefold(),
        ),
    )


# ============================================================
# DEVICE SELECTION
# ============================================================

def choose_device(devices):
    while True:
        search = input(
            "\nSearch FortiGate (npr. RFW52): "
        ).strip()

        if not search:
            continue

        matches = [
            dev
            for dev in devices
            if search.casefold()
            in dev["name"].casefold()
        ]

        if not matches:
            print(
                f"[ERROR] Nema FortiGatea koji sadrži '{search}'."
            )
            continue

        print("\nMatching FortiGates:")
        print("-" * 95)
        print(
            f"{'#':>3}  "
            f"{'DEVICE':30} "
            f"{'ADOM':25} "
            f"{'MGMT IP':18}"
        )
        print("-" * 95)

        for idx, dev in enumerate(matches, start=1):
            print(
                f"{idx:>3}. "
                f"{dev['name']:30} "
                f"{dev['adom']:25} "
                f"{dev['ip']:18}"
            )

        print("-" * 95)

        while True:
            choice = input(
                "Izaberi broj "
                "(ili Enter za novu pretragu): "
            ).strip()

            if choice == "":
                break

            try:
                index = int(choice) - 1

                if 0 <= index < len(matches):
                    selected = matches[index]

                    print(
                        f"\n[OK] Izabran "
                        f"{selected['name']} "
                        f"(ADOM={selected['adom']}, "
                        f"IP={selected['ip']})"
                    )

                    return selected

            except ValueError:
                pass

            print("[ERROR] Neispravan izbor.")


# ============================================================
# LIVE FORTIGATE PROXY - READ ONLY
# ============================================================

def proxy_get(adom, device, resource):
    targets = [
        f"adom/{adom}/device/{device}",
        f"device/{device}",
    ]

    last_response = None

    for target in targets:
        response = rpc_raw(
            "exec",
            [
                {
                    "url": "sys/proxy/json",
                    "data": {
                        "target": [target],
                        "action": "get",
                        "resource": resource,
                    },
                }
            ],
        )

        last_response = response
        code, _ = get_status(response)

        if code == 0:
            return response

    code, message = get_status(last_response or {})

    raise RuntimeError(
        "Proxy GET prema FortiGateu nije uspio: "
        f"code={code}, message={message}"
    )


# ============================================================
# VDOM PARSER
# ============================================================

def extract_vdom_names(obj):
    if isinstance(obj, str):
        text = obj.strip()

        if text.startswith("{") or text.startswith("["):
            try:
                return extract_vdom_names(
                    json.loads(text)
                )
            except json.JSONDecodeError:
                return []

        return []

    if isinstance(obj, dict):
        results = obj.get("results")

        if isinstance(results, list):
            names = [
                str(item["name"])
                for item in results
                if (
                    isinstance(item, dict)
                    and item.get("name")
                )
            ]

            if names:
                return sorted(
                    set(names),
                    key=str.casefold,
                )

        if (
            isinstance(results, dict)
            and results.get("name")
        ):
            return [str(results["name"])]

        for value in obj.values():
            names = extract_vdom_names(value)

            if names:
                return names

    if isinstance(obj, list):
        for item in obj:
            names = extract_vdom_names(item)

            if names:
                return names

    return []


# ============================================================
# LIVE VDOM FAILSAFE
# ============================================================

def get_live_vdoms(adom, device):
    response = proxy_get(
        adom,
        device,
        "/api/v2/cmdb/system/vdom",
    )

    vdoms = extract_vdom_names(response)

    if not vdoms:
        raise RuntimeError(
            "Nisam uspio potvrditi LIVE VDOM listu.\n"
            "FAIL CLOSED - route lookup neće biti pokrenut."
        )

    return vdoms


def choose_vdom(adom, device):
    vdoms = get_live_vdoms(
        adom,
        device,
    )

    print("\nDostupni LIVE VDOM-ovi:")
    print("-" * 50)

    for vdom in vdoms:
        print(f"  {vdom}")

    print("-" * 50)

    canonical = {
        v.casefold(): v
        for v in vdoms
    }

    while True:
        entered = input(
            "Unesi VDOM: "
        ).strip()

        if not entered:
            print(
                "[ERROR] VDOM ne smije biti prazan."
            )
            continue

        selected = canonical.get(
            entered.casefold()
        )

        if selected:
            print(
                f"[OK] VDOM '{selected}' postoji "
                f"na '{device}'."
            )
            return selected

        print(
            f"[BLOCKED] VDOM '{entered}' NE POSTOJI "
            f"na '{device}'. Ništa nije izvršeno."
        )


# ============================================================
# IP VALIDATION
# ============================================================

def get_ipv4(prompt, allow_empty=False):
    while True:
        value = input(prompt).strip()

        if allow_empty and not value:
            return None

        try:
            return str(
                ipaddress.IPv4Address(value)
            )
        except ipaddress.AddressValueError:
            print(
                f"[ERROR] '{value}' nije validna IPv4 adresa."
            )


# ============================================================
# CREATE REMOTE CLI SCRIPT
# ============================================================

def create_remote_script(
    adom,
    script_name,
    command,
):
    content = command.rstrip() + "\n"
    adom_path = quote(adom, safe="")

    # FortiManager 7.6.5+
    response_new = rpc_raw(
        "set",
        [
            {
                "url":
                    f"/pm/config/adom/"
                    f"{adom_path}"
                    "/obj/fmg/script",
                "data": {
                    "name": script_name,
                    "type": "cli",
                    "target": "remote",
                    "content": content,
                },
            }
        ],
    )

    code_new, msg_new = get_status(
        response_new
    )

    if code_new == 0:
        return "new"

    # Legacy FortiManager
    response_old = rpc_raw(
        "set",
        [
            {
                "url":
                    f"/dvmdb/adom/"
                    f"{adom_path}/script",
                "data": {
                    "name": script_name,
                    "type": "cli",
                    "target": "remote_device",
                    "content": content,
                },
            }
        ],
    )

    code_old, msg_old = get_status(
        response_old
    )

    if code_old == 0:
        return "legacy"

    raise RuntimeError(
        "Ne mogu kreirati temporary remote CLI script.\n"
        f"7.6.5+ API: {code_new} / {msg_new}\n"
        f"Legacy API: {code_old} / {msg_old}"
    )


# ============================================================
# EXECUTE REMOTE CLI SCRIPT
# ============================================================

def execute_remote_script(
    adom,
    device,
    vdom,
    script_name,
    api_mode,
):
    adom_path = quote(adom, safe="")

    data = {
        "adom": adom,
        "package": "",
        "scope": [
            {
                "name": device,
                "vdom": vdom,
            }
        ],
        "script": script_name,
    }

    if api_mode == "legacy":
        data["target"] = "remote_device"

    response = rpc_raw(
        "exec",
        [
            {
                "url":
                    f"/dvmdb/adom/"
                    f"{adom_path}"
                    "/script/execute",
                "data": data,
            }
        ],
    )

    result = require_ok(
        response,
        "Remote CLI execution",
    )

    if (
        not isinstance(result, dict)
        or "task" not in result
    ):
        raise RuntimeError(
            "FortiManager nije vratio task ID."
        )

    return result["task"]


# ============================================================
# WAIT FOR TASK
# ============================================================

def wait_for_task(task_id):
    deadline = time.monotonic() + TASK_TIMEOUT

    while time.monotonic() < deadline:
        response = rpc_raw(
            "get",
            [
                {
                    "url":
                        f"/task/task/{task_id}"
                }
            ],
        )

        data = require_ok(
            response,
            f"Task {task_id}",
        )

        if isinstance(data, dict):
            percent = data.get("percent")
            state = str(
                data.get("state", "")
            ).lower()

            if (
                isinstance(percent, (int, float))
                and percent >= 100
            ):
                return

            if state in {
                "done",
                "complete",
                "completed",
                "finished",
            }:
                return

            lines = data.get("line") or []

            if isinstance(lines, list) and lines:
                failed = []
                all_done = True

                for line in lines:
                    if not isinstance(line, dict):
                        all_done = False
                        continue

                    err = line.get("err")

                    if err not in (None, 0, "0"):
                        failed.append(line)

                    line_state = str(
                        line.get("state", "")
                    ).lower()

                    line_percent = line.get(
                        "percent"
                    )

                    if (
                        line_state
                        not in {
                            "done",
                            "complete",
                            "completed",
                        }
                        and line_percent != 100
                    ):
                        all_done = False

                if failed:
                    raise RuntimeError(
                        "FortiManager task error: "
                        f"{failed}"
                    )

                if all_done:
                    return

        time.sleep(1)

    raise TimeoutError(
        f"Task {task_id} nije završen "
        f"u {TASK_TIMEOUT}s."
    )


# ============================================================
# GET SCRIPT OUTPUT
# ============================================================

def get_script_output(
    adom,
    device,
    script_name,
):
    adom_path = quote(adom, safe="")
    device_path = quote(device, safe="")

    log_id = None

    for _ in range(LOG_RETRIES):
        response = rpc_raw(
            "get",
            [
                {
                    "url":
                        f"/dvmdb/adom/"
                        f"{adom_path}"
                        "/script/log/summary/"
                        f"device/{device_path}"
                }
            ],
        )

        logs = require_ok(
            response,
            "Script execution summary",
        )

        if isinstance(logs, list):
            matching = [
                item
                for item in logs
                if (
                    isinstance(item, dict)
                    and item.get("script_name")
                    == script_name
                    and item.get("log_id")
                    is not None
                )
            ]

            if matching:
                def log_sort_key(item):
                    try:
                        return int(
                            item.get("log_id")
                        )
                    except (
                        TypeError,
                        ValueError,
                    ):
                        return -1

                log_id = max(
                    matching,
                    key=log_sort_key,
                ).get("log_id")

                break

        time.sleep(LOG_RETRY_DELAY)

    if log_id is None:
        raise RuntimeError(
            "Nije pronađen execution log "
            "za temporary script."
        )

    response = rpc_raw(
        "get",
        [
            {
                "url":
                    f"/dvmdb/adom/"
                    f"{adom_path}"
                    "/script/log/output/"
                    f"device/{device_path}"
                    f"/logid/{log_id}"
            }
        ],
    )

    return require_ok(
        response,
        f"CLI output log {log_id}",
    )


# ============================================================
# EXTRACT CLI OUTPUT
# ============================================================

def extract_cli_text(data):
    if isinstance(data, str):
        return data.strip()

    if isinstance(data, dict):
        for key in (
            "output",
            "content",
            "message",
            "result",
            "data",
        ):
            if key not in data:
                continue

            value = data[key]

            if (
                isinstance(value, str)
                and value.strip()
            ):
                return value.strip()

            if isinstance(
                value,
                (dict, list),
            ):
                text = extract_cli_text(value)

                if text:
                    return text

        return json.dumps(
            data,
            indent=2,
            ensure_ascii=False,
        )

    if isinstance(data, list):
        texts = [
            extract_cli_text(item)
            for item in data
        ]
        texts = [
            text
            for text in texts
            if text
        ]

        return "\n".join(texts)

    return str(data)


# ============================================================
# DELETE TEMP SCRIPT
# ============================================================

def delete_remote_script(
    adom,
    script_name,
    api_mode,
):
    adom_path = quote(adom, safe="")
    script_path = quote(script_name, safe="")

    attempts = []

    if api_mode == "new":
        attempts.append(
            {
                "url":
                    f"/pm/config/adom/"
                    f"{adom_path}"
                    "/obj/fmg/script/"
                    f"{script_path}"
            }
        )

    attempts.append(
        {
            "url":
                f"/dvmdb/adom/"
                f"{adom_path}/script/",
            "confirm": 1,
            "filter": [
                "name",
                "in",
                script_name,
            ],
        }
    )

    for params in attempts:
        response = rpc_raw(
            "delete",
            [params],
        )

        code, _ = get_status(response)

        if code == 0:
            print(
                "[OK] Temporary script obrisan."
            )
            return

    print(
        f"[WARNING] Temporary script "
        f"'{script_name}' nije "
        f"automatski obrisan."
    )


# ============================================================
# ROUTE LOOKUP RUNNER
# ============================================================

def run_route_lookup(
    adom,
    device,
    vdom,
    ip_address,
    label,
):
    script_name = (
        f"route_lookup_"
        f"{label.lower()}_"
        f"{uuid.uuid4().hex[:10]}"
    )

    script_mode = None

    try:
        command = (
            "get router info routing-table details "
            f"{ip_address}"
        )

        script_mode = create_remote_script(
            adom,
            script_name,
            command,
        )

        print(
            f"[OK] {label}: temporary script "
            f"kreiran ({script_mode})."
        )

        task_id = execute_remote_script(
            adom,
            device,
            vdom,
            script_name,
            script_mode,
        )

        print(
            f"[OK] {label}: task ID {task_id}"
        )

        wait_for_task(task_id)

        output_data = get_script_output(
            adom,
            device,
            script_name,
        )

        return extract_cli_text(
            output_data
        )

    finally:
        if (
            script_mode
            and fmg_session
        ):
            try:
                delete_remote_script(
                    adom,
                    script_name,
                    script_mode,
                )
            except Exception as exc:
                print(
                    f"[WARNING] Cleanup za {label} "
                    f"nije uspio: {exc}"
                )


# ============================================================
# ROUTE OUTPUT PARSER
# ============================================================

def parse_route_output(output):
    route = {
        "routing_entry": None,
        "protocol": None,
        "distance": None,
        "paths": [],
    }

    match = re.search(
        r"Routing entry for\s+(\S+)",
        output,
        re.IGNORECASE,
    )

    if match:
        route["routing_entry"] = match.group(1)

    match = re.search(
        r'Known via\s+"([^"]+)"'
        r'(?:,\s*distance\s+(\d+))?',
        output,
        re.IGNORECASE,
    )

    if match:
        route["protocol"] = match.group(1)
        route["distance"] = match.group(2)

    for raw_line in output.splitlines():
        line = raw_line.strip()

        if not line.startswith("*"):
            continue

        # * via 10.0.0.1, port1
        match = re.search(
            r"\*\s+via\s+"
            r"([0-9a-fA-F:.]+),"
            r"\s*([^\s,]+)",
            line,
            re.IGNORECASE,
        )

        if match:
            route["paths"].append(
                {
                    "next_hop": match.group(1),
                    "interface": match.group(2),
                    "raw": line,
                }
            )
            continue

        # * 10.0.0.1, via port1
        match = re.search(
            r"\*\s+"
            r"([0-9a-fA-F:.]+),"
            r"\s*via\s+"
            r"([^\s,]+)",
            line,
            re.IGNORECASE,
        )

        if match:
            route["paths"].append(
                {
                    "next_hop": match.group(1),
                    "interface": match.group(2),
                    "raw": line,
                }
            )
            continue

        # * is directly connected, port1
        match = re.search(
            r"\*.*"
            r"directly connected,"
            r"\s*([^\s,]+)",
            line,
            re.IGNORECASE,
        )

        if match:
            route["paths"].append(
                {
                    "next_hop": "directly connected",
                    "interface": match.group(1),
                    "raw": line,
                }
            )

    unique = []
    seen = set()

    for path in route["paths"]:
        key = (
            path["next_hop"],
            path["interface"],
        )

        if key not in seen:
            seen.add(key)
            unique.append(path)

    route["paths"] = unique

    return route


# ============================================================
# NORMALIZED INTERFACES
# ============================================================

def get_normalized_interfaces(adom):
    adom_path = quote(adom, safe="")

    response = rpc_raw(
        "get",
        [
            {
                "url":
                    f"/pm/config/adom/"
                    f"{adom_path}"
                    "/obj/dynamic/interface"
            }
        ],
    )

    data = require_ok(
        response,
        "Čitanje FortiManager "
        "Normalized Interfaces",
    )

    if not isinstance(data, list):
        raise RuntimeError(
            "Normalized Interface API "
            "nije vratio listu objekata."
        )

    return data


def as_string_list(value):
    if value is None:
        return []

    if isinstance(value, str):
        return [value]

    if isinstance(value, (int, float)):
        return [str(value)]

    if isinstance(value, list):
        result = []

        for item in value:
            if isinstance(
                item,
                (str, int, float),
            ):
                result.append(str(item))

        return result

    return []


def enabled(value):
    return value in (
        True,
        1,
        "1",
        "enable",
        "enabled",
        "yes",
    )


def platform_candidates(device):
    candidates = set()

    if device.get("platform"):
        candidates.add(
            str(device["platform"])
        )

    raw = device.get("raw") or {}

    if isinstance(raw, dict):
        for key in (
            "platform",
            "platform_str",
        ):
            value = raw.get(key)

            if value not in (
                None,
                "",
            ):
                candidates.add(
                    str(value)
                )

    return {
        item.casefold()
        for item in candidates
    }


def dedupe_mapping_results(results):
    seen = set()
    unique = []

    for item in results:
        key = (
            item["name"],
            item["mapping_type"],
        )

        if key not in seen:
            seen.add(key)
            unique.append(item)

    return unique


def resolve_normalized_interface(
    normalized_objects,
    device,
    vdom,
    local_interface,
):
    local_cf = local_interface.casefold()
    device_cf = device["name"].casefold()
    vdom_cf = vdom.casefold()

    # 1. Per-device mapping
    per_device = []

    for obj in normalized_objects:
        if (
            not isinstance(obj, dict)
            or not obj.get("name")
        ):
            continue

        mappings = (
            obj.get("dynamic_mapping")
            or []
        )

        for mapping in mappings:
            if not isinstance(mapping, dict):
                continue

            local_interfaces = (
                as_string_list(
                    mapping.get("local-intf")
                )
            )

            local_set = {
                x.casefold()
                for x in local_interfaces
            }

            if local_cf not in local_set:
                continue

            scopes = (
                mapping.get("_scope")
                or []
            )

            if isinstance(scopes, dict):
                scopes = [scopes]

            for scope in scopes:
                if not isinstance(scope, dict):
                    continue

                scope_device = str(
                    scope.get("name", "")
                ).casefold()

                scope_vdom = str(
                    scope.get("vdom", "")
                ).casefold()

                if (
                    scope_device == device_cf
                    and scope_vdom == vdom_cf
                ):
                    per_device.append(
                        {
                            "name": str(
                                obj["name"]
                            ),
                            "mapping_type":
                                "per-device",
                        }
                    )

    if per_device:
        return dedupe_mapping_results(
            per_device
        )

    # 2. Per-platform mapping
    platforms = platform_candidates(
        device
    )

    per_platform = []

    if platforms:
        for obj in normalized_objects:
            if (
                not isinstance(obj, dict)
                or not obj.get("name")
            ):
                continue

            mappings = (
                obj.get("platform_mapping")
                or []
            )

            for mapping in mappings:
                if not isinstance(
                    mapping,
                    dict,
                ):
                    continue

                mapping_platform = str(
                    mapping.get("name", "")
                ).casefold()

                mapped_interfaces = (
                    as_string_list(
                        mapping.get("intf-zone")
                    )
                )

                mapped_set = {
                    x.casefold()
                    for x in mapped_interfaces
                }

                if (
                    mapping_platform
                    in platforms
                    and local_cf
                    in mapped_set
                ):
                    per_platform.append(
                        {
                            "name": str(
                                obj["name"]
                            ),
                            "mapping_type":
                                "per-platform",
                        }
                    )

    if per_platform:
        return dedupe_mapping_results(
            per_platform
        )

    # 3. Default mapping
    defaults = []

    for obj in normalized_objects:
        if (
            not isinstance(obj, dict)
            or not obj.get("name")
        ):
            continue

        if not enabled(
            obj.get("default-mapping")
        ):
            continue

        default_interfaces = (
            as_string_list(
                obj.get("defmap-intf")
            )
        )

        default_set = {
            x.casefold()
            for x in default_interfaces
        }

        if local_cf in default_set:
            defaults.append(
                {
                    "name": str(
                        obj["name"]
                    ),
                    "mapping_type":
                        "default",
                }
            )

    return dedupe_mapping_results(
        defaults
    )


# ============================================================
# DISPLAY HELPERS
# ============================================================

def describe_path(
    path,
    normalized_objects,
    device,
    vdom,
):
    mappings = resolve_normalized_interface(
        normalized_objects,
        device,
        vdom,
        path["interface"],
    )

    normalized = "NOT FOUND"
    mapping_type = "-"

    if len(mappings) == 1:
        normalized = mappings[0]["name"]
        mapping_type = mappings[0][
            "mapping_type"
        ]
    elif len(mappings) > 1:
        normalized = "AMBIGUOUS: " + ", ".join(
            item["name"]
            for item in mappings
        )
        mapping_type = ", ".join(
            item["mapping_type"]
            for item in mappings
        )

    return {
        "next_hop": path["next_hop"],
        "interface": path["interface"],
        "normalized": normalized,
        "mapping_type": mapping_type,
    }


def print_route_section(
    title,
    ip_address,
    route,
    normalized_objects,
    device,
    vdom,
):
    print("\n" + "-" * 78)
    print(title)
    print("-" * 78)

    print(
        f"IP              : {ip_address}"
    )
    print(
        f"Routing entry   : "
        f"{route['routing_entry'] or 'N/A'}"
    )
    print(
        f"Protocol        : "
        f"{route['protocol'] or 'N/A'}"
    )
    print(
        f"Distance        : "
        f"{route['distance'] or 'N/A'}"
    )

    if not route["paths"]:
        print(
            "Interface       : "
            "NOT PARSED"
        )
        return

    for idx, path in enumerate(
        route["paths"],
        start=1,
    ):
        result = describe_path(
            path,
            normalized_objects,
            device,
            vdom,
        )

        print(
            f"\nPath #{idx}"
        )
        print(
            f"Next hop        : "
            f"{result['next_hop']}"
        )
        print(
            f"Local interface : "
            f"{result['interface']}"
        )
        print(
            f"Normalized intf : "
            f"{result['normalized']}"
        )
        print(
            f"Mapping type    : "
            f"{result['mapping_type']}"
        )


# ============================================================
# MAIN
# ============================================================

def main():
    print("=" * 78)
    print(
        "FORTIMANAGER SAFE ROUTE FINDER"
    )
    print("=" * 78)

    try:
        login()

        inventory = get_all_devices()

        selected_device = choose_device(
            inventory
        )

        adom = selected_device["adom"]
        device = selected_device["name"]

        # Fail-safe:
        # live VDOM validation
        vdom = choose_vdom(
            adom,
            device,
        )

        source_ip = get_ipv4(
            "\nSource IPv4 "
            "(Enter = preskoči): ",
            allow_empty=True,
        )

        destination_ip = get_ipv4(
            "Destination IPv4: "
        )

        print("\nProvjereno:")
        print(
            f"  Device      : {device}"
        )
        print(
            f"  ADOM        : {adom}"
        )
        print(
            f"  VDOM        : {vdom}"
        )
        print(
            f"  Source      : "
            f"{source_ip or 'N/A'}"
        )
        print(
            f"  Destination : "
            f"{destination_ip}"
        )

        normalized_objects = (
            get_normalized_interfaces(
                adom
            )
        )

        source_output = None
        source_route = None

        if source_ip:
            source_output = run_route_lookup(
                adom,
                device,
                vdom,
                source_ip,
                "SOURCE",
            )

            source_route = parse_route_output(
                source_output
            )

        destination_output = (
            run_route_lookup(
                adom,
                device,
                vdom,
                destination_ip,
                "DESTINATION",
            )
        )

        destination_route = (
            parse_route_output(
                destination_output
            )
        )

        print("\n" + "=" * 78)
        print("ROUTE FINDER RESULT")
        print("=" * 78)

        print(
            f"FortiGate       : {device}"
        )
        print(
            f"ADOM            : {adom}"
        )
        print(
            f"VDOM            : {vdom}"
        )

        if (
            source_ip
            and source_route
        ):
            print_route_section(
                "SOURCE RETURN-ROUTE",
                source_ip,
                source_route,
                normalized_objects,
                selected_device,
                vdom,
            )

            print(
                "\n[INFO] Source interface iznad "
                "je interfejs kojim firewall rutira "
                "NAZAD prema source IP-u. "
                "To nije nužno dokaz stvarnog ingress "
                "interfejsa u asimetričnom routingu."
            )

        print_route_section(
            "DESTINATION ROUTE",
            destination_ip,
            destination_route,
            normalized_objects,
            selected_device,
            vdom,
        )

        print("\n" + "=" * 78)

        print("\n--- RAW DESTINATION OUTPUT ---")
        print(destination_output)
        print("--- END RAW OUTPUT ---")

        if source_output:
            print("\n--- RAW SOURCE OUTPUT ---")
            print(source_output)
            print("--- END RAW OUTPUT ---")

    finally:
        logout()


if __name__ == "__main__":
    try:
        main()

    except KeyboardInterrupt:
        print(
            "\nPrekinuto od korisnika."
        )

    except Exception as exc:
        print("\n[ABORTED]")
        print(exc)
        print(
            "Safety policy: validacija "
            "nije prošla -> STOP."
        )
