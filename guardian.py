import csv

import re

import time

from datetime import datetime

from concurrent.futures import ThreadPoolExecutor


import yaml

from netmiko import ConnectHandler


PLAYBOOK = "deploy_golden.yaml"

DESIRED_STATE_FILE = "desired_state.yaml"

INVENTORY_FILE = "inventory.yaml"

MAX_WORKERS = 7



def load_policy(path=DESIRED_STATE_FILE):

    with open(path, "r") as f:

        return yaml.safe_load(f)



def load_inventory(path=INVENTORY_FILE):

    with open(path, "r") as f:

        inv = yaml.safe_load(f)


    all_vars = inv.get("all", {}).get("vars", {})

    children = inv.get("all", {}).get("children", {})

    devices = []


    for group_name, group_data in children.items():

        role = "router" if group_name == "routers" else "switch"

        group_vars = {**all_vars, **group_data.get("vars", {})}

        for host_name, host_vars in group_data.get("hosts", {}).items():

            merged = {**group_vars, **(host_vars or {})}

            ip = merged["ansible_host"]

            devices.append({

                "name": host_name,

                "role": role,

                "ip": ip,

                "netmiko": {

                    "device_type": "cisco_ios",

                    "host": ip,

                    "username": merged["ansible_user"],

                    "password": merged["ansible_password"],

                    "secret": merged.get("ansible_become_password", merged["ansible_password"]),

                    "timeout": 10,

                },

            })

    return devices



def check_hostname(conn, dev_name, policy):

    expected = f"{dev_name}-{policy['npm_xyz']}"

    prompt = conn.find_prompt().strip()

    actual_host = prompt.rstrip("#>").strip()

    if actual_host == expected:

        return {

            "code": "GS-01",

            "item": "hostname",

            "expected": expected,

            "actual": actual_host,

            "status": "COMPLIANT",

        }

    return {

        "code": "GS-01",

        "item": "hostname",

        "expected": expected,

        "actual": f"renamed to {actual_host}",

        "status": "DRIFT",

    }



def check_syslog(conn, policy):

    syslog_ip = str(policy["syslog_server"])

    expected = f"logging host {syslog_ip}"

    out = conn.send_command("show running-config | include logging host")

    if expected in out:

        return {

            "code": "GS-02",

            "item": "syslog",

            "expected": expected,

            "actual": "present",

            "status": "COMPLIANT",

        }

    return {

        "code": "GS-02",

        "item": "syslog",

        "expected": expected,

        "actual": "missing",

        "status": "DRIFT",

    }



def check_loopback(conn, policy):

    lb = policy["router_policy"]["loopback"]

    lb_name = lb["name"]

    lb_ip = lb["ip"]

    lb_mask = lb["mask"]

    lb_desc = lb["description"]

    expected = "up + ip + description"


    brief = conn.send_command("show ip interface brief")

    run_lb = conn.send_command(f"show running-config interface {lb_name}")


    if "Invalid" in run_lb or lb_name not in brief:

        return {

            "code": "GS-03",

            "item": lb_name,

            "expected": expected,

            "actual": "missing",

            "status": "DRIFT",

        }


    problems = []

    for line in brief.splitlines():

        if line.startswith(lb_name):

            if "administratively down" in line.lower():

                problems.append("shutdown")

            elif not re.search(r"\bup\s+up\b", line, re.IGNORECASE):

                problems.append("down")

            break


    if f"ip address {lb_ip} {lb_mask}" not in run_lb:

        problems.append("wrong ip")


    desc_match = re.search(r"^\s*description\s+(.+)$", run_lb, re.MULTILINE)

    if not desc_match:

        problems.append("missing description")

    elif desc_match.group(1).strip() != lb_desc:

        problems.append(f"renamed to {desc_match.group(1).strip()}")


    if not problems:

        return {

            "code": "GS-03",

            "item": lb_name,

            "expected": expected,

            "actual": "OK",

            "status": "COMPLIANT",

        }

    return {

        "code": "GS-03",

        "item": lb_name,

        "expected": expected,

        "actual": ", ".join(problems),

        "status": "DRIFT",

    }



def check_vlan(conn, policy):

    vlan = policy["switch_policy"]["critical_vlan"]

    vlan_id = str(vlan["id"])

    vlan_name = vlan["name"]

    item = f"VLAN {vlan_id}"


    out = conn.send_command(f"show vlan id {vlan_id}")

    match = re.search(rf"^\s*{vlan_id}\s+(\S+)\s+", out, re.MULTILINE)

    if not match:

        return {

            "code": "GS-04",

            "item": item,

            "expected": vlan_name,

            "actual": "missing",

            "status": "DRIFT",

        }


    actual_name = match.group(1).strip()

    if actual_name == vlan_name:

        return {

            "code": "GS-04",

            "item": item,

            "expected": vlan_name,

            "actual": actual_name,

            "status": "COMPLIANT",

        }

    return {

        "code": "GS-04",

        "item": item,

        "expected": vlan_name,

        "actual": f"renamed to {actual_name}",

        "status": "DRIFT",

    }



def poll_device(dev, policy):

    name = dev["name"]

    role = dev["role"]

    try:

        with ConnectHandler(**dev["netmiko"]) as conn:

            conn.enable()

            checks = [

                check_hostname(conn, name, policy),

                check_syslog(conn, policy),

                check_loopback(conn, policy) if role == "router" else check_vlan(conn, policy),

            ]

        return {"device": name, "role": role, "error": None, "checks": checks}

    except Exception as e:

        xyz = str(policy["npm_xyz"])

        syslog_ip = str(policy["syslog_server"])

        lb = policy["router_policy"]["loopback"]

        vlan = policy["switch_policy"]["critical_vlan"]

        third = (

            ("GS-03", lb["name"], "up + ip + description")

            if role == "router"

            else ("GS-04", f"VLAN {vlan['id']}", vlan["name"])

        )

        checks = [

            {"code": "GS-01", "item": "hostname", "expected": f"{name}-{xyz}", "actual": "unreachable", "status": "UNREACHABLE"},

            {"code": "GS-02", "item": "syslog", "expected": f"logging host {syslog_ip}", "actual": "unreachable", "status": "UNREACHABLE"},

            {"code": third[0], "item": third[1], "expected": third[2], "actual": "unreachable", "status": "UNREACHABLE"},

        ]

        return {"device": name, "role": role, "error": str(e), "checks": checks}



def poll_all(devices, policy):

    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as pool:

        return list(pool.map(lambda d: poll_device(d, policy), devices))



def main():

    policy = load_policy()

    devices = load_inventory()

    xyz = str(policy["npm_xyz"])

    interval = int(policy["guardian"]["poll_interval"])

    csv_file = f"monitoring_log_{xyz}.csv"


    with open(csv_file, "w", newline="") as f:

        writer = csv.writer(f)

        writer.writerow(["timestamp", "cycle", "device", "code", "item", "expected", "actual", "status", "action"])


    names = ", ".join(d["name"] for d in devices)

    print(f"[GUARDIAN-{xyz}] monitoring {names} every {interval}s")


    cycle = 0

    try:

        while True:

            cycle += 1

            now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

            print(f"\n[{now_str}] === cycle {cycle} ===")


            t0 = time.time()

            results = poll_all(devices, policy)

            elapsed = time.time() - t0


            rows = []

            for res in results:

                dev_name = res["device"]

                if res["error"]:

                    print(f"  [UNREACHABLE] {dev_name}: {res['error']}")

                for chk in res["checks"]:

                    if not res["error"]:

                        tag = "[OK]" if chk["status"] == "COMPLIANT" else "[DRIFT]"

                        if chk["status"] == "COMPLIANT":

                            print(f"  {tag:7s} {dev_name} {chk['code']} {chk['item']}")

                        else:

                            print(f"  {tag:7s} {dev_name} {chk['code']} {chk['item']}: expected {chk['expected']}, actual {chk['actual']}")

                    rows.append([

                        now_str, cycle, dev_name,

                        chk["code"], chk["item"], chk["expected"],

                        chk["actual"], chk["status"], "NONE",

                    ])


            print(f"  polled {len(devices)} devices in {elapsed:.1f}s")


            with open(csv_file, "a", newline="") as f:

                csv.writer(f).writerows(rows)


            time.sleep(interval)

    except KeyboardInterrupt:

        print("\n[STOPPED] Guardian stopped by user.")



if __name__ == "__main__":

    main()
