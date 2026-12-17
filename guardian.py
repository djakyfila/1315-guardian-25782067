import csv
import os
import re
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

import yaml
from netmiko import ConnectHandler

PLAYBOOK = "deploy_golden.yaml"
POLICY_FILE = "desired_state.yaml"
INVENTORY_FILE = "inventory.yaml"

CSV_HEADERS = [
    "timestamp",
    "cycle",
    "device",
    "code",
    "item",
    "expected",
    "actual",
    "status",
    "action",
]


def load_policy(path=POLICY_FILE):

    with open(path, "r") as f:

        return yaml.safe_load(f)





def load_devices(path=INVENTORY_FILE):

    with open(path, "r") as f:

        inv = yaml.safe_load(f)



    all_vars = inv.get("all", {}).get("vars", {})

    children = inv.get("all", {}).get("children", {})

    devices = []



    for group_name, role in (("routers", "router"), ("switches", "switch")):

        group = children.get(group_name, {})

        group_vars = group.get("vars", {})

        hosts = group.get("hosts", {}) or {}



        for name, host_vars in hosts.items():

            merged = {}

            merged.update(all_vars)

            merged.update(group_vars)

            merged.update(host_vars or {})



            devices.append(

                {

                    "name": name,

                    "role": role,

                    "netmiko": {

                        "device_type": "cisco_ios",

                        "host": merged["ansible_host"],

                        "username": merged["ansible_user"],

                        "password": str(merged["ansible_password"]),

                        "secret": str(merged.get("ansible_become_password", "")),


                        "fast_cli": False,

                    },

                }

            )

    return devices





def check_hostname(conn, name, xyz):

    expected = f"{name}-{xyz}"

    prompt = conn.find_prompt().strip()

    actual_host = prompt.split("(")[0].rstrip("#>").strip()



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





def check_syslog(conn, syslog_ip):

    expected = f"logging host {syslog_ip}"

    out = conn.send_command("show running-config | include logging host")

    pattern = rf"^\s*logging host {re.escape(syslog_ip)}(?:\s|$)"



    if re.search(pattern, out, re.MULTILINE):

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





def check_loopback(conn, lb_policy):

    lb_name = lb_policy["name"]

    exp_ip = lb_policy["ip"]

    exp_mask = lb_policy["mask"]

    exp_desc = lb_policy["description"]

    expected = "up + ip + description"



    run_out = conn.send_command(f"show running-config interface {lb_name}")

    if not run_out.strip() or "Invalid input" in run_out:

        return {

            "code": "GS-03",

            "item": lb_name,

            "expected": expected,

            "actual": "missing",

            "status": "DRIFT",

        }



    issues = []



    brief_out = conn.send_command("show ip interface brief")

    lb_line = ""

    for line in brief_out.splitlines():

        if line.strip().lower().startswith(lb_name.lower() + " "):

            lb_line = line.strip()

            break



    if re.search(r"^\s*shutdown\s*$", run_out, re.MULTILINE) or (

        lb_line and "down" in lb_line.lower()

    ):

        issues.append("shutdown")



    ip_m = re.search(r"^\s*ip address\s+(\S+)\s+(\S+)", run_out, re.MULTILINE)

    if not ip_m:

        issues.append("ip missing")

    elif ip_m.group(1) != exp_ip or ip_m.group(2) != exp_mask:

        issues.append(f"ip {ip_m.group(1)}/{ip_m.group(2)}")



    desc_m = re.search(r"^\s*description\s+(.+)$", run_out, re.MULTILINE)

    if not desc_m:

        issues.append("description missing")

    elif desc_m.group(1).strip() != exp_desc:

        issues.append(f"description renamed to {desc_m.group(1).strip()}")



    if not issues:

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

        "actual": "; ".join(issues),

        "status": "DRIFT",

    }





def check_vlan(conn, vlan_policy):

    vlan_id = str(vlan_policy["id"])

    vlan_name = vlan_policy["name"]

    item = f"VLAN {vlan_id}"



    out = conn.send_command("show vlan brief")

    pattern = rf"^\s*{re.escape(vlan_id)}\s+(.+?)\s+(?:active|suspend|act/\S+)"

    m = re.search(pattern, out, re.MULTILINE | re.IGNORECASE)



    if not m:

        return {

            "code": "GS-04",

            "item": item,

            "expected": vlan_name,

            "actual": "missing",

            "status": "DRIFT",

        }



    actual_name = m.group(1).strip()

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





def unreachable_rows(dev, policy, err_msg):

    xyz = str(policy["npm_xyz"])

    syslog_ip = policy["syslog_server"]

    rows = [

        {

            "code": "GS-01",

            "item": "hostname",

            "expected": f"{dev['name']}-{xyz}",

            "actual": err_msg,

            "status": "UNREACHABLE",

        },

        {

            "code": "GS-02",

            "item": "syslog",

            "expected": f"logging host {syslog_ip}",

            "actual": err_msg,

            "status": "UNREACHABLE",

        },

    ]

    if dev["role"] == "router":

        lb = policy["router_policy"]["loopback"]

        rows.append(

            {

                "code": "GS-03",

                "item": lb["name"],

                "expected": "up + ip + description",

                "actual": err_msg,

                "status": "UNREACHABLE",

            }

        )

    else:

        vlan = policy["switch_policy"]["vlan"]

        rows.append(

            {

                "code": "GS-04",

                "item": f"VLAN {vlan['id']}",

                "expected": vlan["name"],

                "actual": err_msg,

                "status": "UNREACHABLE",

            }

        )

    return rows





def poll_device(dev, policy):

    xyz = str(policy["npm_xyz"])

    syslog_ip = policy["syslog_server"]



    try:

        with ConnectHandler(**dev["netmiko"]) as conn:

            prompt = conn.find_prompt().strip()

            if prompt.endswith(">"):

                conn.enable()



            results = [

                check_hostname(conn, dev["name"], xyz),

                check_syslog(conn, syslog_ip),

            ]

            if dev["role"] == "router":

                results.append(check_loopback(conn, policy["router_policy"]["loopback"]))

            else:

                results.append(check_vlan(conn, policy["switch_policy"]["vlan"]))



        return dev["name"], results, None

    except Exception as exc:

        err_msg = f"{type(exc).__name__}: {exc}"

        return dev["name"], unreachable_rows(dev, policy, err_msg), err_msg





def poll_all(devices, policy, max_workers=7):

    start = time.time()

    with ThreadPoolExecutor(max_workers=max_workers) as pool:

        results = list(pool.map(lambda d: poll_device(d, policy), devices))

    elapsed = time.time() - start

    return results, elapsed





def init_csv(csv_path):

    if not os.path.exists(csv_path) or os.path.getsize(csv_path) == 0:

        with open(csv_path, "w", newline="") as f:

            writer = csv.writer(f)

            writer.writerow(CSV_HEADERS)





def append_csv(csv_path, rows):

    with open(csv_path, "a", newline="") as f:

        writer = csv.writer(f)

        writer.writerows(rows)





def main():

    policy = load_policy()

    devices = load_devices()



    xyz = str(policy["npm_xyz"])

    poll_interval = int(policy["guardian"]["poll_interval"])

    csv_path = f"monitoring_log_{xyz}.csv"

    init_csv(csv_path)



    dev_names = ", ".join(d["name"] for d in devices)

    print(f"[GUARDIAN-{xyz}] monitoring {dev_names} every {poll_interval}s")



    cycle = 0

    try:

        while True:

            cycle += 1

            now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

            print(f"[{now_str}] === cycle {cycle} ===")



            all_results, elapsed = poll_all(devices, policy, max_workers=7)

            csv_rows = []



            for dev_name, checks, _ in all_results:

                for chk in checks:

                    status = chk["status"]

                    if status == "COMPLIANT":

                        print(f"[OK] {dev_name} {chk['code']} {chk['item']}")

                    elif status == "DRIFT":

                        print(

                            f"[DRIFT] {dev_name} {chk['code']} {chk['item']}: "

                            f"expected {chk['expected']}, actual {chk['actual']}"

                        )

                    else:

                        print(

                            f"[UNREACHABLE] {dev_name} {chk['code']} {chk['item']}: "

                            f"{chk['actual']}"

                        )



                    csv_rows.append(

                        [

                            now_str,

                            cycle,

                            dev_name,

                            chk["code"],

                            chk["item"],

                            chk["expected"],

                            chk["actual"],

                            status,

                            "NONE",

                        ]

                    )



            append_csv(csv_path, csv_rows)

            print(f"polled {len(devices)} devices in {elapsed:.1f}s")

            time.sleep(poll_interval)

    except KeyboardInterrupt:

        print("\n[GUARDIAN] stopped by user.")





if __name__ == "__main__":

    main()

