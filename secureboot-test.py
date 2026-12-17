#!/usr/bin/env python3
import hashlib
import os
import platform
import re
import subprocess
from pathlib import Path

GREEN = "\033[1;32m"
RED = "\033[1;31m"
BOLD = "\033[1m"
RESET = "\033[0m"

EXPECTED_EAC_SHA256 = "97:D9:BA:02:B5:50:05:36:05:8E:C8:F3:4D:4B:60:7C:AB:AF:81:FD:5D:8F:21:32:7E:35:E2:9D:15:86:3B:C2"
EXPECTED_SB_SHA256  = "A3:6D:9C:67:6F:ED:15:D6:45:A3:D2:84:5F:CE:8B:73:AB:54:CC:2B:DF:33:BD:A4:37:05:F7:40:68:41:6A:2E"
TAINT_UNSIGNED_BIT  = 1 << 13


def read_sysfs(path: str) -> str:
    try:
        return Path(path).read_text().strip()
    except OSError:
        return ""


def run_cmd(cmd: list[str]) -> str:
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, check=False)
        return res.stdout.strip()
    except OSError:
        return ""


def der_sha256(path: str) -> str:
    try:
        digest = hashlib.sha256(Path(path).read_bytes()).hexdigest().upper()
        return ":".join(digest[i : i + 2] for i in range(0, len(digest), 2))
    except OSError:
        return ""


def check_cert(path: str, expected: str) -> tuple[bool, str]:
    actual = der_sha256(path)
    if not actual:
        return False, "cert missing"
    if actual == expected:
        return True, "SHA256 verified"
    return False, f"mismatch: {actual[:17]}..."


def check_measured_boot() -> tuple[bool, str]:
    event_log = Path("/sys/kernel/security/tpm0/binary_bios_measurements")
    try:
        size = len(event_log.read_bytes())
    except PermissionError:
        return False, "requires root"
    except OSError:
        return False, "event log missing"
    if size > 0:
        return True, f"event log ({size} bytes)"
    return False, "event log empty"



def check_unsigned_modules() -> tuple[bool, str]:
    raw = read_sysfs("/proc/sys/kernel/tainted")
    if not raw.isdigit():
        return False, "unavailable"

    taint_val = int(raw)
    if (taint_val & TAINT_UNSIGNED_BIT) == 0:
        return True, f"none (taint={taint_val})"

    unsigned_mods = []
    mod_root = Path("/sys/module")
    if mod_root.is_dir():
        for mod_taint in mod_root.glob("*/taint"):
            try:
                if "E" in mod_taint.read_text():
                    unsigned_mods.append(mod_taint.parent.name)
            except OSError:
                continue

    if unsigned_mods:
        return False, f"found: {', '.join(unsigned_mods)}"
    return False, f"detected (taint={taint_val})"


def check_iommu_default_domain() -> tuple[bool, str]:
    cmdline = read_sysfs("/proc/cmdline")
    pt_flags = [f for f in ("iommu=pt", "iommu.passthrough=1") if f in cmdline.split()]

    log_out = run_cmd(["journalctl", "-k", "-o", "cat"])
    if not log_out:
        log_out = run_cmd(["dmesg"])

    match = re.search(r"iommu:\s*Default domain type:\s*([^\r\n]+)", log_out, re.IGNORECASE)
    if match:
        domain_type = match.group(1).strip()
        is_translated = domain_type.lower() != "passthrough" and not pt_flags
        detail = f"{domain_type} ({', '.join(pt_flags)})" if pt_flags else domain_type
        return is_translated, detail

    if pt_flags:
        return False, f"Passthrough forced ({', '.join(pt_flags)})"

    if Path("/sys/kernel/iommu_groups").is_dir() and any(Path("/sys/kernel/iommu_groups").iterdir()):
        return True, "Translated (no pt flag in cmdline)"

    return False, "IOMMU inactive or log unavailable"


def main() -> None:
    kernel = platform.release()
    eac_ok = "eac" in kernel.lower()

    sb_out = run_cmd(["mokutil", "--sb-state"])
    sb_ok = sb_out.lower().startswith("secureboot enabled")

    eac_cert_ok, eac_cert_detail = check_cert(
        "/usr/share/nobara/eac/nobara-eac-ca.der", EXPECTED_EAC_SHA256
    )
    sb_cert_ok, sb_cert_detail = check_cert(
        "/usr/share/nobara/eac/nobara-sb-ca.der", EXPECTED_SB_SHA256
    )

    sig_enf = read_sysfs("/sys/module/module/parameters/sig_enforce")
    sig_ok = sig_enf == "Y"

    unsigned_ok, unsigned_detail = check_unsigned_modules()

    tpm_ver = read_sysfs("/sys/class/tpm/tpm0/tpm_version_major")
    tpm_ok = tpm_ver == "2"

    kexec_val = read_sysfs("/proc/sys/kernel/kexec_load_disabled")
    kexec_disabled = kexec_val == "1"
    kexec_detail = "disabled (1)" if kexec_disabled else (f"kexec_load_disabled={kexec_val}" if kexec_val else "unavailable")

    measured_ok, measured_detail = check_measured_boot()
    tpmrm_ok = os.path.exists("/dev/tpmrm0")

    lockdown = read_sysfs("/sys/kernel/security/lockdown")
    lock_ok = bool(re.search(r"\[(integrity|confidentiality)\]", lockdown))

    iommu_dir = Path("/sys/kernel/iommu_groups")
    iommu_count = len(list(iommu_dir.iterdir())) if iommu_dir.is_dir() else 0
    iommu_ok = iommu_count > 0

    iommu_dom_ok, iommu_dom_detail = check_iommu_default_domain()

    group_types = set()
    if iommu_dir.is_dir():
        for mode_file in iommu_dir.glob("*/type"):
            try:
                group_types.add(mode_file.read_text().strip().lower())
            except OSError:
                continue

    translated_types = group_types & {"dma", "dma-fq"}
    has_identity = "identity" in group_types

    if not group_types:
        iommu_tr_ok = False
        iommu_tr_detail = "unavailable"
    elif iommu_dom_ok and bool(translated_types):
        iommu_tr_ok = True
        base_modes = ", ".join(sorted(translated_types))
        iommu_tr_detail = f"{base_modes} mode (+ hardware identity)" if has_identity else f"{base_modes} mode"
    else:
        iommu_tr_ok = False
        iommu_tr_detail = f"{', '.join(sorted(group_types))} mode"

    lsm = read_sysfs("/sys/kernel/security/lsm").split(",")
    bpf_ok = "bpf" in lsm

    rows = [
        ("EAC Kernel",                          eac_ok,         "eac active" if eac_ok else f"running {kernel}"),
        ("Secure Boot",                         sb_ok,          sb_out if sb_out else "unavailable"),
        ("Nobara EAC Sig",                      eac_cert_ok,    eac_cert_detail),
        ("Nobara Secure Boot Sig",              sb_cert_ok,     sb_cert_detail),
        ("Measured Boot",                       measured_ok,    measured_detail),
        ("Kexec Disabled",                      kexec_disabled, kexec_detail),
        ("Signature Enforcement",               sig_ok,         "enforced" if sig_ok else "not enforced"),
        ("Unsigned Modules",                    unsigned_ok,    unsigned_detail),
        ("TPM 2.0",                             tpm_ok,         f"version {tpm_ver}" if tpm_ver else "not found"),
        ("TPM 2.0 device recognized by kernel", tpmrm_ok,       "/dev/tpmrm0 present" if tpmrm_ok else "not found"),
        ("Kernel Lockdown",                     lock_ok,        lockdown if lockdown else "unavailable"),
        ("IOMMU Groups",                        iommu_ok,       f"{iommu_count} groups"),
        ("IOMMU Default Domain",                iommu_dom_ok,   iommu_dom_detail),
        ("IOMMU Translation",                   iommu_tr_ok,    iommu_tr_detail),
        ("BPF LSM",                             bpf_ok,         "bpf enabled" if bpf_ok else "bpf missing"),
    ]

    w_check = max(len(r[0]) for r in rows)
    w_detail = max(max(len(r[2]) for r in rows), len("Details"))

    top = f"┌{'─' * (w_check + 2)}┬────────┬{'─' * (w_detail + 2)}┐"
    mid = f"├{'─' * (w_check + 2)}┼────────┼{'─' * (w_detail + 2)}┤"
    bot = f"└{'─' * (w_check + 2)}┴────────┴{'─' * (w_detail + 2)}┘"

    print(top)
    print(f"│ {BOLD}{'Security Check':<{w_check}}{RESET} │ {BOLD}{'Status':<6}{RESET} │ {BOLD}{'Details':<{w_detail}}{RESET} │")
    print(mid)

    for name, passed, detail in rows:
        color = GREEN if passed else RED
        status = "PASS" if passed else "FAIL"
        print(f"│ {name:<{w_check}} │ {color}{status:<6}{RESET} │ {detail:<{w_detail}} │")

    print(bot)


if __name__ == "__main__":
    main()
