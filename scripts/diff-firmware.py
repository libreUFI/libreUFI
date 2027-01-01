#!/usr/bin/env python3
"""Rootless pure-Python firmware comparator for Ubiquiti and OpenWrt images."""

import argparse
import hashlib
import io
import json
import struct
import sys
import tarfile
import zlib
from pathlib import Path

FDT_MAGIC = b"\xd0\x0d\xfe\xed"
FWX0_MAGIC = 0x46577830


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_cstr(buf: bytes) -> str:
    nul = buf.find(b"\0")
    raw = buf if nul < 0 else buf[:nul]
    return raw.decode("utf-8", errors="replace").strip()


def parse_fdt(blob: bytes) -> dict:
    if len(blob) < 40 or blob[:4] != FDT_MAGIC:
        return {}
    _, total, off_struct, off_strings, _, _, _, _, size_str, size_struct = struct.unpack(
        ">10I", blob[:40]
    )
    if off_strings + size_str > len(blob) or off_struct + size_struct > len(blob):
        return {}
    strings = blob[off_strings : off_strings + size_str]
    pos = off_struct
    end = off_struct + size_struct
    path = []
    images = {}
    configs = []
    kernel_arch = None

    while pos + 4 <= end:
        tok = struct.unpack(">I", blob[pos : pos + 4])[0]
        pos += 4
        if tok == 1:
            nul = blob.find(b"\0", pos, end)
            if nul < 0:
                break
            name = blob[pos:nul].decode("utf-8", errors="replace")
            pos = (nul + 4) & ~3
            path.append(name)
            if len(path) == 3 and path[1] == "images":
                images[path[2]] = {"data_size": None, "hash": None}
            elif len(path) == 3 and path[1] == "configurations":
                configs.append(path[2])
        elif tok == 2:
            if path:
                path.pop()
        elif tok == 3:
            if pos + 8 > end:
                break
            plen, noff = struct.unpack(">II", blob[pos : pos + 8])
            pos += 8
            val = blob[pos : pos + plen]
            pos = (pos + plen + 3) & ~3
            if noff >= len(strings):
                continue
            pname = parse_cstr(strings[noff:])
            if len(path) == 3 and path[1] == "images":
                entry = images.get(path[2])
                if entry is not None:
                    if pname == "data-size" and len(val) == 4:
                        entry["data_size"] = struct.unpack(">I", val)[0]
                    elif pname == "arch" and path[2] == "kernel":
                        kernel_arch = parse_cstr(val)
            elif len(path) == 4 and path[1] == "images" and pname == "value":
                entry = images.get(path[2])
                if entry is not None and path[3].startswith("hash"):
                    entry["hash"] = val.hex()
        elif tok == 4:
            continue
        elif tok == 9:
            break
        else:
            break

    return {
        "total_size": total,
        "kernel_arch": kernel_arch,
        "images": images,
        "configurations": sorted(configs),
    }


def mbn_v6_sig_info(elf: bytes) -> dict | None:
    if len(elf) < 52 or elf[:4] != b"\x7fELF" or elf[4] != 1:
        return None
    e_phoff = struct.unpack_from("<I", elf, 28)[0]
    e_phentsize = struct.unpack_from("<H", elf, 42)[0]
    e_phnum = struct.unpack_from("<H", elf, 44)[0]
    if e_phnum < 2 or e_phentsize < 32 or e_phoff + 2 * e_phentsize > len(elf):
        return None
    ph1_off = struct.unpack_from("<I", elf, e_phoff + e_phentsize + 4)[0]
    if ph1_off + 40 > len(elf):
        return None
    mbn_ver = struct.unpack_from("<I", elf, ph1_off + 4)[0]
    sig_size = struct.unpack_from("<I", elf, ph1_off + 24)[0]
    cert_size = struct.unpack_from("<I", elf, ph1_off + 32)[0]
    return {"mbn_version": mbn_ver, "sig_size": sig_size, "cert_size": cert_size}


def is_part_name(raw: bytes) -> bool:
    if not raw or raw[0] == 0:
        return False
    seen_nul = False
    for b in raw:
        if b == 0:
            seen_nul = True
        elif seen_nul or not (32 <= b < 127):
            return False
    return True


def inspect_image(path: Path) -> dict:
    data = path.read_bytes()
    info = {
        "path": str(path),
        "size_bytes": len(data),
        "sha256": sha256_hex(data),
        "format": "unknown",
        "version": None,
        "chunks": {},
        "tar_members": {},
        "uboot_mbn": None,
        "fit": None,
        "fwx0": None,
    }

    if data.startswith((b"UBNT", b"OPEN")):
        info["format"] = "ubnt-fw-container"
        info["version"] = parse_cstr(data[4 : min(260, len(data))]) or None
        start = None
        for off in range(4, min(4096, max(4, len(data) - 64))):
            if data[off : off + 4] in (b"PART", b"EMMC") and is_part_name(data[off + 4 : off + 36]):
                dsz = struct.unpack_from(">I", data, off + 48)[0]
                if dsz > 0 and off + 56 + dsz <= len(data):
                    start = off
                    break
        if start is not None:
            off = start
            while off + 56 <= len(data):
                tag = data[off : off + 4]
                if tag in (b"END.", b"ENDS"):
                    break
                if tag not in (b"PART", b"EMMC"):
                    break
                name = parse_cstr(data[off + 4 : off + 36])
                dsz, psz = struct.unpack_from(">II", data, off + 48)
                payload = data[off + 56 : off + 56 + dsz]
                info["chunks"][name] = {
                    "tag": tag.decode("ascii"),
                    "data_size": dsz,
                    "part_size": psz,
                    "sha256": sha256_hex(payload),
                }
                if name == "u-boot" and payload.startswith(b"\x7fELF"):
                    info["uboot_mbn"] = mbn_v6_sig_info(payload)
                if info["fit"] is None and payload.startswith(FDT_MAGIC):
                    info["fit"] = parse_fdt(payload)
                off = off + 56 + dsz + 8
        return info

    if len(data) >= 512 and data[257:262] == b"ustar":
        info["format"] = "openwrt-sysupgrade-tar"
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as tf:
            for m in tf.getmembers():
                if m.isfile():
                    f = tf.extractfile(m)
                    body = f.read() if f else b""
                    info["tar_members"][m.name] = {
                        "size": m.size,
                        "sha256": sha256_hex(body),
                    }
        return info

    if data.startswith(FDT_MAGIC) and len(data) >= 16 and data[-16:-12] == b"FWx0":
        info["format"] = "openwrt-fit-squashfs-fwx0"
        magic, stored_crc, ttype, _, _, _, tsize = struct.unpack(">IIBBBBi", data[-16:])
        calc_crc = (~zlib.crc32(data[:-16])) & 0xFFFFFFFF
        meta = ""
        if 16 < tsize <= len(data):
            meta = data[-tsize:-16].lstrip(b"\0").decode("utf-8", errors="replace").strip()
        info["fwx0"] = {
            "crc_valid": magic == FWX0_MAGIC and calc_crc == stored_crc,
            "trailer_type": ttype,
            "trailer_size": tsize,
            "metadata": meta,
        }
        info["fit"] = parse_fdt(data)
        return info

    if data.startswith(FDT_MAGIC):
        info["format"] = "standalone-u-boot-fit"
        info["fit"] = parse_fdt(data)
        return info

    return info


def compare(old: dict, new: dict) -> dict:
    diff = {
        "old": {"path": old["path"], "format": old["format"], "version": old["version"], "size_bytes": old["size_bytes"], "sha256": old["sha256"]},
        "new": {"path": new["path"], "format": new["format"], "version": new["version"], "size_bytes": new["size_bytes"], "sha256": new["sha256"]},
        "size_delta": new["size_bytes"] - old["size_bytes"],
        "chunks": {"added": [], "removed": [], "changed": []},
        "tar_members": {"added": [], "removed": [], "changed": []},
        "fit_images": {"added": [], "removed": [], "changed": []},
        "fit_configs": {"added": [], "removed": []},
        "uboot_mbn_changed": old["uboot_mbn"] != new["uboot_mbn"],
        "fwx0_changed": old["fwx0"] != new["fwx0"],
    }

    for key in ("chunks", "tar_members"):
        ok, nk = set(old[key]), set(new[key])
        diff[key]["added"] = sorted(nk - ok)
        diff[key]["removed"] = sorted(ok - nk)
        diff[key]["changed"] = sorted(k for k in (ok & nk) if old[key][k]["sha256"] != new[key][k]["sha256"])

    oi = (old["fit"] or {}).get("images", {})
    ni = (new["fit"] or {}).get("images", {})
    diff["fit_images"]["added"] = sorted(set(ni) - set(oi))
    diff["fit_images"]["removed"] = sorted(set(oi) - set(ni))
    diff["fit_images"]["changed"] = sorted(k for k in (set(oi) & set(ni)) if oi[k] != ni[k])

    oc = set((old["fit"] or {}).get("configurations", []))
    nc = set((new["fit"] or {}).get("configurations", []))
    diff["fit_configs"]["added"] = sorted(nc - oc)
    diff["fit_configs"]["removed"] = sorted(oc - nc)
    return diff


def render_markdown(diff: dict, old: dict, new: dict) -> str:
    lines = [
        "# Firmware Comparison Report",
        "",
        "| Field | Old | New |",
        "| :--- | :--- | :--- |",
        f"| File | `{Path(old['path']).name}` | `{Path(new['path']).name}` |",
        f"| Format | `{old['format']}` | `{new['format']}` |",
        f"| Version | `{old['version'] or 'n/a'}` | `{new['version'] or 'n/a'}` |",
        f"| Size | `{old['size_bytes']}` B | `{new['size_bytes']}` B (`{diff['size_delta']:+d}` B) |",
        f"| SHA-256 | `{old['sha256'][:16]}...` | `{new['sha256'][:16]}...` |",
        "",
    ]
    if old["uboot_mbn"] or new["uboot_mbn"]:
        lines.append(f"- **U-Boot MBN-v6 header:** old=`{old['uboot_mbn']}`, new=`{new['uboot_mbn']}`")
    if old["fwx0"] or new["fwx0"]:
        lines.append(f"- **FWx0 trailer:** old=`{old['fwx0']}`, new=`{new['fwx0']}`")
    for label, key in [("Container Chunks", "chunks"), ("Tar Members", "tar_members"), ("FIT Images", "fit_images")]:
        sec = diff[key]
        if sec["added"] or sec["removed"] or sec["changed"]:
            lines.extend(["", f"## {label}"])
            if sec["added"]:
                lines.append(f"- Added: {', '.join(f'`{x}`' for x in sec['added'])}")
            if sec["removed"]:
                lines.append(f"- Removed: {', '.join(f'`{x}`' for x in sec['removed'])}")
            if sec["changed"]:
                lines.append(f"- Changed: {', '.join(f'`{x}`' for x in sec['changed'])}")
    fc = diff["fit_configs"]
    if fc["added"] or fc["removed"]:
        lines.extend(["", "## FIT Configurations"])
        if fc["added"]:
            lines.append(f"- Added: {', '.join(f'`{x}`' for x in fc['added'])}")
        if fc["removed"]:
            lines.append(f"- Removed: {', '.join(f'`{x}`' for x in fc['removed'])}")
    if (
        not any(diff[k]["added"] or diff[k]["removed"] or diff[k]["changed"] for k in ("chunks", "tar_members", "fit_images"))
        and not (fc["added"] or fc["removed"])
        and not diff["uboot_mbn_changed"]
        and not diff["fwx0_changed"]
    ):
        lines.extend(["", "No structural differences detected."])
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description="Rootless libreUFI firmware image comparator.")
    parser.add_argument("old_fw", type=Path, help="Baseline firmware image")
    parser.add_argument("new_fw", type=Path, help="Target firmware image")
    parser.add_argument("--format", choices=("markdown", "json"), default="markdown")
    args = parser.parse_args()

    old = inspect_image(args.old_fw)
    new = inspect_image(args.new_fw)
    diff = compare(old, new)
    if args.format == "json":
        print(json.dumps(diff, indent=2))
    else:
        print(render_markdown(diff, old, new), end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())
