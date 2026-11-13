"""PE (Windows executable) fayllarini pefile yordamida chuqur tahlil qilish."""

from __future__ import annotations

import datetime as _dt
from typing import Any

import pefile

from autoyara.analysis.filetype import shannon_entropy
from autoyara.analysis.strings import SUSPICIOUS_APIS

PACKER_SECTIONS = {
    "upx0": "UPX", "upx1": "UPX", "upx2": "UPX", ".aspack": "ASPack", ".adata": "ASPack",
    ".mpress1": "MPRESS", ".mpress2": "MPRESS", ".petite": "Petite", ".nsp0": "NsPack",
    ".nsp1": "NsPack", ".themida": "Themida", ".winlice": "WinLicense", ".vmp0": "VMProtect",
    ".vmp1": "VMProtect", ".enigma1": "Enigma", ".packed": "Generic packer", "pebundle": "PEBundle",
    ".kkrunchy": "kkrunchy", ".perplex": "Perplex", ".yp": "Y0da", "fsg!": "FSG", ".mew": "MEW",
}
STANDARD_SECTIONS = {
    ".text", ".rdata", ".data", ".rsrc", ".reloc", ".idata", ".edata", ".pdata", ".tls",
    ".bss", ".crt", ".code", "code", "data", ".didat", ".gfids", ".00cfg", ".xdata", ".CRT",
    "init", ".sdata", ".itext", ".textbss", ".gehcont", ".retplne", ".voltbl", ".fptable",
}
MACHINES = {0x14C: "i386", 0x8664: "AMD64", 0x1C0: "ARM", 0xAA64: "ARM64", 0x200: "IA64"}
SUBSYSTEMS = {1: "native", 2: "windows_gui", 3: "windows_cui", 9: "windows_ce_gui", 10: "efi_application"}

# CALL/JMP/PUSH kabi ko'rsatmalardan keyingi manzil baytlarini "??" bilan almashtirish
_REL_OPCODES = {0xE8: 4, 0xE9: 4, 0x68: 4, 0xA1: 4, 0xA3: 4, 0xB8: 4, 0xB9: 4, 0xBA: 4,
                0xBB: 4, 0xBE: 4, 0xBF: 4, 0xEB: 1}
_MODRM_MEM_OPCODES = {(0xFF, 0x15), (0xFF, 0x25), (0x8B, 0x0D), (0x8B, 0x15), (0x8B, 0x35),
                      (0x8B, 0x3D), (0x8B, 0x05), (0x89, 0x05), (0xC7, 0x05)}


def _decode(b: bytes | str | None) -> str:
    if b is None:
        return ""
    if isinstance(b, str):
        return b
    return b.rstrip(b"\x00").decode("utf-8", "replace")


def wildcard_code(code: bytes, max_len: int = 32) -> str:
    """Kod baytlarini YARA hex-satriga aylantiradi, o'zgaruvchan manzillarni ?? bilan.

    Bu oddiy evristika (to'liq disassembler emas), lekin kompilyator/linker
    tomonidan o'zgaradigan relative/absolute manzillarni yashirish uchun yetarli.
    """
    out: list[str] = []
    i = 0
    code = code[:max_len]
    while i < len(code):
        b = code[i]
        if i + 1 < len(code) and (b, code[i + 1]) in _MODRM_MEM_OPCODES:
            out += [f"{b:02X}", f"{code[i + 1]:02X}"]
            n = min(4, len(code) - i - 2)
            out += ["??"] * n
            i += 2 + n
            continue
        if b in _REL_OPCODES:
            out.append(f"{b:02X}")
            n = min(_REL_OPCODES[b], len(code) - i - 1)
            out += ["??"] * n
            i += 1 + n
            continue
        out.append(f"{b:02X}")
        i += 1
    # oxiridagi wildcardlarni olib tashlash (YARA ruxsat bermaydi)
    while out and out[-1] == "??":
        out.pop()
    return " ".join(out)


def analyze_pe(data: bytes) -> dict[str, Any]:
    """PE tuzilmasi haqida lug'at qaytaradi. Buzilgan fayllarda ham imkon qadar ishlaydi."""
    pe = pefile.PE(data=data, fast_load=True)
    try:
        pe.parse_data_directories(directories=[
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_DEBUG"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_TLS"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"],
        ])
    except Exception:  # noqa: BLE001 — buzilgan katalog butun tahlilni to'xtatmasin
        pass

    fh, oh = pe.FILE_HEADER, pe.OPTIONAL_HEADER
    info: dict[str, Any] = {
        "machine": MACHINES.get(fh.Machine, hex(fh.Machine)),
        "is_64bit": oh.Magic == 0x20B,
        "is_dll": bool(fh.Characteristics & 0x2000),
        "subsystem": SUBSYSTEMS.get(oh.Subsystem, str(oh.Subsystem)),
        "timestamp": fh.TimeDateStamp,
        "compile_time": "",
        "entry_point": oh.AddressOfEntryPoint,
        "image_base": oh.ImageBase,
        "headers_size": oh.SizeOfHeaders,
        "number_of_sections": fh.NumberOfSections,
        "sections": [],
        "imports": {},
        "import_count": 0,
        "suspicious_imports": {},
        "exports": [],
        "imphash": "",
        "rich_hash": "",
        "pdb_path": "",
        "has_tls": hasattr(pe, "DIRECTORY_ENTRY_TLS"),
        "is_signed": False,
        "certificate": None,
        "resources": [],
        "version_info": {},
        "overlay": None,
        "entry_point_section": "",
        "entry_point_bytes": "",
        "entry_point_pattern": "",
        "packer": [],
        "anomalies": [],
    }
    try:
        info["compile_time"] = _dt.datetime.fromtimestamp(fh.TimeDateStamp, _dt.timezone.utc).isoformat()
        if fh.TimeDateStamp > _dt.datetime.now(_dt.timezone.utc).timestamp() + 86400:
            info["anomalies"].append("Kompilyatsiya vaqti kelajakda (soxtalashtirilgan bo'lishi mumkin)")
    except (OverflowError, OSError, ValueError):
        info["anomalies"].append("Kompilyatsiya vaqti noto'g'ri")

    # --- Bo'limlar
    ep = oh.AddressOfEntryPoint
    for s in pe.sections:
        name = _decode(s.Name)
        raw = s.get_data()
        ch = s.Characteristics
        flags = ("R" if ch & 0x40000000 else "-") + ("W" if ch & 0x80000000 else "-") + \
                ("X" if ch & 0x20000000 else "-")
        ent = round(shannon_entropy(raw), 3)
        sec = {
            "name": name,
            "virtual_address": s.VirtualAddress,
            "virtual_size": s.Misc_VirtualSize,
            "raw_size": s.SizeOfRawData,
            "raw_offset": s.PointerToRawData,
            "entropy": ent,
            "flags": flags,
            "md5": s.get_hash_md5() if raw else "",
        }
        info["sections"].append(sec)
        if (s.Misc_VirtualSize or s.SizeOfRawData) and s.contains_rva(ep):
            info["entry_point_section"] = name
        if "W" in flags and "X" in flags:
            info["anomalies"].append(f"'{name}' bo'limi bir vaqtda yoziladigan va bajariladigan (W+X)")
        if ent > 7.2 and s.SizeOfRawData > 1024:
            info["anomalies"].append(f"'{name}' bo'limi entropiyasi yuqori ({ent}) — siqilgan/shifrlangan")
        if s.SizeOfRawData == 0 and s.Misc_VirtualSize > 0x10000:
            info["anomalies"].append(f"'{name}' bo'limi diskda bo'sh, xotirada katta (unpacking belgisi)")
        low = name.lower()
        if low in PACKER_SECTIONS:
            info["packer"].append(PACKER_SECTIONS[low])
        elif name and name not in STANDARD_SECTIONS and low not in STANDARD_SECTIONS:
            info["anomalies"].append(f"Nostandart bo'lim nomi: '{name}'")

    if ep and not info["entry_point_section"]:
        info["anomalies"].append("Kirish nuqtasi (EP) hech qaysi bo'limga tegishli emas")

    # --- Kirish nuqtasidagi baytlar
    try:
        ep_off = pe.get_offset_from_rva(ep)
        code = data[ep_off:ep_off + 48]
        if code:
            info["entry_point_bytes"] = code[:32].hex()
            info["entry_point_pattern"] = wildcard_code(code, 32)
    except Exception:  # noqa: BLE001
        pass

    # --- Importlar
    for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or []:
        dll = _decode(entry.dll).lower()
        funcs = []
        for imp in entry.imports:
            if imp.name:
                fn = _decode(imp.name)
                funcs.append(fn)
                if fn in SUSPICIOUS_APIS:
                    info["suspicious_imports"].setdefault(SUSPICIOUS_APIS[fn], []).append(f"{dll}!{fn}")
            elif imp.ordinal is not None:
                funcs.append(f"ord{imp.ordinal}")
        info["imports"][dll] = funcs
        info["import_count"] += len(funcs)
    try:
        info["imphash"] = pe.get_imphash() or ""
    except Exception:  # noqa: BLE001
        pass
    if info["import_count"] and info["import_count"] < 10 and any(
        f in ("LoadLibraryA", "LoadLibraryW", "GetProcAddress")
        for fs in info["imports"].values() for f in fs
    ):
        info["anomalies"].append("Importlar juda kam va LoadLibrary/GetProcAddress bor — dinamik API yuklash")

    # --- Eksportlar
    exp = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
    if exp is not None:
        info["exports"] = [_decode(e.name) for e in exp.symbols if e.name][:200]

    # --- Rich header
    try:
        rh = pe.get_rich_header_hash()
        info["rich_hash"] = rh or ""
    except Exception:  # noqa: BLE001
        pass

    # --- Debug (PDB yo'li)
    for dbg in getattr(pe, "DIRECTORY_ENTRY_DEBUG", []) or []:
        entry = getattr(dbg, "entry", None)
        pdb = getattr(entry, "PdbFileName", None) if entry is not None else None
        if pdb:
            info["pdb_path"] = _decode(pdb)
            break

    # --- Raqamli imzo
    try:
        sec_dir = oh.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]]
        info["is_signed"] = sec_dir.VirtualAddress > 0 and sec_dir.Size > 0
        if info["is_signed"]:
            # Security katalogida VirtualAddress — bu fayl ichidagi offset (RVA emas)
            info["certificate"] = {"offset": sec_dir.VirtualAddress, "size": sec_dir.Size}
    except (IndexError, AttributeError):
        pass

    # --- Resurslar
    res_root = getattr(pe, "DIRECTORY_ENTRY_RESOURCE", None)
    if res_root is not None:
        for rtype in res_root.entries[:64]:
            tname = str(rtype.name) if rtype.name else pefile.RESOURCE_TYPE.get(rtype.struct.Id, str(rtype.struct.Id))
            for rid in getattr(rtype, "directory", None).entries[:64] if hasattr(rtype, "directory") else []:
                for lang in getattr(rid, "directory", None).entries[:8] if hasattr(rid, "directory") else []:
                    if not hasattr(lang, "data") or not hasattr(lang.data, "struct"):
                        continue   # buzilgan resurs yozuvi
                    d = lang.data.struct
                    try:
                        blob = pe.get_data(d.OffsetToData, d.Size)
                    except Exception:  # noqa: BLE001
                        blob = b""
                    try:
                        file_off = pe.get_offset_from_rva(d.OffsetToData)
                    except Exception:  # noqa: BLE001
                        file_off = None
                    info["resources"].append({
                        "type": tname,
                        "offset": file_off,
                        "size": d.Size,
                        "entropy": round(shannon_entropy(blob), 3),
                        "lang": lang.data.lang,
                    })
        # Version info (OriginalFilename, CompanyName ...)
        try:
            for fi in getattr(pe, "FileInfo", []) or []:
                for item in fi:
                    for st in getattr(item, "StringTable", []) or []:
                        for k, v in st.entries.items():
                            info["version_info"][_decode(k)] = _decode(v)
        except Exception:  # noqa: BLE001
            pass

    # --- Overlay (fayl oxiriga qo'shilgan ma'lumot)
    try:
        ov = pe.get_overlay_data_start_offset()
        if ov is not None and ov < len(data):
            blob = data[ov:]
            info["overlay"] = {"offset": ov, "size": len(blob), "entropy": round(shannon_entropy(blob), 3)}
            if len(blob) > 4096 and not info["is_signed"]:
                info["anomalies"].append(f"Fayl oxirida {len(blob)} baytli overlay bor")
    except Exception:  # noqa: BLE001
        pass

    pe.close()
    info["packer"] = sorted(set(info["packer"]))
    return info
