import re
import struct

EXE_PATH = "Manhunt2.exe"

def get_pe_sections(data):
    pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
    num_sections = struct.unpack_from("<H", data, pe_offset + 6)[0]
    opt_header_size = struct.unpack_from("<H", data, pe_offset + 20)[0]
    image_base = struct.unpack_from("<I", data, pe_offset + 52)[0]
    sec_offset = pe_offset + 24 + opt_header_size
    sections = []
    for i in range(num_sections):
        off = sec_offset + i * 40
        name = data[off:off+8].rstrip(b"\x00").decode("ascii", errors="ignore")
        vsize, vaddr, rsize, raddr = struct.unpack_from("<IIII", data, off + 8)
        sections.append((name, vaddr, vsize, raddr, rsize))
    return image_base, sections

def raw_to_va(raw_off, image_base, sections):
    for name, vaddr, vsize, raddr, rsize in sections:
        if raddr <= raw_off < raddr + rsize:
            return image_base + vaddr + (raw_off - raddr)
    return 0

def format_aob(chunk, wildcard_offsets=None):
    if wildcard_offsets is None:
        wildcard_offsets = set()
    res = []
    for idx, b in enumerate(chunk):
        if idx in wildcard_offsets:
            res.append("??")
        else:
            res.append(f"{b:02X}")
    return " ".join(res)

def main():
    try:
        with open(EXE_PATH, "rb") as f:
            data = f.read()
    except FileNotFoundError:
        print(f"[ERROR] File {EXE_PATH} tidak ditemukan di root repository!")
        return

    image_base, sections = get_pe_sections(data)
    print(f"=== FALL-DEBUG MH2 AUTO-AOB EXTRACTOR ===")
    print(f"File Size : {len(data)} bytes | ImageBase : 0x{image_base:08X}")
    for name, vaddr, vsize, raddr, rsize in sections:
        print(f"Section {name:8s} -> VA: 0x{image_base+vaddr:08X} | Raw: 0x{raddr:08X} | Size: 0x{rsize:08X}")

    text_sec = next((s for s in sections if s[0] == ".text"), None)
    if not text_sec:
        print("[ERROR] Section .text tidak ditemukan!")
        return

    _, vaddr, vsize, raddr, rsize = text_sec
    code = data[raddr:raddr+rsize]

    # 1. Cari String Referensi Penting di .rdata/.data untuk melacak fungsi cheat & game
    keywords = [b"GOD_MODE", b"INFINITE_AMMO", b"STAMINA", b"HEALTH", b"PLAYER", b"SILENT", b"DAMAGE", b"CLIP"]
    print("\n--- [1] STRING REFERENCES & XREFS ---")
    for kw in keywords:
        pos = 0
        hits = 0
        while hits < 3:
            idx = data.find(kw, pos)
            if idx == -1:
                break
            va = raw_to_va(idx, image_base, sections)
            if va != 0:
                va_bytes = struct.pack("<I", va)
                xref_idx = code.find(va_bytes)
                if xref_idx != -1:
                    func_va = image_base + vaddr + xref_idx
                    start = max(0, xref_idx - 16)
                    snippet = code[start:start+24]
                    print(f"String '{kw.decode()}' @ 0x{va:08X} -> XREF @ 0x{func_va:08X}")
                    print(f"   AoB Context : {format_aob(snippet)}")
                    hits += 1
            pos = idx + 1

    # 2. Pola Instruksi x86 Khas Manhunt 2 (Float Sub/Store & Dec)
    print("\n--- [2] CANDIDATE INSTRUCTION AOBS (.text) ---")
    patterns = [
        ("GodMode / Health FSUB-FSTP", rb"\xD8\x66.\xD9\x5E.", {2, 5}),
        ("Health FSTP [reg+offset32]", rb"\xD9\x9E.{4}\x8B", {2, 3, 4, 5}),
        ("Ammo DEC [reg+offset8]", rb"\xFF\x4E.\x8B", {2}),
        ("Ammo SUB/MOV [reg+offset]", rb"\x83\x6E.\x01", {2}),
        ("Stamina FSTP [esi+offset32]", rb"\xD9\x9E.{4}\xD9\x86", {2, 3, 4, 5}),
        ("OneHit FLDZ/FSTP Enemy", rb"\xD9\x5F.\x8B", {2}),
        ("Stealth Awareness MOV", rb"\x89\x86.{4}\x8B\x4E", {2, 3, 4, 5}),
    ]

    for label, regex, wildcards in patterns:
        matches = list(re.finditer(regex, code, re.DOTALL))
        print(f"\n[*] {label}: ditemukan {len(matches)} kecocokan")
        for m in matches[:5]:
            off = m.start()
            va = image_base + vaddr + off
            chunk = code[off:off+12]
            print(f"    VA 0x{va:08X} -> AoB: {format_aob(chunk, wildcards)}")

if __name__ == "__main__":
    main()\n