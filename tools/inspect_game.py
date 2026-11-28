#!/usr/bin/env python3
"""Static inspection of an AIR desktop game folder (SWFs, ANEs, descriptor).

Reports what matters for an iOS (Harman AIR, AOT) port:
  * SWF version, compression, stage size, frame rate, AS3 flag
  * which SWFs contain ActionScript (DoABC) -> must be AOT-compiled on iOS
  * desktop-only / extension / dynamic-loading identifiers found in bytecode strings
  * AIR descriptor: namespace (AIR version), extensions, window settings
Usage: inspect_game.py <game_dir> [--json out.json]
"""
import json, lzma, os, re, struct, sys, zlib
import xml.etree.ElementTree as ET

# Identifiers searched for in ABC constant pools (names and namespaces are stored separately,
# so we look for simple tokens, not dotted names).
DESKTOP_TOKENS = {
    "desktop": ["NativeApplication", "NativeWindow", "NativeWindowInitOptions", "NativeProcess",
                "NativeProcessStartupInfo", "NativeMenu", "NativeMenuItem", "Screen",
                "SystemTrayIcon", "DockIcon", "InvokeEvent", "flash.desktop"],
    "filesystem": ["File", "FileStream", "FileMode", "flash.filesystem", "applicationStorageDirectory",
                   "applicationDirectory", "documentsDirectory", "userDirectory", "desktopDirectory"],
    "extensions": ["ExtensionContext", "FRESteamWorks", "SteamWorks", "steamworks", "amanitadesign",
                   "flash.external"],
    "display_desktop": ["fullScreenInteractive", "StageDisplayState", "displayState", "nativeWindow",
                        "nativeApplication", "fullScreenSourceRect"],
    "input_desktop": ["MouseEvent", "RIGHT_CLICK", "MIDDLE_CLICK", "Keyboard", "KeyboardEvent",
                      "ContextMenu", "mouseWheel", "MOUSE_WHEEL", "GameInput", "GameInputDevice"],
    "dynamic_loading": ["Loader", "LoaderContext", "loadBytes", "allowCodeImport", "applicationDomain",
                        "ApplicationDomain", "URLLoader", "URLStream", "getDefinitionByName", "getDefinition"],
    "other_risky": ["NetConnection", "NetStream", "Video", "StageVideo", "Capabilities", "ShaderFilter",
                    "Shader", "Worker", "WorkerDomain", "SharedObject", "LocalConnection", "Multitouch"],
}

def read_swf(path):
    d = open(path, "rb").read()
    sig, ver, flen = d[:3], d[3], struct.unpack("<I", d[4:8])[0]
    if sig == b"FWS": body, comp = d[8:], "none"
    elif sig == b"CWS": body, comp = zlib.decompress(d[8:]), "zlib"
    elif sig == b"ZWS":
        props = d[12:17]
        hdr = props + struct.pack("<Q", flen - 8)
        body, comp = lzma.decompress(hdr + d[17:], format=lzma.FORMAT_ALONE), "lzma"
    else:
        raise ValueError("not a SWF")
    return ver, comp, flen, body

def parse_swf(path):
    ver, comp, flen, body = read_swf(path)
    nbits = body[0] >> 3
    rect_bytes = (5 + 4 * nbits + 7) // 8
    # RECT values are bit-packed signed ints in twips
    bits = "".join(f"{b:08b}" for b in body[:rect_bytes])
    vals, pos = [], 5
    for _ in range(4):
        v = int(bits[pos:pos + nbits], 2)
        if bits[pos] == "1": v -= 1 << nbits
        vals.append(v); pos += nbits
    width, height = (vals[1] - vals[0]) // 20, (vals[3] - vals[2]) // 20
    p = rect_bytes
    fps = body[p + 1] + body[p] / 256.0  # 8.8 fixed
    frames = struct.unpack("<H", body[p + 2:p + 4])[0]
    p += 4
    tags, abc_blobs, as3 = {}, [], None
    while p + 2 <= len(body):
        hv = struct.unpack("<H", body[p:p + 2])[0]; p += 2
        code, ln = hv >> 6, hv & 0x3F
        if ln == 0x3F:
            ln = struct.unpack("<I", body[p:p + 4])[0]; p += 4
        data = body[p:p + ln]; p += ln
        tags[code] = tags.get(code, 0) + 1
        if code in (72, 82): abc_blobs.append(data)
        if code == 69 and data: as3 = bool(data[0] & 0x08)
        if code == 0: break
    return dict(version=ver, compression=comp, width=width, height=height, fps=round(fps, 2),
                frames=frames, as3_flag=as3, abc_blocks=len(abc_blobs),
                tag_counts={str(k): v for k, v in sorted(tags.items())}), abc_blobs, body

def printable_strings(blob, minlen=3):
    return set(m.group().decode("ascii", "ignore") for m in re.finditer(rb"[\x20-\x7e]{%d,}" % minlen, blob))

def scan_tokens(strings):
    found = {}
    for cat, toks in DESKTOP_TOKENS.items():
        hit = sorted(t for t in toks if t in strings)
        if hit: found[cat] = hit
    return found

def inspect_descriptor(path):
    out = {"path": path}
    try:
        root = ET.parse(path).getroot()
        out["namespace"] = root.tag.split("}")[0].strip("{") if "}" in root.tag else root.tag
        ns = "{" + out["namespace"] + "}" if "}" in root.tag else ""
        out["extensions"] = [e.text for e in root.iter(ns + "extensionID")]
        for k in ("id", "versionNumber", "filename", "name"):
            el = root.find(ns + k)
            if el is not None and el.text: out[k] = el.text.strip()
        iw = root.find(ns + "initialWindow")
        if iw is not None:
            out["initialWindow"] = {c.tag.replace(ns, ""): (c.text or "").strip() for c in iw}
        out["supportedProfiles"] = (root.findtext(ns + "supportedProfiles") or "").strip()
    except Exception as e:
        out["error"] = str(e)
    return out

def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    root = sys.argv[1]
    report = {"swfs": [], "anes": [], "descriptors": [], "other_binaries": [], "swf_name_references": {}}
    all_strings = {}
    for dp, _, fns in os.walk(root):
        for fn in fns:
            full = os.path.join(dp, fn); rel = os.path.relpath(full, root); low = fn.lower()
            size = os.path.getsize(full)
            if low.endswith(".swf"):
                try:
                    info, blobs, body = parse_swf(full)
                    strs = set()
                    for b in blobs: strs |= printable_strings(b)
                    info.update(path=rel, bytes=size, tokens=scan_tokens(strs),
                                swf_strings=sorted(s for s in strs if ".swf" in s.lower())[:40])
                    info["has_actionscript"] = bool(blobs)
                    report["swfs"].append(info); all_strings[rel] = strs
                except Exception as e:
                    report["swfs"].append({"path": rel, "bytes": size, "error": str(e)})
            elif low.endswith(".ane"):
                report["anes"].append({"path": rel, "bytes": size})
            elif low == "application.xml":
                report["descriptors"].append(inspect_descriptor(full))
            elif low.endswith((".exe", ".dll", ".so", ".dylib")):
                report["other_binaries"].append({"path": rel, "bytes": size})
    # ANE internals: zip with extension.xml and per-platform native libs
    import zipfile
    for a in report["anes"]:
        try:
            with zipfile.ZipFile(os.path.join(root, a["path"])) as z:
                names = z.namelist()
                a["platforms"] = sorted({n.split("/")[1] for n in names if n.startswith("META-INF/ANE/") and n.count("/") > 2})
                a["has_ios_arm"] = any("iPhone-ARM" in n for n in names)
        except Exception as e:
            a["error"] = str(e)
    txt = []
    txt.append(f"== {len(report['swfs'])} SWF(s), {len(report['anes'])} ANE(s), {len(report['descriptors'])} descriptor(s)")
    for s in sorted(report["swfs"], key=lambda x: -x.get("bytes", 0)):
        if "error" in s: txt.append(f"- {s['path']}: ERROR {s['error']}"); continue
        txt.append(f"- {s['path']}  {s['bytes']/1e6:.1f} MB  SWF v{s['version']} ({s['compression']})  "
                   f"{s['width']}x{s['height']} @ {s['fps']} fps  frames={s['frames']}  "
                   f"AS3={s['as3_flag']}  ABC blocks={s['abc_blocks']}")
        for cat, hit in s["tokens"].items(): txt.append(f"    {cat}: {', '.join(hit)}")
        if s["swf_strings"]: txt.append(f"    .swf strings: {s['swf_strings'][:10]}")
    for a in report["anes"]: txt.append(f"- ANE {a['path']}: platforms={a.get('platforms')} ios_arm={a.get('has_ios_arm')}")
    for d in report["descriptors"]: txt.append(f"- descriptor {json.dumps(d)}")
    for b in report["other_binaries"][:30]: txt.append(f"- binary {b['path']} ({b['bytes']} B)")
    out = "\n".join(txt)
    print(out)
    if "--json" in sys.argv:
        json.dump(report, open(sys.argv[sys.argv.index("--json") + 1], "w"), indent=2)

if __name__ == "__main__":
    main()
