#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Generate only the missing WFP constants from an explicitly selected local SDK.
No network access, no changes to compiler or SDK installation, no firewall calls.
The resulting header belongs to the local candidate build, not the distribution.
"""
import argparse
import hashlib
import json
import re
from pathlib import Path

def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def generate(sdk, source, output):
    headers = [sdk / "um/fwpmu.h", sdk / "shared/fwpmtypes.h", sdk / "shared/fwptypes.h"]
    data = [p.read_text(encoding="utf-8-sig") for p in headers]
    text = source.read_text(encoding="utf-8-sig")
    guids = sorted(set(re.findall(r"\bFWPM_(?:LAYER|CONDITION)_[A-Z0-9_]+\b", text)))
    flags = sorted(set(re.findall(r"\bFWPM_(?:FILTER|SUBLAYER)_FLAG_[A-Z0-9_]+\b", text)))
    if not guids or not flags:
        raise ValueError("Missing WFP source references")
    lines = ["// Generated from the selected local Windows SDK. Do not edit.",
             "#pragma once", "#include <winsock2.h>", "#include <fwpmu.h>"]
    for name in guids:
        matches = re.findall(r"DEFINE_GUID\s*\(\s*" + name +
                             r"\s*,\s*((?:0x[0-9a-fA-F]+\s*,\s*){10}0x[0-9a-fA-F]+)\s*\);", data[0])
        if len(matches) != 1:
            raise ValueError("SDK GUID declaration is not unique: " + name)
        values = re.findall(r"0x[0-9a-fA-F]+", matches[0])
        limits = [0xffffffff, 0xffff, 0xffff] + [255]*8
        if any(int(v,16)>limit for v,limit in zip(values,limits)):
            raise ValueError("Invalid SDK GUID components")
        lines.append("static const GUID " + name + " = {" +
                     ",".join(values[:3]) + ", {" + ",".join(values[3:]) + "}};")
    for name in flags:
        matches = {v for h in data for v in re.findall(
            r"^#define\s+"+name+r"\s+\((0x[0-9a-fA-F]+)\)", h, re.M)}
        if len(matches)!=1:
            raise ValueError("SDK flag declaration is ambiguous: "+name)
        lines.extend(["#ifndef "+name,"#define "+name+" ("+matches.pop()+")","#endif"])
    output.write_text("\n".join(lines)+"\n", encoding="ascii", newline="\n")
    return {"sdk":sdk.name,"sourceSHA256":sha(source),
            "headers":{str(p.relative_to(sdk)):sha(p) for p in headers},
            "guids":guids,"flags":flags,"generatedSHA256":sha(output)}

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--sdk",type=Path,required=True)
    p.add_argument("--source",type=Path,required=True)
    p.add_argument("--output",type=Path,required=True)
    p.add_argument("--evidence",type=Path,required=True)
    a=p.parse_args()
    if a.output.exists() or a.evidence.exists():
        p.error("Use a new local build output path")
    evidence=generate(a.sdk,a.source,a.output)
    a.evidence.write_text(json.dumps(evidence,indent=2)+"\n",encoding="utf-8")
