#!/usr/bin/env python3
"""Guard the pinned FlexRIC KPM monitor's container-local measurement dictionary."""
import argparse
import hashlib
from pathlib import Path

PIN="340c36bc8385dc0b9f5d8b2d51d16ff288acee79"
RESOURCE="/opt/ric/28_552_kpm_meas.txt"

def replace_once(text, old, new):
    if text.count(old)!=1:
        raise RuntimeError("Pinned FlexRIC source drift: "+old)
    return text.replace(old,new,1)

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("source",type=Path)
    args=parser.parse_args()
    root=args.source
    cmake=root/"examples/xApp/c/monitor/CMakeLists.txt"
    monitor=root/"examples/xApp/c/monitor/xapp_kpm_moni.c"
    dictionary=root/"src/sm/kpm_sm/28_552_kpm_meas.txt"
    data=dictionary.read_bytes()
    if not data.strip():
        raise RuntimeError("Empty pinned KPM dictionary")
    c=cmake.read_text()
    c=replace_once(c,'target_compile_definitions(xapp_kpm_moni PRIVATE KPM_MEAS_LIST="${KPM_MEAS_LIST}")',
        'target_compile_definitions(xapp_kpm_moni PRIVATE KPM_MEAS_LIST="'+RESOURCE+'")')
    raw=monitor.read_text()
    raw=replace_once(raw,'perror("Error");\n    return;',
        'perror("KPM measurement dictionary");\n    exit(EXIT_FAILURE);')
    raw=replace_once(raw,'int main(int argc, char* argv[])\n{',
        'int main(int argc, char* argv[])\n{\n  setvbuf(stdout, NULL, _IOLBF, 0);')
    cmake.write_text(c)
    monitor.write_text(raw)
    print("KPM_RESOURCE_PATH="+RESOURCE)
    print("KPM_RESOURCE_SHA256="+hashlib.sha256(data).hexdigest())

if __name__=="__main__":
    main()
