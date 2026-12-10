#!/usr/bin/env python3
"""Guard missing-value dispatch in the pinned FlexRIC monitor; never invent samples."""
import argparse
import hashlib
from pathlib import Path

def patch(raw):
    anchor = "  get_meas_value[record_item.value](name_str, label_info, record_item);"
    if raw.count(anchor) != 1:
        raise RuntimeError("Pinned xApp callback changed; manual review required")
    # NO_VALUE is represented by a null dispatch slot. Skip it explicitly.
    # Numeric values still go through the original decoded value handler.
    guard = """  if ((unsigned)record_item.value >= END_MEAS_VALUE ||
      get_meas_value[record_item.value] == NULL) {
    printf("KPM_MISSING_VALUE %s\\n", name_str);
    free(name_str);
    return;
  }
  printf("KPM_NUMERIC_VALUE %s\\n", name_str);
""" + anchor
    raw = raw.replace(anchor, guard, 1)
    # srsRAN exposes a wider set of metrics than OAI. A missing display-unit
    # entry is not a missing numeric measurement and must not crash printf.
    unit = "  char *name_unit = get_meas_unit(name_str);"
    if raw.count(unit) != 2:
        raise RuntimeError("Pinned measurement-unit handlers changed")
    raw = raw.replace(unit, unit + '\n  if (name_unit == NULL) name_unit = "";')
    return raw

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("source",type=Path)
    args=p.parse_args()
    data=args.source.read_text()
    updated=patch(data)
    args.source.write_text(updated)
    print("KPM guard source before="+hashlib.sha256(data.encode()).hexdigest())
    print("KPM guard source after="+hashlib.sha256(updated.encode()).hexdigest())

if __name__=="__main__":
    main()
