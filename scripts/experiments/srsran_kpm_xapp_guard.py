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
    # GDB in run 48532933658 proves the crash is gen_kpm_subs, not
    # the measurement callback: the upstream table has NULL entries.
    # This qualification deliberately selects only advertised Style 1.
    subscription = "      kpm_sub_data_t kpm_sub = gen_kpm_subs(&n->rf[idx].defn.kpm, report_item);"
    if raw.count(subscription) != 1:
        raise RuntimeError("Pinned subscription loop changed")
    selection = """      unsigned style = (unsigned)report_item->report_style_type;
      if (style >= END_RIC_SERVICE_REPORT ||
          get_kpm_act_def[style] != fill_report_style_1 ||
          report_item->act_def_format_type != FORMAT_1_ACTION_DEFINITION) {
        printf("KPM_SKIP_REPORT_STYLE_ENUM %u\\n", style);
        continue;
      }
      printf("KPM_SELECTED_REPORT_STYLE_1\\n");
""" + subscription
    raw = raw.replace(subscription, selection, 1)
    # Guard the measurement array before indexing, including optional fields.
    record = "        const meas_record_lst_t record_item = data_item.meas_record_lst[i + z];"
    if raw.count(record) != 1:
        raise RuntimeError("Pinned measurement record indexing changed")
    raw = raw.replace(record, """        if (i + z >= data_item.meas_record_len) {
          printf("KPM_MISSING_RECORD\\n");
          continue;
        }
""" + record, 1)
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
