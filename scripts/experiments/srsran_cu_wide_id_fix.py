"""Exact pinned-source experimental CU-wide F1AP ID allocation. No production image promotion."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
PIN="11c9bbabb69873752500d676f55e0034f6caa5c5"
REL=Path("lib/f1ap/cu_cp/ue_context/f1ap_cu_ue_context.h")
TEST_REL=Path("tests/unittests/f1ap/cu_cp/f1ap_cu_ue_context_test.cpp")
OLD="  /// \\brief Get the next available GNB-CU-F1AP-UE-ID.\n  gnb_cu_ue_f1ap_id_t allocate_gnb_cu_ue_f1ap_id()\n  {\n    // return invalid when no cu ue f1ap id is available\n    if (ue_index_to_ue_f1ap_id.size() == MAX_NOF_CU_F1AP_UES) {\n      return gnb_cu_ue_f1ap_id_t::invalid;\n    }\n\n    // Check if the next_cu_ue_f1ap_id is available\n    if (ues.find(next_cu_ue_f1ap_id) == ues.end()) {\n      gnb_cu_ue_f1ap_id_t ret = next_cu_ue_f1ap_id;\n      // increase the next cu ue f1ap id\n      increase_next_cu_ue_f1ap_id();\n      return ret;\n    }\n\n    // Find holes in the allocated IDs by iterating over all ids starting with the next_cu_ue_f1ap_id to find the\n    // available id\n    while (true) {\n      // Iterate over ue_index_to_ue_f1ap_id\n      auto it = std::find_if(ue_index_to_ue_f1ap_id.begin(), ue_index_to_ue_f1ap_id.end(), [this](auto& u) {\n        return u.second == next_cu_ue_f1ap_id;\n      });\n\n      // return the id if it is not already used\n      if (it == ue_index_to_ue_f1ap_id.end()) {\n        gnb_cu_ue_f1ap_id_t ret = next_cu_ue_f1ap_id;\n        // increase the next cu ue f1ap id\n        increase_next_cu_ue_f1ap_id();\n        return ret;\n      }\n\n      // increase the next cu ue f1ap id and try again\n      increase_next_cu_ue_f1ap_id();\n    }\n\n    return gnb_cu_ue_f1ap_id_t::invalid;\n  }\n\n"
NEW="  /// Experimental process-wide monotonic allocation for a single logical CU.\n  /// IDs are never recycled in this diagnostic build; exhaustion fails closed.\n  gnb_cu_ue_f1ap_id_t allocate_gnb_cu_ue_f1ap_id()\n  {\n    static std::atomic<uint64_t> next{0};\n    uint64_t candidate = next.load(std::memory_order_relaxed);\n    while (candidate < MAX_NOF_CU_F1AP_UES) {\n      if (next.compare_exchange_weak(candidate, candidate + 1, std::memory_order_relaxed)) {\n        return int_to_gnb_cu_ue_f1ap_id(candidate);\n      }\n    }\n    return gnb_cu_ue_f1ap_id_t::invalid;\n  }\n\n"
TAIL="protected:\n  gnb_cu_ue_f1ap_id_t next_cu_ue_f1ap_id = gnb_cu_ue_f1ap_id_t::min;\n\nprivate:\n  timer_factory         timers;\n  srslog::basic_logger& logger;\n\n  void increase_next_cu_ue_f1ap_id()\n  {\n    if (next_cu_ue_f1ap_id == gnb_cu_ue_f1ap_id_t::max) {\n      // reset cu ue f1ap id counter\n      next_cu_ue_f1ap_id = gnb_cu_ue_f1ap_id_t::min;\n    } else {\n      // increase cu ue f1ap id counter\n      next_cu_ue_f1ap_id = int_to_gnb_cu_ue_f1ap_id(gnb_cu_ue_f1ap_id_to_uint(next_cu_ue_f1ap_id) + 1);\n    }\n  }\n\n"
LEGACY="  gnb_cu_ue_f1ap_id_t allocate_cu_ue_f1ap_id() { return next_cu_ue_f1ap_id; }\n\n  void set_next_cu_ue_f1ap_id(gnb_cu_ue_f1ap_id_t next_id) { next_cu_ue_f1ap_id = next_id; }"
OLD_ASSERT="  ASSERT_EQ((unsigned)cu_ue_f1ap_id, (unsigned)gnb_cu_ue_f1ap_id_t::min);"
OLD_ASSERT2="  ASSERT_EQ((unsigned)ue_ctxt_list.allocate_gnb_cu_ue_f1ap_id(), (unsigned)gnb_cu_ue_f1ap_id_t::min + 1);"
TEST_EXTRA="\nTEST_F(f1ap_cu_ue_context_test, two_du_context_lists_allocate_distinct_cu_ids)\n{\n  f1ap_ue_context_list other{timers, f1ap_logger};\n  auto first = ue_ctxt_list.allocate_gnb_cu_ue_f1ap_id();\n  auto second = other.allocate_gnb_cu_ue_f1ap_id();\n  ASSERT_NE(first, gnb_cu_ue_f1ap_id_t::invalid);\n  ASSERT_NE(second, gnb_cu_ue_f1ap_id_t::invalid);\n  ASSERT_NE(first, second);\n}\n"

def replace_once(text, old, new):
    if text.count(old)!=1:
        raise ValueError("Pinned F1AP allocator source drift")
    return text.replace(old,new,1)

def corrected(text):
    text=replace_once(text,"#include <unordered_map>","#include <atomic>\n#include <unordered_map>")
    text=replace_once(text,OLD,NEW)
    return replace_once(text,TAIL,"private:\n  timer_factory         timers;\n  srslog::basic_logger& logger;\n\n")

def corrected_test(text):
    text=replace_once(text,LEGACY,"")
    text=replace_once(text,OLD_ASSERT,"  ASSERT_NE(cu_ue_f1ap_id, gnb_cu_ue_f1ap_id_t::invalid);")
    text=replace_once(text,OLD_ASSERT2,"  ASSERT_EQ(gnb_cu_ue_f1ap_id_to_uint(ue_ctxt_list.allocate_gnb_cu_ue_f1ap_id()),\n            gnb_cu_ue_f1ap_id_to_uint(cu_ue_f1ap_id) + 1);")
    return text+TEST_EXTRA

def selftest(source, out):
    # Compile the exact replacement method with upstream public ID types, no
    # synthetic rewrite of the algorithm. Two objects represent separate DUs.
    test='''#include <atomic>
#include <cassert>
#include <thread>
#include <vector>
#include <set>
#include <mutex>
#include "srsran/f1ap/f1ap_ue_id_types.h"
using namespace srsran;
struct List {
'''+NEW+'''};
int main() {
  List a,b;
  assert(a.allocate_gnb_cu_ue_f1ap_id() != b.allocate_gnb_cu_ue_f1ap_id());
  std::set<uint64_t> ids;
  std::mutex lock;
  std::vector<std::thread> threads;
  for (int i=0; i<8; ++i) threads.emplace_back([&] {
    List x;
    for (int j=0; j<1024; ++j) {
      auto id=x.allocate_gnb_cu_ue_f1ap_id();
      assert(id!=gnb_cu_ue_f1ap_id_t::invalid);
      std::lock_guard<std::mutex> guard(lock);
      assert(ids.insert(gnb_cu_ue_f1ap_id_to_uint(id)).second);
    }
  });
  for(auto& t:threads) t.join();
  assert(ids.size()==8192);
}
'''
    with tempfile.TemporaryDirectory(prefix="f1ap-allocator-") as directory:
        src=Path(directory)/"probe.cpp"
        exe=Path(directory)/"probe"
        src.write_text(test)
        subprocess.run(["g++","-std=c++17","-pthread","-Wall","-Wextra","-Werror","-I",str(source/"include"),str(src),"-o",str(exe)],check=True,timeout=60)
        subprocess.run([str(exe)],check=True,timeout=20)
    (out/"f1ap-allocator-probe.txt").write_text("two independent lists: PASS\n8192 concurrent allocations: unique\n")

def main():
    if os.getenv("GITHUB_ACTIONS")!="true" or os.getenv("RUNNER_ENVIRONMENT")!="github-hosted":
        raise RuntimeError("Hosted CI only")
    root=Path(sys.argv[1]).resolve()
    base=Path(os.environ["RUNNER_TEMP"]).resolve()
    if root!=base/"hcransrs-source":
        raise RuntimeError("Unexpected source directory")
    def git(*args):
        return subprocess.check_output(["git","-C",str(root),*args],text=True,timeout=30).strip()
    if git("rev-parse","HEAD")!=PIN or git("status","--porcelain")!="M lib/cu_cp/routines/initial_context_setup_routine.cpp":
        raise RuntimeError("Expected exact pinned source with only prior cause-reporting correction")
    for path, transform in ((REL,corrected),(TEST_REL,corrected_test)):
        target=root/path
        if target.is_symlink() or not target.is_file():
            raise RuntimeError("Unexpected source file")
        target.write_text(transform(target.read_text()))
    selftest(root,base/"hcransrs-build")
    print("CU_WIDE_F1AP_ALLOCATOR_PROBE=PASS",flush=True)

if __name__=="__main__":
    main()
