"""Opt-in, exact-source diagnostic correction for disposable CI builds only."""
import argparse
import os
from pathlib import Path
import subprocess

PIN="11c9bbabb69873752500d676f55e0034f6caa5c5"
REL=Path("lib/cu_cp/routines/initial_context_setup_routine.cpp")
OLD="  fail_msg.cause = cause_protocol_t::unspecified;"
NEW="  fail_msg.cause = cause;"

def corrected(text):
    anchor="void initial_context_setup_routine::handle_failure(ngap_cause_t cause)\n{\n"
    if text.count(anchor+OLD)!=1 or text.count(OLD)!=1:
        raise ValueError("Unexpected pinned failure-handler source")
    return text.replace(anchor+OLD,anchor+NEW,1)

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("source",type=Path)
    args=parser.parse_args()
    if os.getenv("GITHUB_ACTIONS")!="true" or os.getenv("RUNNER_ENVIRONMENT")!="github-hosted":
        raise RuntimeError("Disposable hosted runner only")
    root=args.source.resolve()
    if root!=Path(os.environ["RUNNER_TEMP"]).resolve()/"hcransrs-source":
        raise RuntimeError("Unexpected source directory")
    def git(*argv):
        return subprocess.check_output(["git","-C",str(root),*argv],text=True,timeout=30).strip()
    if git("rev-parse","HEAD")!=PIN or git("status","--porcelain"):
        raise RuntimeError("Pinned clean source required")
    path=root/REL
    if path.is_symlink() or not path.is_file():
        raise RuntimeError("Unexpected source file")
    path.write_text(corrected(path.read_text()))
    print("NGAP_CAUSE_PROPAGATION_SOURCE_PATCH=PASS",flush=True)

if __name__=="__main__":
    main()
