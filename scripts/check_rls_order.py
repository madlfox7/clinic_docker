#!/usr/bin/env python3
"""Static check of db/rls.sql: part order, final policy definitions, definer ACLs, RLS on medical tables.
Regex-based, not a SQL parser; trigger functions are skipped on purpose.
usage: check_rls_order.py [repo_root]  (default: this repo)"""
import re, sys, pathlib
root = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else pathlib.Path(__file__).resolve().parent.parent; rls = root / "db/rls.sql"; parts_dir = root / "db/rls"
errs = []
wrapper = rls.read_text()
lines = [l.strip() for l in wrapper.splitlines() if l.strip() and not l.strip().startswith("--")]
if not lines or lines[0] != "BEGIN;" or lines[-1] != "COMMIT;":
    errs.append("rls.sql must start with BEGIN; and end with COMMIT;")
inc = [l for l in lines if l.startswith("\\")]
bad = [l for l in inc if not re.fullmatch(r"\\ir rls/(\d{3})_[a-z0-9_]+\.sql", l)]
if bad: errs.append(f"unexpected meta-commands: {bad}")
order = [re.fullmatch(r"\\ir rls/(\d{3})_[a-z0-9_]+\.sql", l).group(1) + l.split("/")[1][3:] for l in inc if l not in bad]
nums = [int(o[:3]) for o in order]
files = sorted(p.name for p in parts_dir.glob("*.sql"))
listed = [l.split("rls/")[1] for l in inc if l not in bad]
if nums != sorted(nums) or len(set(nums)) != len(nums): errs.append(f"\\ir list not strictly ascending: {nums}")
if sorted(listed) != files: errs.append(f"files vs \\ir list differ: {set(files) ^ set(listed)}")
idx = {int(n): i for i, n in enumerate(nums)}
if not (140 in idx and 170 in idx and idx[140] < idx[170]): errs.append("140 must be included before 170")
if 160 in idx and 170 in idx and not idx[160] < idx[170]: errs.append("160 must precede 170")
text = "\n".join((parts_dir / l.split("rls/")[1]).read_text() for l in inc if l not in bad)
# final definition of each policy = last CREATE POLICY in include order
final = {}
for m in re.finditer(r"CREATE POLICY (\w+) ON ([\w.]+)(.*?);", text, re.S):
    final[(m.group(2), m.group(1))] = m.group(3)
reg = final.get(("public.appointments", "appointments_registrar_update"), "")
if "starts_at > CURRENT_TIMESTAMP" not in reg or "WITH CHECK (status = 'cancelled')" not in re.sub(r"\s+", " ", reg):
    errs.append("appointments_registrar_update is not the strict 170 version in the final order")
# every SECURITY DEFINER function must be revoked from PUBLIC (same transaction)
for m in re.finditer(r"CREATE (?:OR REPLACE )?FUNCTION public\.(\w+)\((.*?)\)\s*RETURNS\s+(\w+).*?SECURITY DEFINER", text, re.S):
    name = m.group(1)
    if m.group(3).lower() == "trigger":
        continue  # trigger functions cannot be called directly
    if not re.search(rf"REVOKE ALL ON FUNCTION public\.{name}\(.*?\)\s+FROM[^;]*PUBLIC", text, re.S):
        errs.append(f"SECURITY DEFINER public.{name} has no REVOKE ALL ... FROM PUBLIC")
# RLS on tables that hold patient data
for t in ("appointments","visit_notes","prescriptions","patient_profiles"):
    init = (root / "db/init.sql").read_text()
    exists = re.search(rf"CREATE TABLE IF NOT EXISTS (?:public\.)?{t}\b", init + text)
    if not exists: continue
    allt = init + text
    if not re.search(rf"ALTER TABLE (?:ONLY )?(?:public\.)?{t}\s+ENABLE ROW LEVEL SECURITY", allt): errs.append(f"{t}: no ENABLE ROW LEVEL SECURITY")
    if not re.search(rf"ALTER TABLE (?:ONLY )?(?:public\.)?{t}\s+FORCE ROW LEVEL SECURITY", allt): errs.append(f"{t}: no FORCE ROW LEVEL SECURITY")
print("\n".join("FAIL: " + e for e in errs) or "OK")
sys.exit(1 if errs else 0)
