# ===================== SETTINGS: EDIT THIS CELL =====================
PCAP_FOLDER  = r"..."                      # folder with .pcap / .pcapng files
CSV_FOLDER  = r"..."                       # where the CSVs will be written
FEATURE_FILE = r"FeatureListColumns.txt"   # Wireshark field names, one per line
TSHARK = r"C:\Program Files\Wireshark\tshark.exe"
# ====================================================================

# ====================================================================
import os, glob, csv, subprocess
# Read feature names (one per line),
# the Label column is added empty at the end.
FEATURES = open(FEATURE_FILE, encoding="utf-8").read().split()
if FEATURES and FEATURES[-1] == "Label":
    FEATURES = FEATURES[:-1]
print(f"{len(FEATURES)} features read from {FEATURE_FILE}")

def build_command(pcap):
    cmd = [TSHARK, "-r", pcap, "-T", "fields",
           "-E", "header=n", "-E", "separator=,", "-E", "quote=d", "-E", "occurrence=f"]
    for f in FEATURES:
        cmd += ["-e", f]
    return cmd

def convert(pcap, out_csv):
    p = subprocess.Popen(build_command(pcap), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    n = 0
    with open(out_csv, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(FEATURES + ["Label"])
        for row in csv.reader(p.stdout):
            row = (row + [""] * len(FEATURES))[:len(FEATURES)]
            w.writerow(row + [""])                 # empty Label
            n += 1
    err = p.stderr.read(); p.wait()
    if p.returncode != 0:
        print("  tshark error:", err.strip()[:500])
    return n
# ====================================================================

# ====================================================================
os.makedirs(CSV_FOLDER, exist_ok=True)
pcaps = sorted(glob.glob(os.path.join(PCAP_FOLDER, "*.pcap")) + glob.glob(os.path.join(PCAP_FOLDER, "*.pcapng")))

if not pcaps:
    print(f"No .pcap/.pcapng files found in '{PCAP_FOLDER}' (working directory: {os.getcwd()})")

for pcap in pcaps:
    base = os.path.splitext(os.path.basename(pcap))[0]
    out_csv = os.path.join(CSV_FOLDER, base + ".csv")
    print(f"Converting {pcap} ...")
    n = convert(pcap, out_csv)
    print(f"  -> {out_csv}: {n} frames, {len(FEATURES)} features + empty Label")
print("DONE.")
# ====================================================================