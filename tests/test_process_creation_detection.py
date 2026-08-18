import pandas as pd

DATASET = "data/raw/EVTX-ATTACK-SAMPLES/evtx_data.csv"

PROCESS_PATTERNS = (
    "\\powershell.exe",
    "\\cmd.exe",
    "\\mshta.exe",
    "\\rundll32.exe",
    "\\wscript.exe",
    "\\cscript.exe",
)

COMMAND_PATTERNS = [
    " -enc ",
    " -encodedcommand ",
    "iex",
    "frombase64string",
]


def run_detection():
    df = pd.read_csv(DATASET, low_memory=False)

    proc = df[df["EventID"] == 1].copy()

    image = proc["Image"].fillna("").astype(str).str.lower()
    command = proc["CommandLine"].fillna("").astype(str).str.lower()

    suspicious_process = image.str.endswith(PROCESS_PATTERNS)

    suspicious_command = command.str.contains(
        "|".join(COMMAND_PATTERNS),
        case=False,
        regex=True,
    )

    hits = proc[suspicious_process | suspicious_command]

    print("=== Cyberion ThreatShield Process Detection Test ===")
    print(f"Dataset: {DATASET}")
    print(f"Event ID 1 events: {len(proc)}")
    print(f"Detection matches: {len(hits)}")

    if len(hits) > 0:
        print("RESULT: PASS")
    else:
        print("RESULT: FAIL")

    print("\nMatched events:")

    columns = [
        "EVTX_FileName",
        "EventID",
        "Image",
        "ParentImage",
        "CommandLine",
        "User",
        "UtcTime",
    ]

    available = [c for c in columns if c in hits.columns]

    if hits.empty:
        print("No matches found.")
    else:
        print(hits[available].head(10).to_string(index=False))


if __name__ == "__main__":
    run_detection()
