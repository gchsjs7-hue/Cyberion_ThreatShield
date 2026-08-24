import pandas as pd

DATASET = "data/raw/EVTX-ATTACK-SAMPLES/evtx_data.csv"

PATTERNS = [
    r"\CurrentVersion\Run",
    r"\CurrentVersion\RunOnce",
    r"\Winlogon",
    r"\Image File Execution Options",
    r"\SilentProcessExit",
    r"\Services\\",
]


def run_detection():
    df = pd.read_csv(DATASET, low_memory=False)

    event_13 = df[df["EventID"] == 13].copy()

    target = event_13["TargetObject"].fillna("").astype(str)

    matches = pd.Series(False, index=event_13.index)

    for pattern in PATTERNS:
        matches |= target.str.contains(
            pattern,
            case=False,
            regex=False
        )

    hits = event_13[matches]

    print("=== Cyberion ThreatShield Persistence Detection Test ===")
    print(f"Dataset: {DATASET}")
    print(f"Event ID 13 events: {len(event_13)}")
    print(f"Detection matches: {len(hits)}")

    if len(hits) > 0:
        print("RESULT: PASS")
    else:
        print("RESULT: FAIL")

    print("\nMatched events:")

    if hits.empty:
        print("No matches found.")
    else:
        columns = [
            "EVTX_FileName",
            "EventID",
            "TargetObject",
            "Details",
            "Image",
            "User",
            "UtcTime",
        ]

        available = [c for c in columns if c in hits.columns]

        print(
            hits[available]
            .head(15)
            .to_string(index=False)
        )


if __name__ == "__main__":
    run_detection()

