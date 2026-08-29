import pandas as pd

DATASET = "data/raw/EVTX-ATTACK-SAMPLES/evtx_data.csv"

PATTERNS = [
    "PowerShell",
    "ScriptBlockLogging",
    "ExecutionPolicy",
]


def run_detection():
    df = pd.read_csv(DATASET, low_memory=False)

    registry_events = df[df["EventID"].isin([12, 13])].copy()

    text = (
        registry_events.get(
            "TargetObject",
            pd.Series("", index=registry_events.index)
        )
        .fillna("")
        .astype(str)
    )

    matches = pd.Series(False, index=registry_events.index)

    for pattern in PATTERNS:
        matches |= text.str.contains(
            pattern,
            case=False,
            regex=False
        )

    hits = registry_events[matches]

    print("=== Cyberion ThreatShield PowerShell Policy Evasion Test ===")
    print(f"Dataset: {DATASET}")
    print(f"Event ID 12/13 events: {len(registry_events)}")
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
