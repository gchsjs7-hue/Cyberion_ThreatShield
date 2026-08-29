import pandas as pd

DATASET = "data/raw/EVTX-ATTACK-SAMPLES/evtx_data.csv"

PATTERNS = [
    "attrib",
]


def run_detection():
    df = pd.read_csv(DATASET, low_memory=False)

    process_events = df[df["EventID"] == 1].copy()

    text = (
        process_events["CommandLine"]
        .fillna("")
        .astype(str)
    )

    matches = pd.Series(False, index=process_events.index)

    for pattern in PATTERNS:
        matches |= text.str.contains(
            pattern,
            case=False,
            regex=False
        )

    hits = process_events[matches]

    print("=== Cyberion ThreatShield File Hiding Detection Test ===")
    print(f"Dataset: {DATASET}")
    print(f"Event ID 1 events: {len(process_events)}")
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
            "Image",
            "CommandLine",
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
