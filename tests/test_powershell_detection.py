import pandas as pd

DATASET = "data/raw/EVTX-ATTACK-SAMPLES/evtx_data.csv"

PATTERNS = [
    "EncodedCommand",
    "FromBase64String",
    "Invoke-Expression",
    "IEX",
]


def run_detection():
    df = pd.read_csv(DATASET, low_memory=False)

    event_4104 = df[df["EventID"] == 4104].copy()

    text = event_4104["ScriptBlockText"].fillna("").astype(str)

    matches = pd.Series(False, index=event_4104.index)

    for pattern in PATTERNS:
        matches |= text.str.contains(
            pattern,
            case=False,
            regex=False
        )

    hits = event_4104[matches]

    print("=== Cyberion ThreatShield Detection Test ===")
    print(f"Dataset: {DATASET}")
    print(f"Event ID 4104 events: {len(event_4104)}")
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
            "ScriptBlockText",
            "User",
            "UtcTime",
        ]

        available = [c for c in columns if c in hits.columns]

        print(
            hits[available]
            .head(10)
            .to_string(index=False)
        )


if __name__ == "__main__":
    run_detection()
