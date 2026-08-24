import pandas as pd

DATASET = "data/raw/EVTX-ATTACK-SAMPLES/evtx_data.csv"

def run_detection():
    df = pd.read_csv(DATASET, low_memory=False)

    lsass = df[
        (df["EventID"] == 10) &
        (df["TargetImage"].fillna("").astype(str).str.contains(
            "lsass.exe",
            case=False,
            regex=False
        ))
    ].copy()

    print("=== Cyberion ThreatShield LSASS Detection Test ===")
    print(f"Dataset: {DATASET}")
    print(f"LSASS Event ID 10 events: {len(lsass)}")

    if len(lsass) > 0:
        print("RESULT: PASS")
    else:
        print("RESULT: FAIL")

    print("\nMatched events:")

    columns = [
        "EVTX_FileName",
        "EventID",
        "SourceImage",
        "TargetImage",
        "GrantedAccess",
        "User",
        "UtcTime",
    ]

    available = [c for c in columns if c in lsass.columns]

    if lsass.empty:
        print("No LSASS access events found.")
    else:
        print(
            lsass[available]
            .head(15)
            .to_string(index=False)
        )


if __name__ == "__main__":
    run_detection()
