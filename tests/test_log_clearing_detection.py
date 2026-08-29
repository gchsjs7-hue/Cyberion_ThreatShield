import pandas as pd

DATASET = "data/raw/EVTX-ATTACK-SAMPLES/evtx_data.csv"


def run_detection():
    df = pd.read_csv(DATASET, low_memory=False)

    log_cleared = df[df["EventID"] == 1102].copy()

    print("=== Cyberion ThreatShield Log Clearing Detection Test ===")
    print(f"Dataset: {DATASET}")
    print(f"Event ID 1102 events: {len(log_cleared)}")
    print(f"Detection matches: {len(log_cleared)}")

    if len(log_cleared) > 0:
        print("RESULT: PASS")
    else:
        print("RESULT: FAIL")

    print("\nMatched events:")

    if log_cleared.empty:
        print("No matches found.")
    else:
        columns = [
            "EVTX_FileName",
            "EventID",
            "Channel",
            "ProviderName",
            "User",
            "UtcTime",
        ]

        available = [c for c in columns if c in log_cleared.columns]

        print(
            log_cleared[available]
            .head(15)
            .to_string(index=False)
        )


if __name__ == "__main__":
    run_detection()
