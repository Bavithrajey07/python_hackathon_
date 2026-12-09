import os
import pandas as pd
from rule_engine import run_rules

DATA_PATH = os.path.join(os.path.dirname(__file__), "samples", "labeled_messages_36.csv")

def load_labeled_set():
    return pd.read_csv(DATA_PATH).fillna("")

def evaluate_labeled_set(df, trusted_domains, rules, default_threshold=30):
    scored = []
    for _, row in df.iterrows():
        result = run_rules(row["message"], row.get("sender", ""), trusted_domains, rules)
        scored.append({
            "id": row["id"],
            "label": int(row["label"]),
            "message": row["message"],
            "sender": row.get("sender", ""),
            "score": result["score"],
            "risk": result["risk"],
            "fired_rules": ", ".join(r.rule_id for r in result["fired_rules"])
        })

    thresholds = sorted(set([0, 10, 15, 20, 25, 30, 35, 40, 50, 60, 70, 80, 90, 100]))
    rows = []
    positives = sum(x["label"] == 1 for x in scored)
    negatives = sum(x["label"] == 0 for x in scored)
    for threshold in thresholds:
        tp = sum(x["label"] == 1 and x["score"] >= threshold for x in scored)
        fp = sum(x["label"] == 0 and x["score"] >= threshold for x in scored)
        fn = positives - tp
        tn = negatives - fp
        tpr = tp / positives if positives else 0
        fpr = fp / negatives if negatives else 0
        precision = tp / (tp + fp) if (tp + fp) else 0
        rows.append({
            "Threshold": threshold, "TP": tp, "FP": fp, "TN": tn, "FN": fn,
            "TPR / Recall": round(tpr, 3), "FPR": round(fpr, 3),
            "Precision": round(precision, 3)
        })

    false_positives = [
        {k: x[k] for k in ("id", "sender", "message", "score", "fired_rules")}
        for x in scored if x["label"] == 0 and x["score"] >= default_threshold
    ]
    return {
        "threshold_table": pd.DataFrame(rows),
        "fp_count": len(false_positives),
        "false_positives": false_positives,
        "scored": scored
    }
